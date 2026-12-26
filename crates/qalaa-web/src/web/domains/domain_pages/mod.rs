//! Domains of an app and the state of the proxy on its server: add and remove a domain,
//! check its DNS, show the certificate status and the config version with drift. A
//! domain is routed only once its DNS points at the app's server.

mod rules;
mod view;

use rules::*;
pub use view::section;
use view::*;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::password;
use qalaa_core::auth::policy::Action;
use qalaa_core::digest::sha256_hex;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy::apply::{self as proxy_apply, Applied, ApplyError};
use qalaa_core::proxy::config::{
    CONFIG_PATH, CertState, Drift, HSTS_CHOICES, Hostname, MAX_USER_CHARS, ProxyStatus, RateLimit,
    RouteConfig, STATUS_PATH, cidr_list_text, drift, parse_cidr_list, parse_hsts, parse_rate_limit,
    valid_auth_user,
};
use qalaa_core::proxy::dns_store;
use qalaa_core::proxy::external::{DEFAULT_ENTRYPOINT, ReverseProxy, valid_entrypoint};
use qalaa_core::proxy::store::{
    self as proxy_store, AddDomain, AuthChange, ConfigRow, DomainRow, SetEdge,
};
use qalaa_core::runtime::{Runtime, RuntimeError};
use qalaa_core::stack::store as stack_store;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, forbidden, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::domains::dns;
use crate::web::domains::proxy_mode;
use crate::web::html::{
    alert, anchored, app_done, empty_section, esc, field, field_err, form, form_l, page, submit,
    submit_danger, textarea,
};
use crate::web::state::AppState;

const APPLY_TIMEOUT: Duration = Duration::from_secs(60);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Refuses, before anything is stored, a rule the server's proxy cannot enforce: once
/// stored it would block every later apply, and so every deploy, on that server.
/// Removing a rule is never refused.
pub(in crate::web) async fn enforceable(
    st: &AppState,
    cx: &Ctx,
    server: Uuid,
    adds_rule: bool,
) -> Result<(), Response> {
    if !adds_rule {
        return Ok(());
    }
    match proxy_store::server_proxy_mode(&st.pool, server).await {
        Ok((ReverseProxy::Qalaa, _)) => Ok(()),
        Ok(_) => Err(refused(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "proxy.rule_refused",
        )),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("reading the proxy mode failed: {e}"),
        )),
    }
}

// ---- DNS -------------------------------------------------------------------

async fn resolve(name: &str) -> HashSet<IpAddr> {
    if qalaa_core::egress::check().is_err() {
        return HashSet::new();
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return HashSet::from([ip]);
    }
    match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((name, 0))).await {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
        _ => HashSet::new(),
    }
}

/// True when the domain resolves to at least one address of the server. Only DNS names
/// are looked up: no connection is made to either side.
pub(in crate::web) async fn dns_points_to(domain: &str, server_host: &str) -> bool {
    let want = resolve(server_host).await;
    !want.is_empty() && !resolve(domain).await.is_disjoint(&want)
}

// ---- applying --------------------------------------------------------------

/// Regenerates and applies the server's config under the server lock, and audits it.
/// On failure the answer to send is returned and the old config is still in place.
pub(in crate::web) async fn reapply(
    st: &AppState,
    cx: &Ctx,
    actor: Option<(Uuid, qalaa_core::role::Role)>,
    resource: &str,
    server: &ServerRecord,
) -> Result<(), Response> {
    let _one_at_a_time = st.proxy_locks.lock(server.id).await;
    let done = tokio::time::timeout(
        APPLY_TIMEOUT,
        proxy_apply::apply(&st.pool, &st.docker(server), server.id, &HashMap::new()),
    )
    .await;
    let (outcome, detail) = match &done {
        Ok(Ok(Applied::Unchanged(v))) => (Outcome::Success, format!("unchanged v{v}")),
        Ok(Ok(Applied::Written(v))) => (Outcome::Success, format!("written v{v}")),
        Ok(Err(e)) => (Outcome::Failure, e.to_string()),
        Err(_) => (Outcome::Failure, "timed out".to_owned()),
    };
    audit(
        st,
        actor,
        actions::PROXY_APPLY,
        resource,
        outcome,
        serde_json::json!({ "server": server.id, "result": detail }),
    )
    .await;
    match done {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(ApplyError::Unsupported(_))) => Err(refused(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "proxy.apply_unsupported",
        )),
        _ => {
            tracing::error!("proxy apply failed for server {}: {detail}", server.name);
            Err(refused(cx, StatusCode::BAD_GATEWAY, "proxy.apply_failed"))
        }
    }
}

#[derive(Deserialize)]
pub struct ModeForm {
    mode: String,
    #[serde(default)]
    entrypoint: String,
}

pub async fn mode_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ModeForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // The mode covers every app of the server, so a user limited to some apps may not set it.
    if a.info.scope.is_limited() {
        audit(
            &st,
            who(a),
            actions::AUTHZ_DENIED,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "needed": "ServerWide" }),
        )
        .await;
        return forbidden(cx.locale);
    }
    let (mode, entrypoint) = match validate_mode(&f) {
        Ok(v) => v,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if mode != ReverseProxy::Qalaa {
        match proxy_store::first_ruled_host(&st.pool, server.id).await {
            Ok(None) => {}
            Ok(Some(host)) => {
                return page(
                    cx.locale,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "error.title",
                    &nav(&cx),
                    &format!(
                        "<p role=\"alert\" class=\"err\">{} <span class=\"mono\" dir=\"ltr\">{}</span></p>",
                        esc(&t(cx.locale, "proxy.mode.has_rules")),
                        esc(&host)
                    ),
                );
            }
            Err(e) => {
                return internal(
                    cx.locale,
                    format_args!("reading the access rules failed: {e}"),
                );
            }
        }
    }
    match proxy_store::set_server_proxy_mode(&st.pool, server.id, mode, &entrypoint).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("saving the proxy mode failed: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::PROXY_MODE_SET,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "server": server.id,
            "mode": mode.as_str(),
            "entrypoint": entrypoint,
        }),
    )
    .await;
    match reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "domain_saved"),
        Err(r) => r,
    }
}

pub(in crate::web) async fn target(
    st: &AppState,
    cx: &Ctx,
    id: Uuid,
) -> Result<ServerRecord, Response> {
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(not_found(cx.locale)),
        Err(e) => {
            return Err(internal(cx.locale, format_args!("get app failed: {e}")));
        }
    };
    match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(server)) => Ok(server),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get server failed: {e}"))),
    }
}

// ---- handlers --------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct AddForm {
    host: String,
    /// A checkbox: present ("on") when ticked.
    #[serde(default)]
    create_record: String,
    /// Only for a stack: the service the domain goes to, and its port.
    #[serde(default)]
    service: String,
    #[serde(default)]
    port: String,
}

/// Runs the DNS check for a stored domain and, when it passes, marks it verified.
async fn verify(st: &AppState, app: Uuid, d: &DomainRow, server: &ServerRecord) -> Option<bool> {
    if !dns_points_to(&d.hostname, &server.host).await {
        return Some(false);
    }
    match proxy_store::set_verified(&st.pool, app, d.id).await {
        Ok(_) => Some(true),
        Err(e) => {
            tracing::error!("set verified failed: {e}");
            None
        }
    }
}

/// The new-domain form, filled with `v`. A stack also asks which of its services the domain
/// goes to.
async fn add_form(
    st: &AppState,
    cx: &Ctx,
    app: Uuid,
    offer_record: bool,
    v: &AddForm,
    error: Option<&str>,
) -> String {
    let l = cx.locale;
    let stack_fields = match stack_store::get(&st.pool, app).await {
        Ok(Some(row)) => crate::web::apps::stacks::route_fields(l, &row, &v.service, &v.port),
        _ => String::new(),
    };
    let inner = format!(
        "{}{stack_fields}{}{}",
        field_err(
            l,
            "domains.field.host",
            "host",
            "text",
            &v.host,
            "required maxlength=\"253\" dir=\"ltr\"",
            error.filter(|k| k.starts_with("domains")),
        ),
        if offer_record {
            checkbox(l, "create_record", "dns.checkbox")
        } else {
            String::new()
        },
        submit(l, "domains.add"),
    );
    form_l(l, &format!("/apps/{app}/domains"), &cx.csrf, &inner)
}

/// A refused new domain: the reason and the form again with what was typed.
async fn refused_add(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    app: Uuid,
    v: &AddForm,
    key: &str,
) -> Response {
    let l = cx.locale;
    let (offer_record, _) = dns_offers(st, cx, app).await;
    let form = add_form(st, cx, app, offer_record, v, Some(key)).await;
    let body = format!("{}{form}", alert(l, key));
    page(l, status, "error.title", &nav(cx), &body)
}

#[expect(
    clippy::too_many_lines,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<AddForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let host = match Hostname::parse(f.host.trim()) {
        Ok(h) => h,
        Err(k) => return refused_add(&st, &cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k).await,
    };
    let wants_record = !f.create_record.is_empty();
    if wants_record && a.info.scope.is_limited() {
        return dns::refuse_limited(&st, &cx, who(a), &resource).await;
    }
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    // A domain of a stack goes to one of its services; any other app has one container.
    let route = match stack_store::get(&st.pool, id).await {
        Ok(Some(row)) => match crate::web::apps::stacks::parse_route(&row, &f.service, &f.port) {
            Ok(r) => Some(r),
            Err(k) => {
                return refused_add(&st, &cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k).await;
            }
        },
        Ok(None) => None,
        Err(e) => {
            return internal(cx.locale, format_args!("stack check failed: {e}"));
        }
    };
    let did = Uuid::new_v4();
    match proxy_store::add_domain(&st.pool, did, id, host.as_str()).await {
        Ok(AddDomain::Added) => {}
        Ok(AddDomain::Duplicate) => {
            let status = StatusCode::CONFLICT;
            let key = "domains.invalid.duplicate";
            return refused_add(&st, &cx, status, id, &f, key).await;
        }
        Err(e) => {
            return internal(cx.locale, format_args!("add domain failed: {e}"));
        }
    }
    if let Some((service, port)) = &route
        && let Err(e) = stack_store::add_route(&st.pool, did, id, service, *port).await
    {
        // Without its route the domain would point nowhere: take it back.
        let _ = proxy_store::remove_domain(&st.pool, id, did).await;
        return internal(cx.locale, format_args!("add stack route failed: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::DOMAIN_ADD,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "domain": did, "hostname": host.as_str(),
            "service": route.as_ref().map(|r| r.0.as_str()),
        }),
    )
    .await;
    // Before the check below, so a record created now can already count.
    let notice = if wants_record {
        let ask = dns::Ask {
            app: id,
            domain: did,
            host: &host,
            server_host: &server.host,
        };
        Some(dns::on_add(&st, &cx, who(a), &ask).await)
    } else {
        None
    };
    let row = DomainRow {
        id: did,
        hostname: host.as_str().to_owned(),
        verified: false,
        basic_auth_user: None,
        ip_allow: String::new(),
        rate: None,
        ip_block: String::new(),
        hsts: None,
        redirect_to: None,
    };
    if verify(&st, id, &row, &server).await == Some(true) {
        audit(
            &st,
            who(a),
            actions::DOMAIN_VERIFY,
            &resource,
            Outcome::Success,
            serde_json::json!({ "domain": did }),
        )
        .await;
        if let Err(r) = reapply(&st, &cx, who(a), &resource, &server).await {
            return r;
        }
    }
    match notice {
        Some(n) => dns::result_page(&cx, id, &n),
        None => app_done(id, "domain_added"),
    }
}

pub async fn verify_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, did)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let d = match proxy_store::get_domain(&st.pool, id, did).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get domain failed: {e}"));
        }
    };
    let ok = verify(&st, id, &d, &server).await;
    audit(
        &st,
        who(a),
        actions::DOMAIN_VERIFY,
        &resource,
        if ok == Some(true) {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "domain": did }),
    )
    .await;
    match ok {
        Some(true) => match reapply(&st, &cx, who(a), &resource, &server).await {
            Ok(()) => app_done(id, "domain_verified"),
            Err(r) => r,
        },
        Some(false) => refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "domains.dns_mismatch",
        ),
        None => internal(cx.locale, "domain check gave no answer"),
    }
}

#[derive(Deserialize)]
pub struct RemoveForm {
    /// A checkbox: present ("on") when ticked.
    #[serde(default)]
    delete_record: String,
}

/// The record to delete with a domain, read before the domain (and the memory of the record)
/// is gone. `Err` when it was asked for and could not be read.
async fn record_to_delete(
    st: &AppState,
    app: Uuid,
    did: Uuid,
) -> Result<Option<(Hostname, dns_store::Created)>, sqlx::Error> {
    let Some(created) = dns_store::record_of(&st.pool, app, did).await? else {
        return Ok(None);
    };
    let host = proxy_store::get_domain(&st.pool, app, did)
        .await?
        .and_then(|d| Hostname::parse(&d.hostname).ok());
    Ok(host.map(|h| (h, created)))
}

pub async fn remove_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, did)): Path<(Uuid, Uuid)>,
    Form(f): Form<RemoveForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let domain = match proxy_store::get_domain(&st.pool, id, did).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("domain not read: {e}"));
        }
    };
    // A domain that is already gone has nothing to confirm; the config is still reconciled.
    if let Some(d) = domain {
        let back = format!("/apps/{id}");
        let fields = [("delete_record", f.delete_record.as_str())];
        if let Some(r) = confirm::ask(
            &cx,
            "domains.remove",
            &d.hostname,
            "confirm.domain",
            &back,
            &fields,
        ) {
            return r;
        }
    }
    let record = if f.delete_record.is_empty() {
        Ok(None)
    } else {
        record_to_delete(&st, id, did).await
    };
    let mut notice = None;
    match proxy_store::remove_domain(&st.pool, id, did).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::DOMAIN_REMOVE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "domain": did }),
            )
            .await;
            match record {
                Ok(Some((host, created))) => {
                    let ask = dns::Ask {
                        app: id,
                        domain: did,
                        host: &host,
                        server_host: &server.host,
                    };
                    notice = Some(dns::on_remove(&st, &cx, who(a), &ask, &created).await);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("reading the dns record failed: {e}");
                    notice = Some(alert(cx.locale, "dns.delete_manually"));
                }
            }
        }
        // Already gone: removing twice is harmless, but the config is still reconciled.
        Ok(false) => {}
        Err(e) => {
            return internal(cx.locale, format_args!("remove domain failed: {e}"));
        }
    }
    if let Err(r) = reapply(&st, &cx, who(a), &resource, &server).await {
        return r;
    }
    match notice {
        Some(n) => dns::result_page(&cx, id, &n),
        None => app_done(id, "domain_removed"),
    }
}

pub async fn apply_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "routes_applied"),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct AccessForm {
    #[serde(default)]
    ip_allow: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    /// A checkbox: present ("on") when ticked.
    #[serde(default)]
    remove_auth: String,
}

enum AccessAuth {
    Keep,
    Remove,
    Set(String),
}

pub async fn access_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, did)): Path<(Uuid, Uuid)>,
    Form(f): Form<AccessForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let current = match proxy_store::get_domain(&st.pool, id, did).await {
        Ok(Some(d)) => d.basic_auth_user,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get domain failed: {e}"));
        }
    };
    let (allow, auth) = match validate_access(&f, current.as_deref()) {
        Ok(v) => v,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let change = match auth {
        AccessAuth::Keep => AuthChange::Keep,
        AccessAuth::Remove => AuthChange::Remove,
        AccessAuth::Set(user) => {
            let pw = f.password.clone();
            // Argon2 is slow on purpose: keep it off the async workers.
            match tokio::task::spawn_blocking(move || password::hash(&pw)).await {
                Ok(Ok(hash)) => AuthChange::Set { user, hash },
                Ok(Err(_)) => {
                    return refused(
                        &cx,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "access.invalid.password",
                    );
                }
                Err(e) => {
                    return internal(cx.locale, format_args!("password hashing task failed: {e}"));
                }
            }
        }
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let adds_rule = !allow.is_empty() || matches!(change, AuthChange::Set { .. });
    if let Err(r) = enforceable(&st, &cx, server.id, adds_rule).await {
        return r;
    }
    match proxy_store::set_access(&st.pool, id, did, &allow, &change).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("saving access rules failed: {e}"));
        }
    }
    // Never the password or its hash: only what changed.
    let auth_detail = match &change {
        AuthChange::Keep => "keep",
        AuthChange::Remove => "remove",
        AuthChange::Set { .. } => "set",
    };
    audit(
        &st,
        who(a),
        actions::DOMAIN_ACCESS_SET,
        &resource,
        Outcome::Success,
        serde_json::json!({ "domain": did, "ip_allow": allow, "basic_auth": auth_detail }),
    )
    .await;
    match reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "domain_saved"),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct LimitsForm {
    #[serde(default)]
    rate_rps: String,
    #[serde(default)]
    rate_burst: String,
    #[serde(default)]
    ip_block: String,
}

pub async fn limits_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, did)): Path<(Uuid, Uuid)>,
    Form(f): Form<LimitsForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (rate, block) = match validate_limits(&f) {
        Ok(v) => v,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let adds_rule = rate.is_some() || !block.is_empty();
    if let Err(r) = enforceable(&st, &cx, server.id, adds_rule).await {
        return r;
    }
    match proxy_store::set_limits(&st.pool, id, did, rate, &block).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("saving limits failed: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::DOMAIN_LIMITS_SET,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "domain": did,
            "rate_rps": rate.map(|r| r.rps),
            "rate_burst": rate.map(|r| r.burst),
            "ip_block": block,
        }),
    )
    .await;
    match reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "domain_saved"),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct EdgeForm {
    #[serde(default)]
    hsts: String,
    /// The id of the domain to redirect to; empty = no redirect.
    #[serde(default)]
    redirect_to: String,
}

pub async fn edge_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, did)): Path<(Uuid, Uuid)>,
    Form(f): Form<EdgeForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (hsts, to) = match validate_edge(&f) {
        Ok(v) => v,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let server = match target(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let adds_rule = hsts.is_some() || to.is_some();
    if let Err(r) = enforceable(&st, &cx, server.id, adds_rule).await {
        return r;
    }
    match proxy_store::set_edge(&st.pool, id, did, hsts, to).await {
        Ok(SetEdge::Done) => {}
        Ok(SetEdge::NotFound) => return not_found(cx.locale),
        Ok(SetEdge::Refused) => {
            return refused(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                "redirect.invalid.target",
            );
        }
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("saving redirect and hsts failed: {e}"),
            );
        }
    }
    audit(
        &st,
        who(a),
        actions::DOMAIN_EDGE_SET,
        &resource,
        Outcome::Success,
        serde_json::json!({ "domain": did, "hsts_max_age": hsts, "redirect_to": to }),
    )
    .await;
    match reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "domain_saved"),
        Err(r) => r,
    }
}

// ---- the section on the app page --------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyState {
    /// Nothing was ever applied for this server.
    NotApplied,
    InSync,
    Drifted,
    Missing,
    Unreachable,
}

struct ProxyView {
    applied: Option<ConfigRow>,
    state: ProxyState,
    status: Option<ProxyStatus>,
}

async fn read_both<R: Runtime>(
    rt: &R,
) -> (Result<Option<String>, RuntimeError>, Option<ProxyStatus>) {
    let (cfg, status) = tokio::join!(rt.read_file(CONFIG_PATH), rt.read_file(STATUS_PATH));
    let status = status.ok().flatten().and_then(|s| ProxyStatus::parse(&s));
    (cfg, status)
}

/// The state of the file an external proxy reads, checked byte for byte against what the
/// applied `routes.json` renders to. `qalaa` mode has no such file and is always in sync.
async fn derived_state(
    st: &AppState,
    server: &ServerRecord,
    mode: ReverseProxy,
    entrypoint: &str,
    json: &str,
) -> ProxyState {
    let Some(path) = mode.derived_path() else {
        return ProxyState::InSync;
    };
    let Some(want) = RouteConfig::parse(json)
        .ok()
        .and_then(|c| mode.render(&c, entrypoint))
    else {
        return ProxyState::Drifted;
    };
    match tokio::time::timeout(READ_TIMEOUT, st.docker(server).read_file(path)).await {
        Ok(Ok(f)) => match drift(&sha256_hex(&want), f.as_deref()) {
            Drift::InSync => ProxyState::InSync,
            Drift::Drifted => ProxyState::Drifted,
            Drift::Missing => ProxyState::Missing,
        },
        _ => ProxyState::Unreachable,
    }
}

async fn collect(
    st: &AppState,
    server: &ServerRecord,
    mode: ReverseProxy,
    entrypoint: &str,
) -> Result<ProxyView, sqlx::Error> {
    let applied = proxy_store::latest_applied(&st.pool, server.id).await?;
    let read = tokio::time::timeout(READ_TIMEOUT, read_both(&st.docker(server))).await;
    let (file, status) = match read {
        Ok((Ok(f), s)) => (Ok(f), s),
        Ok((Err(e), _)) => {
            tracing::warn!("proxy read failed for {}: {e}", server.name);
            (Err(()), None)
        }
        Err(_) => (Err(()), None),
    };
    let on_server = match &file {
        Ok(f) => Ok(f.as_deref()),
        Err(()) => Err(()),
    };
    let mut state = proxy_state(applied.as_ref().map(|a| a.sha256.as_str()), on_server);
    if state == ProxyState::InSync
        && let Some(a) = &applied
    {
        state = derived_state(st, server, mode, entrypoint, &a.json).await;
    }
    Ok(ProxyView {
        applied,
        state,
        status,
    })
}

/// What the page needs to offer DNS: whether a new domain may get a record, and which
/// domains have one that may be deleted. Without a token nothing is offered.
async fn dns_offers(st: &AppState, cx: &Ctx, app: Uuid) -> (bool, HashSet<Uuid>) {
    let token = dns_store::has_token(&st.pool).await;
    let records = match token {
        Ok(true) => dns_store::domains_with_record(&st.pool, app).await,
        _ => Ok(HashSet::new()),
    };
    match (token, records) {
        (Ok(token), Ok(records)) => {
            let limited = cx
                .session
                .as_ref()
                .is_none_or(|a| a.info.scope.is_limited());
            (token && !limited, records)
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("dns settings not read: {e}");
            (false, HashSet::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};

    #[test]
    fn state_follows_the_applied_hash_and_the_file() {
        use ProxyState::*;
        assert_eq!(proxy_state(None, Ok(None)), NotApplied);
        assert_eq!(proxy_state(None, Err(())), NotApplied);
        assert_eq!(proxy_state(Some("x"), Err(())), Unreachable);
        assert_eq!(proxy_state(Some("x"), Ok(None)), Missing);
        assert_eq!(proxy_state(Some("x"), Ok(Some("changed"))), Drifted);
        let text = "{}";
        let sha = qalaa_core::digest::sha256_hex(text);
        assert_eq!(proxy_state(Some(&sha), Ok(Some(text))), InSync);
    }

    #[test]
    fn every_dynamic_key_is_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        let states = [
            ProxyState::NotApplied,
            ProxyState::InSync,
            ProxyState::Drifted,
            ProxyState::Missing,
            ProxyState::Unreachable,
        ];
        let certs = [
            None,
            Some(CertState::Valid),
            Some(CertState::Pending),
            Some(CertState::Failed),
        ];
        let keys = states
            .into_iter()
            .map(state_key)
            .chain(certs.into_iter().map(cert_key))
            .chain(["domains.verified.yes", "domains.verified.no"]);
        for k in keys {
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
    }

    fn access(allow: &str, user: &str, pw: &str, remove: &str) -> AccessForm {
        AccessForm {
            ip_allow: allow.into(),
            user: user.into(),
            password: pw.into(),
            remove_auth: remove.into(),
        }
    }

    #[test]
    fn access_input_is_checked_before_anything_is_stored() {
        let (allow, auth) =
            validate_access(&access("10.0.0.0/8\n1.2.3.4", "ops", "", ""), Some("ops")).unwrap();
        assert_eq!(allow, "10.0.0.0/8\n1.2.3.4/32");
        assert!(matches!(auth, AccessAuth::Keep));
        let (_, auth) = validate_access(&access("", " ops ", "x", ""), None).unwrap();
        assert!(matches!(auth, AccessAuth::Set(u) if u == "ops"));
        let (_, auth) = validate_access(&access("", "", "", "on"), Some("ops")).unwrap();
        assert!(matches!(auth, AccessAuth::Remove));
        assert_eq!(
            validate_access(&access("10.0.0.0/33", "", "", ""), None).err(),
            Some("access.invalid.cidr")
        );
        assert_eq!(
            validate_access(&access("999.1.1.1", "", "", ""), None).err(),
            Some("access.invalid.cidr")
        );
        for bad_user in ["", "a:b", "with space", &"u".repeat(65)] {
            assert_eq!(
                validate_access(&access("", bad_user, "secret", ""), None).err(),
                Some("access.invalid.user"),
                "{bad_user:?}"
            );
        }
        for (user, current) in [("new", Some("ops")), ("", Some("ops")), ("new", None)] {
            assert_eq!(
                validate_access(&access("", user, "", ""), current).err(),
                Some("access.invalid.rename"),
                "{user:?} {current:?}"
            );
        }
    }

    fn limits(rps: &str, burst: &str, block: &str) -> LimitsForm {
        LimitsForm {
            rate_rps: rps.into(),
            rate_burst: burst.into(),
            ip_block: block.into(),
        }
    }

    #[test]
    fn limits_input_is_checked_before_anything_is_stored() {
        let (rate, block) = validate_limits(&limits("5", "", "10.0.0.0/8\n1.2.3.4")).unwrap();
        assert_eq!(rate, Some(RateLimit { rps: 5, burst: 5 }));
        assert_eq!(block, "10.0.0.0/8\n1.2.3.4/32");
        assert_eq!(
            validate_limits(&limits("", "9", "")).unwrap(),
            (None, String::new())
        );
        assert_eq!(
            validate_limits(&limits("0", "", "")).err(),
            Some("ratelimit.invalid.rps")
        );
        assert_eq!(
            validate_limits(&limits("5", "x", "")).err(),
            Some("ratelimit.invalid.burst")
        );
        assert_eq!(
            validate_limits(&limits("5", "5", "10.0.0.0/33")).err(),
            Some("access.invalid.cidr")
        );
    }

    #[test]
    fn edge_input_is_checked_before_anything_is_stored() {
        let form = |hsts: &str, to: &str| EdgeForm {
            hsts: hsts.into(),
            redirect_to: to.into(),
        };
        assert_eq!(validate_edge(&form("", "")), Ok((None, None)));
        let id = Uuid::new_v4();
        assert_eq!(
            validate_edge(&form("86400", &id.to_string())),
            Ok((Some(86_400), Some(id)))
        );
        assert_eq!(validate_edge(&form("7", "")), Err("hsts.invalid.max_age"));
        assert_eq!(
            validate_edge(&form("", "not-a-uuid")),
            Err("redirect.invalid.target")
        );
    }

    #[test]
    fn hsts_age_keys_are_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for n in HSTS_CHOICES {
            let k = hsts_age_key(n);
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
        assert_eq!(hsts_age_key(300), "hsts.age.300");
    }

    #[tokio::test]
    async fn dns_check_needs_a_shared_address() {
        assert!(dns_points_to("127.0.0.1", "127.0.0.1").await);
        assert!(!dns_points_to("127.0.0.2", "127.0.0.1").await);
    }
}
