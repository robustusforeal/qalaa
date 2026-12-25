//! Domains of an app and the state of the proxy on its server: add and remove a domain,
//! check its DNS, show the certificate status and the config version with drift. A
//! domain is routed only once its DNS points at the app's server.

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
use qalaa_core::dns_store;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy_apply::{self, Applied, ApplyError};
use qalaa_core::proxy_config::{
    CONFIG_PATH, CertState, Drift, HSTS_CHOICES, Hostname, MAX_USER_CHARS, ProxyStatus, RateLimit,
    RouteConfig, STATUS_PATH, cidr_list_text, drift, parse_cidr_list, parse_hsts, parse_rate_limit,
    sha256_hex, valid_auth_user,
};
use qalaa_core::proxy_external::{DEFAULT_ENTRYPOINT, ReverseProxy, valid_entrypoint};
use qalaa_core::proxy_store::{self, AddDomain, AuthChange, ConfigRow, DomainRow, SetEdge};
use qalaa_core::runtime::{Runtime, RuntimeError};
use qalaa_core::stack_store;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, forbidden, internal, nav, not_found, who};
use super::confirm;
use super::ctx::Ctx;
use super::dns;
use super::html::{
    alert, anchored, empty_section, esc, field, field_err, form, form_l, page, redirect, submit,
    submit_danger, textarea,
};
use super::proxy_mode;
use super::servers::docker_of;
use super::state::AppState;

const APPLY_TIMEOUT: Duration = Duration::from_secs(60);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

fn refused(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "error.title",
        &nav(cx),
        &alert(cx.locale, key),
    )
}

/// Refuses, before anything is stored, a rule the server's proxy cannot enforce: once
/// stored it would block every later apply, and so every deploy, on that server.
/// Removing a rule is never refused.
pub(super) async fn enforceable(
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
        Err(e) => {
            tracing::error!("reading the proxy mode failed: {e}");
            Err(internal(cx.locale))
        }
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
pub(super) async fn dns_points_to(domain: &str, server_host: &str) -> bool {
    let want = resolve(server_host).await;
    !want.is_empty() && !resolve(domain).await.is_disjoint(&want)
}

// ---- applying --------------------------------------------------------------

/// Regenerates and applies the server's config under the server lock, and audits it.
/// On failure the answer to send is returned and the old config is still in place.
pub(super) async fn reapply(
    st: &AppState,
    cx: &Ctx,
    actor: Option<(Uuid, qalaa_core::role::Role)>,
    resource: &str,
    server: &ServerRecord,
) -> Result<(), Response> {
    let _one_at_a_time = st.proxy_locks.lock(server.id).await;
    let done = tokio::time::timeout(
        APPLY_TIMEOUT,
        proxy_apply::apply(&st.pool, &docker_of(server), server.id, &HashMap::new()),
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

/// Chooses which proxy serves the server's apps and applies the routes for it. Errors are
/// i18n keys.
fn validate_mode(f: &ModeForm) -> Result<(ReverseProxy, String), &'static str> {
    let mode = ReverseProxy::parse(f.mode.trim()).ok_or("proxy.mode.invalid")?;
    let entry = f.entrypoint.trim();
    let entry = if entry.is_empty() {
        DEFAULT_ENTRYPOINT
    } else {
        entry
    };
    if !valid_entrypoint(entry) {
        return Err("proxy.mode.invalid_entrypoint");
    }
    Ok((mode, entry.to_owned()))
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
                tracing::error!("reading the access rules failed: {e}");
                return internal(cx.locale);
            }
        }
    }
    match proxy_store::set_server_proxy_mode(&st.pool, server.id, mode, &entrypoint).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("saving the proxy mode failed: {e}");
            return internal(cx.locale);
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
        Ok(()) => redirect(&format!("/apps/{id}")),
        Err(r) => r,
    }
}

pub(super) async fn target(st: &AppState, cx: &Ctx, id: Uuid) -> Result<ServerRecord, Response> {
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            return Err(internal(cx.locale));
        }
    };
    match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(server)) => Ok(server),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("get server failed: {e}");
            Err(internal(cx.locale))
        }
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
        Ok(Some(row)) => super::stacks::route_fields(l, &row, &v.service, &v.port),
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
        Ok(Some(row)) => match super::stacks::parse_route(&row, &f.service, &f.port) {
            Ok(r) => Some(r),
            Err(k) => {
                return refused_add(&st, &cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k).await;
            }
        },
        Ok(None) => None,
        Err(e) => {
            tracing::error!("stack check failed: {e}");
            return internal(cx.locale);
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
            tracing::error!("add domain failed: {e}");
            return internal(cx.locale);
        }
    }
    if let Some((service, port)) = &route
        && let Err(e) = stack_store::add_route(&st.pool, did, id, service, *port).await
    {
        tracing::error!("add stack route failed: {e}");
        // Without its route the domain would point nowhere: take it back.
        let _ = proxy_store::remove_domain(&st.pool, id, did).await;
        return internal(cx.locale);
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
        None => redirect(&format!("/apps/{id}")),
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
            tracing::error!("get domain failed: {e}");
            return internal(cx.locale);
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
            Ok(()) => redirect(&format!("/apps/{id}")),
            Err(r) => r,
        },
        Some(false) => refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "domains.dns_mismatch",
        ),
        None => internal(cx.locale),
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
            tracing::error!("domain not read: {e}");
            return internal(cx.locale);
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
            tracing::error!("remove domain failed: {e}");
            return internal(cx.locale);
        }
    }
    if let Err(r) = reapply(&st, &cx, who(a), &resource, &server).await {
        return r;
    }
    match notice {
        Some(n) => dns::result_page(&cx, id, &n),
        None => redirect(&format!("/apps/{id}")),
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
        Ok(()) => redirect(&format!("/apps/{id}")),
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

/// What to store, from the form. The password is hashed by the caller; here it is only
/// checked for presence, so this stays cheap and testable. Errors are i18n keys.
fn validate_access(
    f: &AccessForm,
    current: Option<&str>,
) -> Result<(String, AccessAuth), &'static str> {
    let allow = cidr_list_text(&parse_cidr_list(&f.ip_allow)?);
    let user = f.user.trim();
    let auth = if !f.remove_auth.is_empty() {
        AccessAuth::Remove
    } else if f.password.is_empty() {
        // Saying "saved" to a new name that was dropped would mislead.
        if user != current.unwrap_or_default() {
            return Err("access.invalid.rename");
        }
        AccessAuth::Keep
    } else if !valid_auth_user(user) {
        return Err("access.invalid.user");
    } else {
        AccessAuth::Set(user.to_owned())
    };
    Ok((allow, auth))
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
            tracing::error!("get domain failed: {e}");
            return internal(cx.locale);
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
                    tracing::error!("password hashing task failed: {e}");
                    return internal(cx.locale);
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
            tracing::error!("saving access rules failed: {e}");
            return internal(cx.locale);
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
        Ok(()) => redirect(&format!("/apps/{id}")),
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

/// What to store, from the form. Any bad field refuses the whole form, so a typo can
/// never silently widen or narrow who is blocked. Errors are i18n keys.
fn validate_limits(f: &LimitsForm) -> Result<(Option<RateLimit>, String), &'static str> {
    let rate = parse_rate_limit(&f.rate_rps, &f.rate_burst)?;
    let block = cidr_list_text(&parse_cidr_list(&f.ip_block)?);
    Ok((rate, block))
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
            tracing::error!("saving limits failed: {e}");
            return internal(cx.locale);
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
        Ok(()) => redirect(&format!("/apps/{id}")),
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

/// What to store, from the form. Errors are i18n keys.
fn validate_edge(f: &EdgeForm) -> Result<(Option<u32>, Option<Uuid>), &'static str> {
    let hsts = parse_hsts(&f.hsts)?;
    let to = f.redirect_to.trim();
    let target = if to.is_empty() {
        None
    } else {
        Some(Uuid::parse_str(to).map_err(|_| "redirect.invalid.target")?)
    };
    Ok((hsts, target))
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
            tracing::error!("saving redirect and hsts failed: {e}");
            return internal(cx.locale);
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
        Ok(()) => redirect(&format!("/apps/{id}")),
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

/// `file` is `Err` when the server could not be read.
fn proxy_state(applied_sha: Option<&str>, file: Result<Option<&str>, ()>) -> ProxyState {
    let Some(sha) = applied_sha else {
        return ProxyState::NotApplied;
    };
    match file {
        Err(()) => ProxyState::Unreachable,
        Ok(f) => match drift(sha, f) {
            Drift::InSync => ProxyState::InSync,
            Drift::Drifted => ProxyState::Drifted,
            Drift::Missing => ProxyState::Missing,
        },
    }
}

fn state_key(s: ProxyState) -> &'static str {
    match s {
        ProxyState::NotApplied => "proxy.state.none",
        ProxyState::InSync => "proxy.state.in_sync",
        ProxyState::Drifted => "proxy.state.drifted",
        ProxyState::Missing => "proxy.state.missing",
        ProxyState::Unreachable => "proxy.state.unreachable",
    }
}

fn cert_key(s: Option<CertState>) -> &'static str {
    match s {
        Some(CertState::Valid) => "domains.cert.valid",
        Some(CertState::Pending) => "domains.cert.pending",
        Some(CertState::Failed) => "domains.cert.failed",
        None => "domains.cert.none",
    }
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
    match tokio::time::timeout(READ_TIMEOUT, docker_of(server).read_file(path)).await {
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
    let read = tokio::time::timeout(READ_TIMEOUT, read_both(&docker_of(server))).await;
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
        state = derived_state(server, mode, entrypoint, &a.json).await;
    }
    Ok(ProxyView {
        applied,
        state,
        status,
    })
}

/// What guards the domain, and for managers the form to change it. The stored hash is
/// never shown; the password field is always empty.
fn hsts_age_key(n: u32) -> &'static str {
    match n {
        300 => "hsts.age.300",
        86_400 => "hsts.age.86400",
        2_592_000 => "hsts.age.2592000",
        _ => "hsts.age.31536000",
    }
}

/// The redirect and HSTS form of one domain. A domain can redirect only to a verified
/// domain of the app that does not redirect, and not when another domain redirects to it.
fn edge_form(l: Locale, cx: &Ctx, app: Uuid, d: &DomainRow, all: &[DomainRow]) -> String {
    let age = |n: u32, sel: Option<u32>| {
        format!(
            "<option value=\"{n}\"{}>{}</option>",
            if sel == Some(n) { " selected" } else { "" },
            esc(&t(l, hsts_age_key(n)))
        )
    };
    let ages: String = HSTS_CHOICES.iter().map(|n| age(*n, d.hsts)).collect();
    let is_target = all.iter().any(|o| o.redirect_to == Some(d.id));
    let targets: String = all
        .iter()
        .filter(|o| {
            o.id != d.id
                && !is_target
                && ((o.verified && o.redirect_to.is_none()) || d.redirect_to == Some(o.id))
        })
        .map(|o| {
            format!(
                "<option value=\"{}\"{}>{}</option>",
                o.id,
                if d.redirect_to == Some(o.id) {
                    " selected"
                } else {
                    ""
                },
                esc(&o.hostname)
            )
        })
        .collect();
    let inner = format!(
        "<p><label>{}<br><select name=\"hsts\"><option value=\"\">{}</option>{ages}</select></label></p>\
         <p><small>{}</small></p>\
         <p><label>{}<br><select name=\"redirect_to\" dir=\"ltr\"><option value=\"\">{}</option>{targets}</select></label></p>{}",
        esc(&t(l, "redirect.hsts")),
        esc(&t(l, "hsts.off")),
        esc(&t(l, "redirect.warning")),
        esc(&t(l, "redirect.target")),
        esc(&t(l, "redirect.none")),
        submit(l, "redirect.save"),
    );
    form(
        &format!("/apps/{app}/domains/{}/edge", d.id),
        &cx.csrf,
        &inner,
    )
}

fn access_cell(
    l: Locale,
    cx: &Ctx,
    app: Uuid,
    can_manage: bool,
    d: &DomainRow,
    all: &[DomainRow],
) -> String {
    let mut parts = Vec::new();
    if d.hsts.is_some() {
        parts.push(esc(&t(l, "hsts.on")));
    }
    if d.redirect_to.is_some() {
        parts.push(esc(&t(l, "redirect.on")));
    }
    if d.basic_auth_user.is_some() {
        parts.push(esc(&t(l, "access.auth.on")));
    }
    if !d.ip_allow.trim().is_empty() {
        parts.push(esc(&t(l, "access.allow.on")));
    }
    if d.rate.is_some() {
        parts.push(esc(&t(l, "ratelimit.rate.on")));
    }
    if !d.ip_block.trim().is_empty() {
        parts.push(esc(&t(l, "ratelimit.block.on")));
    }
    let summary = if parts.is_empty() {
        esc(&t(l, "access.open"))
    } else {
        parts.join(", ")
    };
    if !can_manage {
        return summary;
    }
    let inner = format!(
        "{}{}{}<p><label><input type=\"checkbox\" name=\"remove_auth\" value=\"on\"> {}</label></p>{}",
        textarea(
            l,
            "access.allow",
            "ip_allow",
            &d.ip_allow,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        field(
            l,
            "access.user",
            "user",
            "text",
            d.basic_auth_user.as_deref().unwrap_or(""),
            &format!("maxlength=\"{MAX_USER_CHARS}\" dir=\"ltr\" autocomplete=\"off\"")
        ),
        field(
            l,
            "access.password",
            "password",
            "password",
            "",
            "maxlength=\"256\" autocomplete=\"new-password\""
        ),
        esc(&t(l, "access.remove_auth")),
        submit(l, "access.save"),
    );
    let (rps, burst) = d
        .rate
        .map_or_else(Default::default, |(r, b)| (r.to_string(), b.to_string()));
    let limits_inner = format!(
        "{}{}{}{}",
        field(
            l,
            "ratelimit.rps",
            "rate_rps",
            "number",
            &rps,
            "min=\"1\" max=\"10000\""
        ),
        field(
            l,
            "ratelimit.burst",
            "rate_burst",
            "number",
            &burst,
            "min=\"1\" max=\"100000\""
        ),
        textarea(
            l,
            "ratelimit.block",
            "ip_block",
            &d.ip_block,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        submit(l, "ratelimit.save"),
    );
    format!(
        "{summary}<details><summary>{}</summary>{}</details>\
         <details><summary>{}</summary>{}</details>\
         <details><summary>{}</summary>{}</details>",
        esc(&t(l, "access.title")),
        form(
            &format!("/apps/{app}/domains/{}/access", d.id),
            &cx.csrf,
            &inner
        ),
        esc(&t(l, "ratelimit.title")),
        form(
            &format!("/apps/{app}/domains/{}/limits", d.id),
            &cx.csrf,
            &limits_inner
        ),
        esc(&t(l, "redirect.title")),
        edge_form(l, cx, app, d, all),
    )
}

fn domain_rows(
    cx: &Ctx,
    app: Uuid,
    can_manage: bool,
    domains: &[DomainRow],
    status: Option<&ProxyStatus>,
    show_cert: bool,
    with_record: &HashSet<Uuid>,
) -> String {
    let l = cx.locale;
    let rows: String = domains
        .iter()
        .map(|d| {
            let cert = status
                .filter(|_| d.verified)
                .and_then(|s| s.certs.iter().find(|c| c.host == d.hostname));
            let mut cert_cell = esc(&t(l, cert_key(cert.map(|c| c.state))));
            if let Some(err) = cert.filter(|_| can_manage).and_then(|c| c.error.as_deref()) {
                cert_cell.push_str(&format!(" <small class=\"mono\" dir=\"ltr\">{}</small>", esc(err)));
            }
            // An external proxy owns its certificates: there is no status to show.
            let cert_cell = if show_cert {
                format!("<td>{cert_cell}</td>")
            } else {
                String::new()
            };
            let access = access_cell(l, cx, app, can_manage, d, domains);
            let verified = if d.verified { "domains.verified.yes" } else { "domains.verified.no" };
            let actions = if can_manage {
                let check = if d.verified {
                    String::new()
                } else {
                    form(
                        &format!("/apps/{app}/domains/{}/verify", d.id),
                        &cx.csrf,
                        &submit(l, "domains.verify"),
                    )
                };
                let remove = form(
                    &format!("/apps/{app}/domains/{}/remove", d.id),
                    &cx.csrf,
                    &format!(
                        "{}{}",
                        if with_record.contains(&d.id) {
                            checkbox(l, "delete_record", "dns.delete_checkbox")
                        } else {
                            String::new()
                        },
                        submit_danger(l, "domains.remove")
                    ),
                );
                format!("{check}{remove}")
            } else {
                String::new()
            };
            format!(
                "<tr><td class=\"mono\" dir=\"ltr\">{}</td><td>{}</td>{cert_cell}<td>{access}</td><td>{actions}</td></tr>",
                esc(&d.hostname),
                esc(&t(l, verified)),
            )
        })
        .collect();
    let cert_head = if show_cert {
        format!("<th scope=\"col\">{}</th>", esc(&t(l, "domains.col.cert")))
    } else {
        String::new()
    };
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th>{cert_head}<th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "domains.col.host")),
        esc(&t(l, "domains.col.verified")),
        esc(&t(l, "access.summary")),
    )
}

/// An unticked box.
fn checkbox(l: Locale, name: &str, key: &str) -> String {
    format!(
        "<p><label><input type=\"checkbox\" name=\"{name}\" value=\"on\"> {}</label></p>",
        esc(&t(l, key))
    )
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

/// The Domains and Proxy blocks of the app detail page. A failure to load either is
/// shown as a message, so the rest of the page still works.
pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> String {
    let l = cx.locale;
    let domains = match proxy_store::list_domains(&st.pool, app.id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("list domains failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        _ => return alert(l, "error.internal"),
    };
    let (mode, entrypoint) = match proxy_store::server_proxy_mode(&st.pool, server.id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("proxy mode lookup failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let view = match collect(st, &server, mode, &entrypoint).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("proxy view failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let (offer_record, with_record) = if can_manage {
        dns_offers(st, cx, app.id).await
    } else {
        (false, HashSet::new())
    };
    let table = if domains.is_empty() {
        empty_section(
            l,
            can_manage,
            "domains.empty_title",
            "domains.empty",
            "#add-domain",
            "domains.add",
        )
    } else {
        domain_rows(
            cx,
            app.id,
            can_manage,
            &domains,
            view.status.as_ref(),
            mode == ReverseProxy::Qalaa,
            &with_record,
        )
    };
    let add = if can_manage {
        let typed = AddForm::default();
        anchored(
            "add-domain",
            &add_form(st, cx, app.id, offer_record, &typed, None).await,
        )
    } else {
        String::new()
    };
    let row = |k: &str, v: String| {
        format!(
            "<tr><th scope=\"row\">{}</th><td>{v}</td></tr>",
            esc(&t(l, k))
        )
    };
    let applied = view
        .applied
        .as_ref()
        .map_or_else(|| "-".to_owned(), |a| a.version.to_string());
    let running = view
        .status
        .as_ref()
        .map_or_else(|| "-".to_owned(), |s| s.config_version.to_string());
    let apply = if can_manage {
        form(
            &format!("/apps/{}/proxy/apply", app.id),
            &cx.csrf,
            &submit(l, "proxy.apply"),
        )
    } else {
        String::new()
    };
    let mode_form = if can_manage {
        proxy_mode::mode_form(l, &cx.csrf, app.id, mode, &entrypoint)
    } else {
        String::new()
    };
    format!(
        "<h2>{}</h2>{table}{add}<h2>{}</h2><table>{}{}{}{}</table>{}{apply}{mode_form}",
        esc(&t(l, "domains.title")),
        esc(&t(l, "proxy.title")),
        row("proxy.mode.title", proxy_mode::mode_name(l, mode)),
        row("proxy.version", esc(&applied)),
        row("proxy.running", esc(&running)),
        row("proxy.state", esc(&t(l, state_key(view.state)))),
        proxy_mode::hint(l, &server.ssh_user, mode, &entrypoint),
    )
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
        let sha = qalaa_core::proxy_config::sha256_hex(text);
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
