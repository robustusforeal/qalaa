//! DNS records at Cloudflare: the Owner's page for the API token, and what happens to the
//! record of a domain when it is added or removed. The token is sealed on save and is never
//! written back into a page, a log line or an audit row.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy::cloudflare::{
    self as cloudflare, ApiError, Decision, Record, Request, Target, Zone,
};
use qalaa_core::proxy::config::Hostname;
use qalaa_core::proxy::dns_store::{self as dns_store, Created};
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::role::Role;
use qalaa_core::secret::Secret;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, forbidden, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::domains::dns_http;
use crate::web::html::{
    alert, esc, field, form, form_l, hidden, page, redirect, submit, submit_danger,
};
use crate::web::state::AppState;

type Actor = Option<(Uuid, Role)>;

/// The domain a record is for.
pub struct Ask<'a> {
    pub app: Uuid,
    pub domain: Uuid,
    pub host: &'a Hostname,
    pub server_host: &'a str,
}

// ---- the API -----------------------------------------------------------------

async fn call<T: DeserializeOwned>(token: &Secret, req: Request) -> Result<(T, u32), ApiError> {
    let (status, body) = dns_http::send(&req, token).await?;
    cloudflare::parse(status, &body)
}

async fn zones(token: &Secret) -> Result<Vec<Zone>, ApiError> {
    let mut all = Vec::new();
    for n in 1..=cloudflare::MAX_ZONE_PAGES {
        let (mut more, pages): (Vec<Zone>, u32) = call(token, cloudflare::zones_request(n)).await?;
        all.append(&mut more);
        if n >= pages {
            cloudflare::checked_ids(all.iter().map(|z| z.id.as_str()))?;
            return Ok(all);
        }
    }
    Err(ApiError::TooManyZones)
}

struct Found {
    zone: Zone,
    target: Target,
    decision: Decision,
}

/// Why there is nothing to decide: the key to show and the word for the audit log.
struct Stop {
    key: &'static str,
    code: String,
}

impl From<ApiError> for Stop {
    fn from(e: ApiError) -> Self {
        Stop {
            key: e.key(),
            code: e.code(),
        }
    }
}

fn stop(key: &'static str) -> Stop {
    Stop {
        key,
        code: key.to_owned(),
    }
}

async fn token_of(st: &AppState) -> Result<Secret, Stop> {
    match dns_store::load_token(&st.pool, &st.vault).await {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(stop("dns.no_token")),
        Err(e) => {
            tracing::error!("dns token not read: {e}");
            Err(stop("error.internal"))
        }
    }
}

async fn look_up(token: &Secret, ask: &Ask<'_>) -> Result<Found, Stop> {
    let target = cloudflare::target_for(ask.server_host, ask.host).map_err(stop)?;
    let all = zones(token).await?;
    let zone = cloudflare::zone_for(ask.host.as_str(), &all)
        .ok_or_else(|| stop("dns.no_zone"))?
        .clone();
    let (records, pages): (Vec<Record>, u32) =
        call(token, cloudflare::records_request(&zone.id, ask.host)).await?;
    // A partial list could hide a record that must not be doubled.
    if pages > 1 {
        return Err(stop("dns.several"));
    }
    cloudflare::checked_ids(records.iter().map(|r| r.id.as_str()))?;
    let decision = cloudflare::decide(records, ask.host.as_str(), &target);
    Ok(Found {
        zone,
        target,
        decision,
    })
}

// ---- what the user reads -----------------------------------------------------

fn note(l: Locale, key: &str) -> Markup {
    html!("<p>{}</p>", esc(&t(l, key)))
}

/// A page that says what happened to the record, with the way back to the app.
pub fn result_page(cx: &Ctx, app: Uuid, inner: &Markup) -> Response {
    let l = cx.locale;
    let body = html!(
        "{inner}<p><a href=\"/apps/{app}\">{}</a></p>",
        esc(&t(l, "dns.back")),
        inner = inner,
        app = app
    );
    page(l, StatusCode::OK, "dns.record_title", &nav(cx), &body)
}

fn shown(kind: &str, content: &str) -> Markup {
    html!("<code dir=\"ltr\">{} {}</code>", esc(kind), esc(content))
}

fn confirm_form(cx: &Ctx, ask: &Ask<'_>, old: &Record, new: &Target) -> Markup {
    let l = cx.locale;
    let inner = html!(
        "{}{}{}{}{}",
        hidden("record_id", &old.id),
        hidden("kind", &old.kind),
        hidden("content", &old.content),
        hidden("target", &new.content),
        submit_danger(l, "dns.replace"),
    );
    html!(
        "{}<p>{}: {}</p><p>{}: {}</p>{}",
        note(l, "dns.exists"),
        esc(&t(l, "dns.current")),
        shown(&old.kind, &old.content),
        esc(&t(l, "dns.wanted")),
        shown(new.kind, &new.content),
        form(
            &format!("/apps/{}/domains/{}/dns", ask.app, ask.domain),
            &cx.csrf,
            &inner
        )
    )
}

async fn record_audit(
    st: &AppState,
    actor: Actor,
    action: &str,
    ask: &Ask<'_>,
    result: Result<(&str, &str), &str>,
) {
    let (outcome, detail) = match result {
        Ok((kind, content)) => (
            Outcome::Success,
            serde_json::json!({ "domain": ask.domain, "hostname": ask.host.as_str(),
                "type": kind, "content": content }),
        ),
        Err(code) => (
            Outcome::Failure,
            serde_json::json!({ "domain": ask.domain, "hostname": ask.host.as_str(),
                "error": code }),
        ),
    };
    audit(
        st,
        actor,
        action,
        &format!("app:{}", ask.app),
        outcome,
        detail,
    )
    .await;
}

// ---- a domain is added -------------------------------------------------------

async fn create(
    st: &AppState,
    actor: Actor,
    ask: &Ask<'_>,
    token: &Secret,
    zone: &Zone,
    target: &Target,
) -> Result<bool, Stop> {
    let req = cloudflare::create_request(&zone.id, ask.host, target);
    let (made, _): (Record, u32) = call(token, req).await?;
    cloudflare::checked_ids(std::iter::once(made.id.as_str()))?;
    record_audit(
        st,
        actor,
        actions::DNS_RECORD_CREATE,
        ask,
        Ok((target.kind, target.content.as_str())),
    )
    .await;
    let kept = Created {
        zone_id: zone.id.clone(),
        record_id: made.id,
        kind: target.kind.to_owned(),
        content: target.content.clone(),
    };
    match dns_store::remember(&st.pool, ask.domain, &kept).await {
        Ok(()) => Ok(true),
        Err(e) => {
            tracing::error!("remembering the dns record failed: {e}");
            Ok(false)
        }
    }
}

/// Creates the record of a new domain, or says why not. Never changes an existing one: for
/// that the answer holds a confirmation form.
pub async fn on_add(st: &AppState, cx: &Ctx, actor: Actor, ask: &Ask<'_>) -> Markup {
    let l = cx.locale;
    let done = async {
        let token = token_of(st).await?;
        let found = look_up(&token, ask).await?;
        Ok::<Markup, Stop>(match found.decision {
            Decision::Create => {
                let kept = create(st, actor, ask, &token, &found.zone, &found.target).await?;
                let mut out = note(l, "dns.created");
                if !kept {
                    out.push(alert(l, "dns.not_remembered"));
                }
                out
            }
            Decision::Same => note(l, "dns.same"),
            Decision::Different(old) => confirm_form(cx, ask, &old, &found.target),
            Decision::Several(records) => {
                let list: Markup = records
                    .iter()
                    .map(|r| html!("<li>{}</li>", shown(&r.kind, &r.content)))
                    .collect::<Markup>();
                html!("{}<ul>{list}</ul>", alert(l, "dns.several"), list = list)
            }
        })
    }
    .await;
    match done {
        Ok(html) => html,
        Err(s) => {
            record_audit(
                st,
                actor,
                actions::DNS_RECORD_CREATE,
                ask,
                Err(s.code.as_str()),
            )
            .await;
            html!("{}{}", alert(l, s.key), note(l, "dns.add_manually"))
        }
    }
}

// ---- the confirmed replacement -----------------------------------------------

#[derive(Deserialize)]
pub struct ReplaceForm {
    record_id: String,
    kind: String,
    content: String,
    target: String,
}

/// The record to replace, only while it is still the one the confirmation page showed.
fn still_as_shown(found: Found, f: &ReplaceForm) -> Option<(Zone, Record, Target)> {
    match found.decision {
        Decision::Different(r)
            if r.id == f.record_id
                && r.kind == f.kind
                && r.content == f.content
                && found.target.content == f.target =>
        {
            Some((found.zone, r, found.target))
        }
        _ => None,
    }
}

pub async fn replace_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((app, did)): Path<(Uuid, Uuid)>,
    Form(f): Form<ReplaceForm>,
) -> Response {
    let resource = format!("app:{app}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if a.info.scope.is_limited() {
        return refuse_limited(&st, &cx, who(a), &resource).await;
    }
    let server = match crate::web::domains::domain_pages::target(&st, &cx, app).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let host = match proxy_store::get_domain(&st.pool, app, did).await {
        Ok(Some(d)) => match Hostname::parse(&d.hostname) {
            Ok(h) => h,
            Err(e) => return internal(cx.locale, format_args!("stored hostname not valid: {e}")),
        },
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get domain failed: {e}"));
        }
    };
    let ask = Ask {
        app,
        domain: did,
        host: &host,
        server_host: &server.host,
    };
    let done = async {
        let token = token_of(&st).await?;
        let found = look_up(&token, &ask).await?;
        let (zone, old, new) = still_as_shown(found, &f).ok_or_else(|| stop("dns.changed"))?;
        let req = cloudflare::update_request(&zone.id, &old.id, ask.host, &new);
        call::<serde_json::Value>(&token, req).await?;
        Ok::<Target, Stop>(new)
    }
    .await;
    let inner = match done {
        Ok(new) => {
            record_audit(
                &st,
                who(a),
                actions::DNS_RECORD_UPDATE,
                &ask,
                Ok((new.kind, new.content.as_str())),
            )
            .await;
            note(cx.locale, "dns.updated")
        }
        Err(s) => {
            record_audit(
                &st,
                who(a),
                actions::DNS_RECORD_UPDATE,
                &ask,
                Err(s.code.as_str()),
            )
            .await;
            alert(cx.locale, s.key)
        }
    };
    result_page(&cx, app, &inner)
}

/// DNS zones are shared by every app, so a user limited to some apps may not write them.
pub async fn refuse_limited(st: &AppState, cx: &Ctx, actor: Actor, resource: &str) -> Response {
    audit(
        st,
        actor,
        actions::AUTHZ_DENIED,
        resource,
        Outcome::Denied,
        serde_json::json!({ "needed": "ServerWide" }),
    )
    .await;
    forbidden(cx.locale)
}

// ---- a domain is removed -----------------------------------------------------

/// True when the record is still the one the panel wrote.
fn still_ours(r: &Record, host: &Hostname, c: &Created) -> bool {
    r.name.eq_ignore_ascii_case(host.as_str()) && cloudflare::says(r, &c.kind, &c.content)
}

async fn delete(st: &AppState, ask: &Ask<'_>, c: &Created) -> Result<&'static str, Stop> {
    let token = token_of(st).await?;
    let req = cloudflare::get_request(&c.zone_id, &c.record_id);
    let now: Record = match call(&token, req).await {
        Ok((r, _)) => r,
        Err(ApiError::Refused { status: 404, .. }) => return Ok("dns.gone"),
        Err(e) => return Err(e.into()),
    };
    if !still_ours(&now, ask.host, c) {
        return Err(stop("dns.kept_changed"));
    }
    let req = cloudflare::delete_request(&c.zone_id, &c.record_id);
    call::<serde_json::Value>(&token, req).await?;
    Ok("dns.deleted")
}

/// Deletes the record the panel created for a removed domain, if it still has that value.
pub async fn on_remove(
    st: &AppState,
    cx: &Ctx,
    actor: Actor,
    ask: &Ask<'_>,
    created: &Created,
) -> Markup {
    let l = cx.locale;
    match delete(st, ask, created).await {
        Ok(key) => {
            record_audit(
                st,
                actor,
                actions::DNS_RECORD_DELETE,
                ask,
                Ok((created.kind.as_str(), created.content.as_str())),
            )
            .await;
            note(l, key)
        }
        Err(s) => {
            record_audit(
                st,
                actor,
                actions::DNS_RECORD_DELETE,
                ask,
                Err(s.code.as_str()),
            )
            .await;
            html!("{}{}", alert(l, s.key), note(l, "dns.delete_manually"))
        }
    }
}

// ---- the settings page -------------------------------------------------------

fn render(cx: &Ctx, status: StatusCode, notes: &Markup, stored: bool) -> Response {
    let l = cx.locale;
    let save = html!(
        "{}{}",
        field(
            l,
            "dns.token",
            "token",
            "password",
            "",
            "required maxlength=\"200\" dir=\"ltr\" autocomplete=\"new-password\""
        ),
        submit(l, "dns.save"),
    );
    let mut body = html!(
        "{}{notes}{}{}",
        note(l, "dns.intro"),
        note(
            l,
            if stored {
                "dns.token.stored"
            } else {
                "dns.token.none"
            }
        ),
        form_l(l, "/settings/dns", &cx.csrf, &save),
        notes = notes,
    );
    if stored {
        body.push(form(
            "/settings/dns/check",
            &cx.csrf,
            &submit(l, "dns.check"),
        ));
        body.push(form(
            "/settings/dns/remove",
            &cx.csrf,
            &submit_danger(l, "dns.remove"),
        ));
    }
    page(l, status, "dns.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageDns, "dns").await {
        return r;
    }
    let stored = match dns_store::has_token(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            return internal(cx.locale, format_args!("dns settings not read: {e}"));
        }
    };
    let notes = if q.contains_key("saved") {
        note(cx.locale, "dns.saved")
    } else if q.contains_key("removed") {
        note(cx.locale, "dns.removed")
    } else {
        Markup::default()
    };
    render(&cx, StatusCode::OK, &notes, stored)
}

#[derive(Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    token: String,
}

pub async fn save_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<TokenForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageDns, "dns").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let token = f.token.trim();
    if !cloudflare::valid_token(token) {
        let notes = alert(cx.locale, "dns.invalid_token");
        return match dns_store::has_token(&st.pool).await {
            Ok(stored) => render(&cx, StatusCode::UNPROCESSABLE_ENTITY, &notes, stored),
            Err(e) => internal(cx.locale, format_args!("dns settings not read: {e}")),
        };
    }
    if let Err(e) = dns_store::save_token(&st.pool, &st.vault, &Secret::new(token)).await {
        return internal(cx.locale, format_args!("dns token not saved: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::DNS_TOKEN_SET,
        "dns",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    redirect("/settings/dns?saved=1")
}

pub async fn remove_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ManageDns, "dns").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match dns_store::remove_token(&st.pool).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::DNS_TOKEN_REMOVE,
                "dns",
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => {
            return internal(cx.locale, format_args!("dns token not removed: {e}"));
        }
    }
    redirect("/settings/dns?removed=1")
}

pub async fn check_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageDns, "dns").await {
        return r;
    }
    let l = cx.locale;
    let listed = async { Ok::<_, Stop>(zones(&token_of(&st).await?).await?) }.await;
    let notes = match listed {
        Ok(z) if z.is_empty() => alert(l, "dns.zones_none"),
        Ok(z) => {
            let items: Markup = z
                .iter()
                .map(|z| html!("<li dir=\"ltr\">{}</li>", esc(&z.name)))
                .collect::<Markup>();
            html!("{}<ul>{items}</ul>", note(l, "dns.zones"), items = items)
        }
        Err(s) => {
            tracing::warn!("dns zone check failed: {}", s.code);
            alert(l, s.key)
        }
    };
    render(&cx, StatusCode::OK, &notes, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, content: &str) -> Record {
        Record {
            id: "r1".into(),
            kind: "A".into(),
            name: name.into(),
            content: content.into(),
        }
    }

    fn found(decision: Decision) -> Found {
        Found {
            zone: Zone {
                id: "z1".into(),
                name: "my-zone.com".into(),
            },
            target: Target {
                kind: "A",
                content: "8.8.8.8".into(),
            },
            decision,
        }
    }

    #[test]
    fn a_replacement_needs_the_record_that_was_shown() {
        let f = ReplaceForm {
            record_id: "r1".into(),
            kind: "A".into(),
            content: "1.1.1.1".into(),
            target: "8.8.8.8".into(),
        };
        let old = record("my-app.example.com", "1.1.1.1");
        assert!(still_as_shown(found(Decision::Different(old)), &f).is_some());
        let changed = record("my-app.example.com", "9.9.9.9");
        assert!(still_as_shown(found(Decision::Different(changed)), &f).is_none());
        assert!(still_as_shown(found(Decision::Create), &f).is_none());
        assert!(still_as_shown(found(Decision::Same), &f).is_none());
    }

    #[test]
    fn only_the_value_the_panel_wrote_is_deleted() {
        let host = Hostname::parse("my-app.example.com").unwrap();
        let c = Created {
            zone_id: "z1".into(),
            record_id: "r1".into(),
            kind: "A".into(),
            content: "8.8.8.8".into(),
        };
        assert!(still_ours(
            &record("my-app.example.com", "8.8.8.8"),
            &host,
            &c
        ));
        assert!(!still_ours(
            &record("my-app.example.com", "1.1.1.1"),
            &host,
            &c
        ));
        assert!(!still_ours(
            &record("my-www.example.com", "8.8.8.8"),
            &host,
            &c
        ));
    }
}
