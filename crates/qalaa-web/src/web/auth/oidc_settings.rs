//! The Owner's page for sign-in with an OpenID Connect provider. The client secret is
//! sealed when saved and never written back into a page.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::oidc::rules::{domains_text, groups_text};
use qalaa_core::oidc::store::{self, SaveError, Stored};
use qalaa_core::oidc::{SettingsError, SettingsInput};
use serde::Deserialize;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::html::{alert, esc, field, form, page, redirect, submit, textarea};
use crate::web::state::AppState;

const DEFAULT_SCOPES: &str = "openid email profile";
const DEFAULT_CLAIM: &str = "groups";

#[derive(Deserialize, Default)]
pub struct OidcForm {
    #[serde(default)]
    enabled: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    scopes: String,
    #[serde(default)]
    groups_claim: String,
    #[serde(default)]
    default_role: String,
    #[serde(default)]
    domains: String,
    #[serde(default)]
    group_roles: String,
    #[serde(default)]
    sync_roles: String,
}

impl OidcForm {
    fn from_stored(s: Option<&Stored>) -> Self {
        let Some(s) = s else {
            return Self {
                scopes: DEFAULT_SCOPES.into(),
                groups_claim: DEFAULT_CLAIM.into(),
                default_role: "viewer".into(),
                ..Self::default()
            };
        };
        Self {
            enabled: if s.enabled { "1".into() } else { String::new() },
            issuer: s.issuer.clone(),
            client_id: s.client_id.clone(),
            client_secret: String::new(),
            scopes: s.scopes.clone(),
            groups_claim: s.groups_claim.clone(),
            default_role: s.default_role.as_str().into(),
            domains: domains_text(&s.domains),
            group_roles: groups_text(&s.groups),
            sync_roles: if s.sync_roles {
                "1".into()
            } else {
                String::new()
            },
        }
    }

    fn input(&self) -> SettingsInput {
        SettingsInput {
            enabled: self.enabled == "1",
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            scopes: self.scopes.clone(),
            groups_claim: self.groups_claim.clone(),
            default_role: self.default_role.clone(),
            domains: self.domains.clone(),
            group_roles: self.group_roles.clone(),
            sync_roles: self.sync_roles == "1",
        }
    }
}

fn role_select(l: Locale, chosen: &str) -> Markup {
    let opt = |r: &'static str| {
        let sel = if r == chosen { " selected" } else { "" };
        html!(
            "<option value=\"{r}\"{sel}>{}</option>",
            esc(&t(l, &format!("role.{r}"))),
            r = r,
            sel = sel
        )
    };
    html!(
        "<p><label>{}<br><select name=\"default_role\">{}{}</select></label></p>",
        esc(&t(l, "oidc.default_role")),
        opt("admin"),
        opt("viewer")
    )
}

/// The address to register with the provider, from the request's Host header.
fn callback_hint(st: &AppState, headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = if st.cfg.cookie_secure {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host}/login/oidc/callback")
}

fn render(
    st: &AppState,
    cx: &Ctx,
    headers: &HeaderMap,
    status: StatusCode,
    notes: &Markup,
    v: &OidcForm,
    secret_stored: bool,
) -> Response {
    let l = cx.locale;
    let secret_hint = if secret_stored {
        t(l, "oidc.client_secret.stored")
    } else {
        t(l, "oidc.client_secret.none")
    };
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"1\"{}> {}</label></p>{}{}{}<p>{}</p>{}{}{}<p>{}</p>{}<p>{}</p>{}<p><label><input type=\"checkbox\" name=\"sync_roles\" value=\"1\"{}> {}</label></p>",
        if v.enabled == "1" { " checked" } else { "" },
        esc(&t(l, "oidc.enabled")),
        field(
            l,
            "oidc.issuer",
            "issuer",
            "url",
            &v.issuer,
            "maxlength=\"500\" autocomplete=\"off\""
        ),
        field(
            l,
            "oidc.client_id",
            "client_id",
            "text",
            &v.client_id,
            "maxlength=\"300\" autocomplete=\"off\""
        ),
        field(
            l,
            "oidc.client_secret",
            "client_secret",
            "password",
            "",
            "maxlength=\"1000\" autocomplete=\"new-password\""
        ),
        esc(&secret_hint),
        field(
            l,
            "oidc.scopes",
            "scopes",
            "text",
            &v.scopes,
            "maxlength=\"200\" autocomplete=\"off\""
        ),
        field(
            l,
            "oidc.groups_claim",
            "groups_claim",
            "text",
            &v.groups_claim,
            "maxlength=\"100\" autocomplete=\"off\""
        ),
        role_select(l, &v.default_role),
        esc(&t(l, "oidc.domains.hint")),
        textarea(
            l,
            "oidc.domains",
            "domains",
            &v.domains,
            "dir=\"ltr\" maxlength=\"8000\""
        ),
        esc(&t(l, "oidc.groups.hint")),
        textarea(
            l,
            "oidc.groups",
            "group_roles",
            &v.group_roles,
            "dir=\"ltr\" maxlength=\"8000\""
        ),
        if v.sync_roles == "1" { " checked" } else { "" },
        esc(&t(l, "oidc.sync_roles")),
    );
    let body = html!(
        "<p>{}</p><p>{}: <code dir=\"ltr\">{}</code></p>{notes}{}",
        esc(&t(l, "oidc.intro")),
        esc(&t(l, "oidc.redirect_uri")),
        esc(&callback_hint(st, headers)),
        form(
            "/settings/oidc",
            &cx.csrf,
            &html!("{inner}{}", submit(l, "oidc.save"), inner = inner)
        ),
        notes = notes,
    );
    page(l, status, "oidc.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageOidc, "oidc").await {
        return r;
    }
    let stored = match store::load(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            return internal(cx.locale, format_args!("oidc settings not read: {e}"));
        }
    };
    let notes = if q.contains_key("saved") {
        html!("<p>{}</p>", esc(&t(cx.locale, "oidc.saved")))
    } else {
        Markup::default()
    };
    let v = OidcForm::from_stored(stored.as_ref());
    render(
        &st,
        &cx,
        &headers,
        StatusCode::OK,
        &notes,
        &v,
        stored.is_some(),
    )
}

fn error_key(e: SettingsError) -> &'static str {
    e.key()
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
    Form(f): Form<OidcForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageOidc, "oidc").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let has_secret = match store::load(&st.pool).await {
        Ok(s) => s.is_some(),
        Err(e) => {
            return internal(cx.locale, format_args!("oidc settings not read: {e}"));
        }
    };
    let settings = match f.input().validate(has_secret) {
        Ok(s) => s,
        Err(e) => {
            let notes = alert(cx.locale, error_key(e));
            return render(
                &st,
                &cx,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                &notes,
                &f,
                has_secret,
            );
        }
    };
    match store::save(&st.pool, &st.vault, &settings).await {
        Ok(()) => {}
        Err(SaveError::NoSecret) => {
            let notes = alert(cx.locale, SettingsError::Secret.key());
            return render(
                &st,
                &cx,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                &notes,
                &f,
                has_secret,
            );
        }
        Err(e) => {
            return internal(cx.locale, format_args!("oidc settings not saved: {e}"));
        }
    }
    // The secret itself never goes to the log, only whether it changed.
    audit(
        &st,
        who(a),
        actions::OIDC_SET,
        "oidc",
        Outcome::Success,
        serde_json::json!({
            "enabled": settings.enabled,
            "issuer": settings.issuer,
            "client_id": settings.client_id,
            "secret_changed": settings.client_secret.is_some(),
            "domains": settings.domains.len(),
            "group_rules": settings.groups.len(),
            "sync_roles": settings.sync_roles,
            "default_role": settings.default_role.as_str(),
        }),
    )
    .await;
    redirect("/settings/oidc?saved=1")
}
