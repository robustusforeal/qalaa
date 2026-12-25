//! `/api/v1`: a small JSON API for CI/CD, authenticated by a personal API token in the
//! `Authorization: Bearer` header and nothing else. It sits outside the session and CSRF
//! middleware on purpose: it never reads a cookie, so a browser cannot be made to call it,
//! and a request that only carries a cookie is refused. Every call goes through the same
//! `policy::require` as the panel, and deploys and rollbacks go through the same
//! `apps::begin_*` and `run_job` as the buttons.

use std::net::SocketAddr;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use qalaa_core::api_token::{self, hash_eq, parse_bearer};
use qalaa_core::apps::{self, AppRecord, Begin, DeployStatus, DeploymentRow};
use qalaa_core::audit::{self, AuditEvent, Outcome};
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::auth::scope::AppScope;
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::deploy::Digest;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{parse_tail, valid_container};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::actions;
use super::approvals::{self, Verdict};
use super::common::audit as audit_system;
use super::ctx::pick_ip;
use super::deploy::{Job, Managed, managed_kind, run_job};
use super::servers::docker_of;
use super::state::AppState;

const MAX_BODY: usize = 16 * 1024;
const DEPLOYMENTS_SHOWN: i64 = 10;
/// How far back a single deployment can be looked up by id.
/// Most lines of a deployment log the API returns (the end of it).
const DEPLOY_LOG_LINES: usize = 2000;
const DEPLOYMENT_LOOKUP: i64 = 100;

// ---- errors ----------------------------------------------------------------

/// The one error shape: `{ "error": { "code", "message" } }`. Codes are stable; messages
/// are fixed text and never carry internal detail.
#[derive(Debug, Clone, Copy)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl ApiError {
    const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
        }
    }
    const UNAUTHORIZED: Self = Self::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "Missing, invalid, expired or revoked API token.",
    );
    const BEARER_REQUIRED: Self = Self::new(
        StatusCode::UNAUTHORIZED,
        "bearer_required",
        "This API accepts only an Authorization: Bearer token, not a session cookie.",
    );
    const FORBIDDEN: Self = Self::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "This token is not allowed to do this.",
    );
    const NOT_FOUND: Self = Self::new(StatusCode::NOT_FOUND, "not_found", "Not found.");
    const INVALID: Self = Self::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "The request body is not valid JSON of the documented shape.",
    );
    const INVALID_TAIL: Self = Self::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "tail must be a whole number from 1 to 2000.",
    );
    const NO_CONTAINER: Self = Self::new(
        StatusCode::NOT_FOUND,
        "no_container",
        "This app has no running container to read logs from.",
    );
    const LOGS_UNAVAILABLE: Self = Self::new(
        StatusCode::BAD_GATEWAY,
        "logs_unavailable",
        "The logs could not be read from the server.",
    );
    const INVALID_DIGEST: Self = Self::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_digest",
        "The digest must look like sha256:<64 hex characters>.",
    );
    const INVALID_KEY: Self = Self::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_idempotency_key",
        "The idempotency key must be 8 to 128 printable ASCII characters.",
    );
    const BUSY: Self = Self::new(
        StatusCode::CONFLICT,
        "deploy_in_progress",
        "Another deployment of this app is pending or running.",
    );
    const FROZEN: Self = Self::new(
        StatusCode::CONFLICT,
        "deploys_frozen",
        "Deploys of this app are frozen right now.",
    );
    const APPROVAL_REQUIRED: Self = Self::new(
        StatusCode::CONFLICT,
        "approval_required",
        "A second user must approve this deploy in the panel before it starts.",
    );
    const OTHER_PENDING: Self = Self::new(
        StatusCode::CONFLICT,
        "approval_pending",
        "Another deploy of this app already waits for approval. Decide it first.",
    );
    const MANAGED_DATABASE: Self = Self::new(
        StatusCode::CONFLICT,
        "managed_database",
        "This is a managed database. It is not deployed or rolled back through the API.",
    );
    const STACK_APP: Self = Self::new(
        StatusCode::CONFLICT,
        "stack_app",
        "This is a stack. Deploy it from its stack page in the panel.",
    );
    const KEY_REUSED: Self = Self::new(
        StatusCode::CONFLICT,
        "idempotency_key_reused",
        "This idempotency key was already used for a different digest.",
    );
    const BAD_ROLLBACK: Self = Self::new(
        StatusCode::CONFLICT,
        "invalid_rollback_target",
        "That deployment is not an earlier successful deployment of another digest.",
    );
    const RATE_LIMITED: Self = Self::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many failed attempts. Try again later.",
    );
    const INTERNAL: Self = Self::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "An internal error occurred.",
    );
}

/// The body of an error response.
pub fn error_json(code: &str, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(error_json(self.code, self.message))).into_response()
    }
}

/// An error the router or an extractor made (wrong method, body too large, unknown path)
/// gets the same shape as ours.
fn generic(status: StatusCode) -> ApiError {
    match status {
        StatusCode::NOT_FOUND => ApiError::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED => ApiError::new(
            status,
            "method_not_allowed",
            "This method is not allowed on this path.",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::new(
            status,
            "payload_too_large",
            "The request body is too large.",
        ),
        s if s.is_client_error() => ApiError::new(s, "invalid_request", "The request is invalid."),
        s => ApiError::new(s, "internal_error", "An internal error occurred."),
    }
}

async fn finish(resp: Response) -> Response {
    let status = resp.status();
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("application/json"));
    let mut resp = if (status.is_client_error() || status.is_server_error()) && !is_json {
        let allow = resp.headers().get(header::ALLOW).cloned();
        let mut r = generic(status).into_response();
        if let Some(a) = allow {
            r.headers_mut().insert(header::ALLOW, a);
        }
        r
    } else {
        resp
    };
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn unknown() -> ApiError {
    ApiError::NOT_FOUND
}

// ---- authentication --------------------------------------------------------

type Peer = Option<Extension<ConnectInfo<SocketAddr>>>;

/// Who is calling: the token, the user who owns it, and what it may do right now.
struct Principal {
    token: Uuid,
    user: Uuid,
    role: Role,
    /// The apps the token's user is limited to; every app lookup goes through it.
    scope: AppScope,
}

async fn audit_token(
    st: &AppState,
    p: &Principal,
    action: &str,
    resource: &str,
    outcome: Outcome,
    mut detail: Value,
) {
    // Webhook receivers get the facts of the action, not the token holder.
    let event_data = detail.clone();
    detail["user"] = json!(p.user.to_string());
    detail["via"] = json!("api");
    let ev = AuditEvent {
        actor_kind: "token",
        actor_id: p.token.to_string(),
        actor_role: Some(p.role),
        action: action.to_owned(),
        resource: resource.to_owned(),
        outcome,
        detail,
    };
    if let Err(e) = audit::append(&st.pool, &ev).await {
        tracing::error!("audit write failed for {action}: {e}");
    }
    super::outgoing::emit_for_audit(st, action, resource, outcome, event_data);
}

async fn authenticate(
    st: &AppState,
    headers: &HeaderMap,
    peer: Peer,
) -> Result<Principal, ApiError> {
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let ip = pick_ip(
        xff,
        peer.map(|Extension(ConnectInfo(a))| a.ip()),
        st.cfg.trust_proxy,
    );
    // The slot is taken first and given back after a verified token, as for the webhook.
    if let Acquire::Blocked { first } = st.api_limiter.try_acquire(&ip, Instant::now()) {
        if first {
            audit_system(
                st,
                None,
                actions::TOKEN_DENIED,
                "api",
                Outcome::Denied,
                json!({ "reason": "rate_limited", "ip": ip }),
            )
            .await;
        }
        return Err(ApiError::RATE_LIMITED);
    }
    let Some(header_value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(if headers.contains_key(header::COOKIE) {
            ApiError::BEARER_REQUIRED
        } else {
            ApiError::UNAUTHORIZED
        });
    };
    let Some(token) = parse_bearer(header_value) else {
        return Err(ApiError::UNAUTHORIZED);
    };
    let hash = hash_token(token);
    let found = match api_token::find_for_auth(&st.pool, &hash).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("api token lookup failed: {e}");
            return Err(ApiError::INTERNAL);
        }
    };
    let t = match found {
        Some(t) if hash_eq(&t.hash, &hash) && t.usable => t,
        other => {
            let reason = match &other {
                Some(t) if !t.usable => "revoked_or_expired",
                Some(_) => "mismatch",
                None => "unknown_token",
            };
            audit_system(
                st,
                None,
                actions::TOKEN_DENIED,
                "api",
                Outcome::Denied,
                json!({ "reason": reason, "ip": ip, "token": other.map(|t| t.id.to_string()) }),
            )
            .await;
            return Err(ApiError::UNAUTHORIZED);
        }
    };
    st.api_limiter.refund(&ip);
    if let Err(e) = api_token::touch(&st.pool, t.id).await {
        tracing::error!("api token use not recorded: {e}");
    }
    Ok(Principal {
        token: t.id,
        user: t.user_id,
        role: t.role,
        scope: t.scope,
    })
}

/// The same check as every panel handler. A refusal is audited with the token as actor.
async fn allow(
    st: &AppState,
    p: &Principal,
    action: Action,
    resource: &str,
) -> Result<(), ApiError> {
    if policy::require(p.role, action).is_ok() {
        return Ok(());
    }
    audit_token(
        st,
        p,
        actions::TOKEN_DENIED,
        resource,
        Outcome::Denied,
        json!({ "needed": format!("{action:?}") }),
    )
    .await;
    Err(ApiError::FORBIDDEN)
}

// ---- helpers ---------------------------------------------------------------

fn parse_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::NOT_FOUND)
}

/// Largest JSON body the handlers read; every body here is a few short fields.
const MAX_JSON: usize = 4096;

/// Parse a JSON object with only the listed keys. Fields are read one by one with a type
/// check, so nothing is deserialized into a caller-chosen type.
fn parse_object(body: &[u8], allowed: &[&str]) -> Result<Map<String, Value>, ApiError> {
    if body.len() > MAX_JSON {
        return Err(ApiError::INVALID);
    }
    let text = std::str::from_utf8(body).map_err(|_| ApiError::INVALID)?;
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(m)) if m.keys().all(|k| allowed.contains(&k.as_str())) => Ok(m),
        _ => Err(ApiError::INVALID),
    }
}

/// A string field: absent or null gives `None`, any other type is rejected.
fn str_field(m: &Map<String, Value>, key: &str) -> Result<Option<String>, ApiError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ApiError::INVALID),
    }
}

fn required_str(m: &Map<String, Value>, key: &str) -> Result<String, ApiError> {
    str_field(m, key)?.ok_or(ApiError::INVALID)
}

/// The idempotency key: the `Idempotency-Key` header, else the body field, else a fresh one.
fn pick_key(header: Option<&str>, body: Option<String>) -> Result<String, ApiError> {
    let key = match header.map(str::to_owned).or(body) {
        Some(k) => k,
        None => new_token().map_err(|_| ApiError::INTERNAL)?,
    };
    if (8..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(key)
    } else {
        Err(ApiError::INVALID_KEY)
    }
}

fn app_json(a: &AppRecord, status: Option<DeployStatus>) -> Value {
    json!({
        "id": a.id.to_string(),
        "name": a.name,
        "server": { "id": a.server_id.to_string(), "name": a.server_name },
        "image": a.image_repo,
        "digest": (!a.pinned_digest.is_empty()).then_some(&a.pinned_digest),
        "status": status.map_or("none", DeployStatus::as_str),
    })
}

fn deployment_json(d: &DeploymentRow) -> Value {
    json!({
        "id": d.id.to_string(),
        "status": d.status.as_str(),
        "digest": d.digest,
        "error_code": d.error_code,
        "rollback_of": d.rollback_of.map(|u| u.to_string()),
        "created_at": d.created_at,
    })
}

fn ok(v: Value) -> Response {
    Json(v).into_response()
}

fn accepted(dep: Uuid, replayed: bool) -> Response {
    let status = if replayed {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    (
        status,
        Json(json!({ "deployment": { "id": dep.to_string(), "replayed": replayed } })),
    )
        .into_response()
}

/// The app and its server, or "not found" when the token's user may not reach that app. It
/// takes the principal so no handler can load an app without the limit being applied.
async fn load_app(
    st: &AppState,
    p: &Principal,
    id: Uuid,
) -> Result<(AppRecord, ServerRecord), ApiError> {
    if !p.scope.allows(id) {
        if super::scope::may_record(st, p.user) {
            audit_token(
                st,
                p,
                actions::TOKEN_DENIED,
                &format!("app:{id}"),
                Outcome::Denied,
                json!({ "reason": "app_limit" }),
            )
            .await;
        }
        return Err(ApiError::NOT_FOUND);
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(ApiError::NOT_FOUND),
        Err(e) => {
            tracing::error!("api: get app failed: {e}");
            return Err(ApiError::INTERNAL);
        }
    };
    match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => Ok((app, s)),
        Ok(None) => Err(ApiError::NOT_FOUND),
        Err(e) => {
            tracing::error!("api: get server failed: {e}");
            Err(ApiError::INTERNAL)
        }
    }
}

fn idempotency_header(headers: &HeaderMap) -> Option<&str> {
    headers.get("idempotency-key").and_then(|v| v.to_str().ok())
}

// ---- handlers --------------------------------------------------------------

/// Query of `GET /apps`. Other parameters are ignored, as they always were.
#[derive(Deserialize, Default)]
struct ListQuery {
    name: Option<String>,
}

/// Whether an app passes the optional exact-name filter. An empty or odd name matches
/// nothing, so it gives an empty list, never an error.
fn name_matches(app_name: &str, wanted: Option<&str>) -> bool {
    wanted.is_none_or(|w| w == app_name)
}

async fn list_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    allow(&st, &p, Action::ViewApps, "apps").await?;
    let list = apps::list_apps(&st.pool).await.map_err(|e| {
        tracing::error!("api: list apps failed: {e}");
        ApiError::INTERNAL
    })?;
    let mut out = Vec::with_capacity(list.len());
    // The scope is applied first: an app outside it answers like an unknown name.
    for a in list
        .iter()
        .filter(|a| p.scope.allows(a.id) && name_matches(&a.name, q.name.as_deref()))
    {
        let latest = apps::list_deployments(&st.pool, a.id, 1)
            .await
            .map_err(|e| {
                tracing::error!("api: list deployments failed: {e}");
                ApiError::INTERNAL
            })?;
        out.push(app_json(a, latest.first().map(|d| d.status)));
    }
    Ok(ok(json!({ "apps": out })))
}

async fn app_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let id = parse_id(&id)?;
    allow(&st, &p, Action::ViewApps, &format!("app:{id}")).await?;
    let (app, _) = load_app(&st, &p, id).await?;
    let deps = apps::list_deployments(&st.pool, id, DEPLOYMENTS_SHOWN)
        .await
        .map_err(|e| {
            tracing::error!("api: list deployments failed: {e}");
            ApiError::INTERNAL
        })?;
    let mut v = app_json(&app, deps.first().map(|d| d.status));
    v["deployments"] = Value::Array(deps.iter().map(deployment_json).collect());
    Ok(ok(v))
}

#[derive(Deserialize, Default)]
struct TailQuery {
    tail: Option<String>,
}

/// The log text as data: one array item per line. The caller treats it as untrusted text.
fn lines_json(text: &str) -> Value {
    Value::Array(text.lines().map(|l| Value::String(l.to_owned())).collect())
}

/// `GET /apps/{id}/logs?tail=N`: the same tail cap, role and app limit as the log page and
/// its download, and an audit row like the download. The text is never in the audit row.
async fn logs_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<TailQuery>,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let id = parse_id(&id)?;
    let resource = format!("app:{id}");
    allow(&st, &p, Action::ViewLogs, &resource).await?;
    let tail = parse_tail(q.tail.as_deref()).ok_or(ApiError::INVALID_TAIL)?;
    let (app, server) = load_app(&st, &p, id).await?;
    let Some(container) = app.current_container.clone().filter(|c| valid_container(c)) else {
        audit_token(
            &st,
            &p,
            actions::LOGS_DOWNLOAD,
            &resource,
            Outcome::Failure,
            json!({ "server": server.name, "reason": "no_container", "tail": tail }),
        )
        .await;
        return Err(ApiError::NO_CONTAINER);
    };
    let read = docker_of(&server).container_logs(&container, tail).await;
    let outcome = if read.is_ok() {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    audit_token(
        &st,
        &p,
        actions::LOGS_DOWNLOAD,
        &resource,
        outcome,
        json!({ "server": server.name, "container": container, "tail": tail }),
    )
    .await;
    match read {
        Ok(v) => Ok(ok(json!({
            "app": id.to_string(),
            "tail": tail,
            "truncated": v.truncated,
            "lines": lines_json(&v.text),
        }))),
        Err(e) => {
            tracing::warn!("api: logs of {container} on {} failed: {e}", server.name);
            Err(ApiError::LOGS_UNAVAILABLE)
        }
    }
}

async fn deployment_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path((id, dep)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let (id, dep) = (parse_id(&id)?, parse_id(&dep)?);
    allow(&st, &p, Action::ViewApps, &format!("app:{id}")).await?;
    load_app(&st, &p, id).await?;
    // shortcut: only the latest DEPLOYMENT_LOOKUP deployments of an app can be looked up.
    let deps = apps::list_deployments(&st.pool, id, DEPLOYMENT_LOOKUP)
        .await
        .map_err(|e| {
            tracing::error!("api: list deployments failed: {e}");
            ApiError::INTERNAL
        })?;
    deps.iter()
        .find(|d| d.id == dep)
        .map(|d| ok(json!({ "deployment": deployment_json(d) })))
        .ok_or(ApiError::NOT_FOUND)
}

async fn refuse_managed(st: &AppState, id: Uuid) -> Result<(), ApiError> {
    match managed_kind(&st.pool, id).await {
        Ok(None) => Ok(()),
        Ok(Some(Managed::Database)) => Err(ApiError::MANAGED_DATABASE),
        Ok(Some(Managed::Stack)) => Err(ApiError::STACK_APP),
        Err(e) => {
            tracing::error!("api: managed app check failed: {e}");
            Err(ApiError::INTERNAL)
        }
    }
}

/// Why a deployment failed: its error text and the end of its log. Guarded and audited like
/// the app's logs, and passed through the log redaction again.
async fn deployment_log_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path((id, dep)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let (id, dep) = (parse_id(&id)?, parse_id(&dep)?);
    let resource = format!("app:{id}");
    allow(&st, &p, Action::ViewLogs, &resource).await?;
    load_app(&st, &p, id).await?;
    let deps = apps::list_deployments(&st.pool, id, DEPLOYMENT_LOOKUP)
        .await
        .map_err(|e| {
            tracing::error!("api: list deployments failed: {e}");
            ApiError::INTERNAL
        })?;
    let d = deps
        .iter()
        .find(|d| d.id == dep)
        .ok_or(ApiError::NOT_FOUND)?;
    audit_token(
        &st,
        &p,
        actions::LOGS_DOWNLOAD,
        &resource,
        Outcome::Success,
        json!({ "deployment": dep.to_string() }),
    )
    .await;
    let clean = |l: &str| qalaa_core::logging::redact(l).into_owned();
    let all: Vec<&str> = d.logs.as_deref().unwrap_or_default().lines().collect();
    let skipped = all.len().saturating_sub(DEPLOY_LOG_LINES);
    Ok(ok(json!({
        "deployment": dep.to_string(),
        "error": d.error.as_deref().map(clean),
        "truncated": skipped > 0,
        "lines": all[skipped..].iter().map(|l| clean(l)).collect::<Vec<_>>(),
    })))
}

async fn deploy_post(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let id = parse_id(&id)?;
    let resource = format!("app:{id}");
    allow(&st, &p, Action::ManageApps, &resource).await?;
    let req = parse_object(&body, &["digest", "idempotency_key"])?;
    let digest = Digest::parse(required_str(&req, "digest")?.trim())
        .map_err(|_| ApiError::INVALID_DIGEST)?;
    let key = pick_key(
        idempotency_header(&headers),
        str_field(&req, "idempotency_key")?,
    )?;
    let (app, server) = load_app(&st, &p, id).await?;
    refuse_managed(&st, id).await?;
    // The same rules as the deploy button. A token cannot override a freeze window.
    match approvals::check(
        &st,
        id,
        &digest,
        p.user,
        Some((p.user, p.role)),
        false,
        &key,
    )
    .await
    {
        Ok(Verdict::Go) => {}
        Ok(Verdict::OtherPending) => return Err(ApiError::OTHER_PENDING),
        Ok(Verdict::Frozen) => return Err(ApiError::FROZEN),
        Ok(Verdict::Pending(_)) => return Err(ApiError::APPROVAL_REQUIRED),
        Err(e) => {
            tracing::error!("api: deploy rules check failed: {e}");
            return Err(ApiError::INTERNAL);
        }
    }
    match apps::begin_deployment(&st.pool, id, digest.as_str(), &key, p.user).await {
        Ok(Begin::Started(dep)) => {
            audit_token(
                &st,
                &p,
                actions::DEPLOY_START,
                &resource,
                Outcome::Success,
                json!({ "deployment": dep.to_string(), "digest": digest.as_str() }),
            )
            .await;
            let job = Job {
                app,
                server,
                dep,
                digest,
                actor: Some((p.user, p.role)),
                rollback_of: None,
            };
            tokio::spawn(run_job(st.clone(), job));
            Ok(accepted(dep, false))
        }
        Ok(Begin::Replay(dep)) => Ok(accepted(dep, true)),
        Ok(Begin::KeyReuse) => Err(ApiError::KEY_REUSED),
        Ok(Begin::Busy) => Err(ApiError::BUSY),
        Err(e) => {
            tracing::error!("api: begin deployment failed: {e}");
            Err(ApiError::INTERNAL)
        }
    }
}

async fn rollback_post(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let p = authenticate(&st, &headers, peer).await?;
    let id = parse_id(&id)?;
    let resource = format!("app:{id}");
    allow(&st, &p, Action::ManageApps, &resource).await?;
    let req = parse_object(&body, &["deployment", "idempotency_key"])?;
    let target =
        Uuid::parse_str(required_str(&req, "deployment")?.trim()).map_err(|_| ApiError::INVALID)?;
    let key = pick_key(
        idempotency_header(&headers),
        str_field(&req, "idempotency_key")?,
    )?;
    let (app, server) = load_app(&st, &p, id).await?;
    refuse_managed(&st, id).await?;
    let targets = apps::list_rollback_targets(&st.pool, id, 50)
        .await
        .map_err(|e| {
            tracing::error!("api: list rollback targets failed: {e}");
            ApiError::INTERNAL
        })?;
    // The digest comes from the saved row, never from the request.
    let row =
        apps::pick_rollback(&targets, target, &app.pinned_digest).ok_or(ApiError::BAD_ROLLBACK)?;
    let digest = Digest::parse(&row.digest).map_err(|_| {
        tracing::error!("api: saved digest of deployment {target} is not valid");
        ApiError::INTERNAL
    })?;
    match apps::begin_rollback(&st.pool, id, digest.as_str(), &key, p.user, target).await {
        Ok(Begin::Started(dep)) => {
            audit_token(
                &st,
                &p,
                actions::ROLLBACK_START,
                &resource,
                Outcome::Success,
                json!({ "deployment": dep.to_string(), "rollback_of": target.to_string(), "digest": digest.as_str() }),
            )
            .await;
            let job = Job {
                app,
                server,
                dep,
                digest,
                actor: Some((p.user, p.role)),
                rollback_of: Some(target),
            };
            tokio::spawn(run_job(st.clone(), job));
            Ok(accepted(dep, false))
        }
        Ok(Begin::Replay(dep)) => Ok(accepted(dep, true)),
        Ok(Begin::KeyReuse) => Err(ApiError::KEY_REUSED),
        Ok(Begin::Busy) => Err(ApiError::BUSY),
        Err(e) => {
            tracing::error!("api: begin rollback failed: {e}");
            Err(ApiError::INTERNAL)
        }
    }
}

/// The API routes. They are nested under `/api/v1`, so the JSON fallback and the response
/// layer apply to that prefix only and the panel keeps its own pages and headers.
pub fn routes() -> Router<AppState> {
    let v1 = Router::new()
        .route("/apps", get(list_get))
        .route("/apps/{id}", get(app_get))
        .route("/apps/{id}/logs", get(logs_get))
        .route("/apps/{id}/deploy", post(deploy_post))
        .route("/apps/{id}/rollback", post(rollback_post))
        .route("/apps/{id}/deployments/{dep}", get(deployment_get))
        .route("/apps/{id}/deployments/{dep}/log", get(deployment_log_get))
        .fallback(unknown)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(finish));
    let metrics = Router::new()
        .route("/metrics", get(metrics_get))
        // route_layer, not layer: a layer would also wrap this router's fallback, and the
        // merge would then give every unknown panel path the JSON error shape.
        .route_layer(middleware::map_response(finish));
    Router::new().nest("/api/v1", v1).merge(metrics)
}

/// Prometheus text. Same bearer-token check as `/api/v1`; it names every server and app, so
/// a token limited to some apps is refused.
async fn metrics_get(
    State(st): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    use qalaa_core::monitor::prom::{self, LatestSample, Names};
    use qalaa_core::monitor::store as mstore;

    let p = authenticate(&st, &headers, peer).await?;
    allow(&st, &p, Action::ViewMonitoring, "metrics").await?;
    if p.scope.is_limited() {
        return Err(ApiError::FORBIDDEN);
    }
    let internal = |what: &str, e: sqlx::Error| {
        tracing::error!("metrics: {what} failed: {e}");
        ApiError::INTERNAL
    };
    let servers = store::list_server_records(&st.pool)
        .await
        .map_err(|e| internal("servers", e))?;
    let app_list = apps::list_apps(&st.pool)
        .await
        .map_err(|e| internal("apps", e))?;
    let latest = mstore::latest(&st.pool)
        .await
        .map_err(|e| internal("samples", e))?;
    let mut counts = mstore::panel_counts(&st.pool)
        .await
        .map_err(|e| internal("counts", e))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    counts.monitor_age_secs = st.monitor_age(now).map(|s| s as f64);
    let names = Names {
        servers: servers.into_iter().map(|s| (s.id, s.name)).collect(),
        apps: app_list
            .into_iter()
            .map(|a| (a.id, (a.name, a.server_id)))
            .collect(),
    };
    let samples: Vec<LatestSample> = latest
        .into_iter()
        .map(|l| LatestSample {
            target: l.target,
            metric: l.metric,
            value: l.value,
            age_secs: l.age_secs,
        })
        .collect();
    let body = prom::render(&samples, &names, &counts);
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_have_one_stable_shape_without_detail() {
        let v = error_json("forbidden", "nope");
        assert_eq!(
            v,
            json!({ "error": { "code": "forbidden", "message": "nope" } })
        );
        for e in [
            ApiError::UNAUTHORIZED,
            ApiError::FORBIDDEN,
            ApiError::NOT_FOUND,
            ApiError::INVALID,
            ApiError::BUSY,
            ApiError::INTERNAL,
        ] {
            assert!(!e.code.is_empty() && !e.message.is_empty());
            assert!(e.code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
        assert_eq!(ApiError::UNAUTHORIZED.status, StatusCode::UNAUTHORIZED);
        assert_eq!(ApiError::INTERNAL.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn router_errors_are_mapped_to_our_codes() {
        assert_eq!(generic(StatusCode::NOT_FOUND).code, "not_found");
        assert_eq!(
            generic(StatusCode::METHOD_NOT_ALLOWED).code,
            "method_not_allowed"
        );
        assert_eq!(
            generic(StatusCode::PAYLOAD_TOO_LARGE).code,
            "payload_too_large"
        );
        assert_eq!(
            generic(StatusCode::UNSUPPORTED_MEDIA_TYPE).code,
            "invalid_request"
        );
        assert_eq!(generic(StatusCode::BAD_GATEWAY).code, "internal_error");
    }

    #[test]
    fn idempotency_key_comes_from_header_then_body_then_random() {
        assert_eq!(
            pick_key(Some("header-key-1"), Some("body-key-12".into())).unwrap(),
            "header-key-1"
        );
        assert_eq!(
            pick_key(None, Some("body-key-12".into())).unwrap(),
            "body-key-12"
        );
        assert!(pick_key(None, None).unwrap().len() >= 43);
        assert!(pick_key(Some("short"), None).is_err());
        assert!(pick_key(Some("has space in it"), None).is_err());
        assert!(pick_key(Some(&"x".repeat(129)), None).is_err());
    }

    #[test]
    fn bodies_with_unknown_fields_or_bad_json_are_refused() {
        let keys = ["digest", "idempotency_key"];
        let ok = parse_object(br#"{"digest":"sha256:ab"}"#, &keys).unwrap();
        assert_eq!(required_str(&ok, "digest").unwrap(), "sha256:ab");
        assert_eq!(str_field(&ok, "idempotency_key").unwrap(), None);
        assert!(parse_object(br#"{"digest":"x","extra":1}"#, &keys).is_err());
        assert!(parse_object(b"not json", &keys).is_err());
        assert!(parse_object(b"[]", &keys).is_err());
        let empty = parse_object(b"{}", &keys).unwrap();
        assert!(required_str(&empty, "digest").is_err());
        let num = parse_object(br#"{"digest":5}"#, &keys).unwrap();
        assert!(required_str(&num, "digest").is_err());
        assert!(parse_object(&vec![b' '; MAX_JSON + 1], &keys).is_err());
    }

    #[test]
    fn the_name_filter_is_an_exact_match() {
        assert!(name_matches("web", None));
        assert!(name_matches("web", Some("web")));
        for other in ["we", "web2", "WEB", "", " web", "web%20", "w;eb", "\u{648}"] {
            assert!(!name_matches("web", Some(other)), "{other:?}");
        }
    }

    #[test]
    fn log_lines_are_returned_as_data_one_per_line() {
        let v = lines_json("a <b>x</b>\r\nsecond\n\nlast");
        assert_eq!(v, json!(["a <b>x</b>", "second", "", "last"]));
        assert_eq!(lines_json(""), json!([]));
    }

    #[test]
    fn the_log_tail_error_names_the_same_cap_as_the_page() {
        assert_eq!(ApiError::INVALID_TAIL.code, "invalid_request");
        assert_eq!(ApiError::INVALID_TAIL.status, StatusCode::BAD_REQUEST);
        assert!(
            ApiError::INVALID_TAIL
                .message
                .contains(&qalaa_ssh::LOG_TAIL_MAX.to_string())
        );
        assert!(parse_tail(Some("0")).is_none() && parse_tail(Some("2001")).is_none());
        assert!(parse_tail(Some("abc")).is_none() && parse_tail(Some("-1")).is_none());
        assert_eq!(parse_tail(Some("50")), Some(50));
    }

    #[test]
    fn app_json_hides_the_environment() {
        let a = AppRecord {
            id: Uuid::new_v4(),
            name: "web".into(),
            server_id: Uuid::new_v4(),
            server_name: "s1".into(),
            image_repo: "ghcr.io/x/web".into(),
            pinned_digest: String::new(),
            internal_port: 3000,
            health_path: "/".into(),
            env_enc: vec![1, 2, 3],
            current_container: None,
        };
        let v = app_json(&a, None);
        assert_eq!(v["status"], "none");
        assert!(v["digest"].is_null());
        assert!(v.get("env_enc").is_none() && v.get("internal_port").is_none());
        let v = app_json(&a, Some(DeployStatus::Succeeded));
        assert_eq!(v["status"], "succeeded");
    }
}
