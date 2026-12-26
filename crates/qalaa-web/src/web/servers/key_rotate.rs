//! Rotating the panel's SSH key from the key page. The Owner creates a new key that waits
//! beside the active one, authorizes it on the servers, tests a connection to each server
//! with it, and only then switches. The switch is one rename, so a failed switch leaves the
//! old key active. Every step needs the Owner and a recent re-authentication. No key
//! material reaches a log, an audit row or an error: only counts do.

use crate::html;
use crate::web::markup::Markup;
use std::path::PathBuf;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::i18n::t;
use qalaa_core::runtime::{Runtime, RuntimeError};
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{KeyFiles, SshDocker, SshTarget};
use serde::Deserialize;
use tokio::sync::MutexGuard;

use crate::web::actions;
use crate::web::backups::restore::owner_gate;
use crate::web::common::{audit, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{esc, form, page, redirect, submit};
use crate::web::servers::server_pages::authorize_command;
use crate::web::state::AppState;

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_PAGE: &str = "/servers/key";
const RESOURCE: &str = "ssh_key";
const TITLE: &str = "servers.key_rotate.title";

/// What one server said to the new key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Accepted,
    Rejected,
    HostKey,
    Unreachable,
}

impl Verdict {
    fn label_key(self) -> &'static str {
        match self {
            Self::Accepted => "servers.key_rotate.accepted",
            Self::Rejected => "servers.key_rotate.rejected",
            Self::HostKey => "servers.key_rotate.hostkey",
            Self::Unreachable => "servers.key_rotate.unreachable",
        }
    }
}

/// `None` is a timeout. An answer from the docker command, even a failing one, means the
/// server let the key in.
fn classify<T>(r: Option<Result<T, RuntimeError>>) -> Verdict {
    match r {
        Some(Ok(_) | Err(RuntimeError::Command(_))) => Verdict::Accepted,
        Some(Err(RuntimeError::HostKey(_))) => Verdict::HostKey,
        Some(Err(RuntimeError::Connection(m))) if m == qalaa_ssh::AUTH_REJECTED => {
            Verdict::Rejected
        }
        Some(Err(RuntimeError::Connection(_))) | None => Verdict::Unreachable,
    }
}

async fn probe(rec: ServerRecord, key: KeyFiles) -> Verdict {
    let docker = SshDocker::new(
        SshTarget {
            host: rec.host,
            port: rec.port,
            user: rec.ssh_user,
            pinned_fingerprint: rec.host_key_fingerprint,
        },
        key,
    );
    classify(
        tokio::time::timeout(PROBE_TIMEOUT, docker.engine_version())
            .await
            .ok(),
    )
}

async fn probe_all(
    st: &AppState,
    servers: Vec<ServerRecord>,
    key: &std::path::Path,
) -> Vec<(String, Verdict)> {
    let tasks: Vec<_> = servers
        .into_iter()
        .map(|r| {
            (
                r.name.clone(),
                tokio::spawn(probe(r, st.key_files(key.to_path_buf()))),
            )
        })
        .collect();
    let mut out = Vec::with_capacity(tasks.len());
    for (name, task) in tasks {
        out.push((name, task.await.unwrap_or(Verdict::Unreachable)));
    }
    out
}

fn accepted(results: &[(String, Verdict)]) -> usize {
    results
        .iter()
        .filter(|(_, v)| *v == Verdict::Accepted)
        .count()
}

/// True when both paths name the same key file: the same after resolving links, or, when a
/// file cannot be resolved, the same after dropping `.` and doubled slashes.
fn same_key(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.components().eq(b.components()),
    }
}

/// The servers that connect with the active key file: the ones a rotation affects.
async fn affected(st: &AppState) -> Option<Vec<ServerRecord>> {
    let all = match store::list_server_records(&st.pool).await {
        Ok(all) => all,
        Err(e) => {
            tracing::error!("key rotation: servers not read: {e}");
            return None;
        }
    };
    let active = st.cfg.ssh_key_path.clone();
    let picked = tokio::task::spawn_blocking(move || {
        all.into_iter()
            .filter(|r| same_key(std::path::Path::new(&r.ssh_key_path), &active))
            .collect()
    })
    .await;
    match picked {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::error!("key rotation: servers not matched: {e}");
            None
        }
    }
}

/// Public line of the staged key, if one waits.
async fn staged_line(active: PathBuf) -> std::io::Result<Option<String>> {
    tokio::task::spawn_blocking(move || qalaa_ssh::staged_public_line(&active))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

/// One rotation step at a time: check-then-write happens under this lock.
fn lock<'a>(st: &'a AppState, cx: &Ctx) -> Result<MutexGuard<'a, ()>, Response> {
    st.key_rotation
        .try_lock()
        .map_err(|_| refused(cx, StatusCode::CONFLICT, "servers.key_rotate.err_busy"))
}

fn results_list(l: qalaa_core::i18n::Locale, results: &[(String, Verdict)]) -> Markup {
    let items: Markup = results
        .iter()
        .map(|(name, v)| html!("<li>{}: {}</li>", esc(name), esc(&t(l, v.label_key()))))
        .collect::<Markup>();
    html!("<ul>{items}</ul>", items = items)
}

fn done_page(cx: &Ctx, status: StatusCode, message_key: &str, extra: &Markup) -> Response {
    let l = cx.locale;
    let body = html!(
        "<p>{}</p>{extra}<p><a href=\"{KEY_PAGE}\">{}</a></p>",
        esc(&t(l, message_key)),
        esc(&t(l, "servers.key_title")),
        extra = extra,
        KEY_PAGE = KEY_PAGE,
    );
    page(l, status, TITLE, &nav(cx), &body)
}

/// The rotation block of the key page. `servers` is how many servers use the active key;
/// `staged` is the public line of the waiting key, if there is one.
pub(in crate::web) fn section(cx: &Ctx, servers: usize, staged: Option<&str>) -> Markup {
    let l = cx.locale;
    let mut out = html!(
        "<h2>{}</h2><p>{}</p><p>{} {servers}</p>",
        esc(&t(l, TITLE)),
        esc(&t(l, "servers.key_rotate.intro")),
        esc(&t(l, "servers.key_rotate.servers")),
        servers = servers,
    );
    let Some(line) = staged else {
        let confirm = html!(
            "<p><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> {} {servers}</label></p>{}",
            esc(&t(l, "servers.key_rotate.confirm")),
            submit(l, "servers.key_rotate.create"),
            servers = servers,
        );
        out.push(form("/servers/key/new", &cx.csrf, &confirm));
        return out;
    };
    out.push(html!(
        "<h2>{}</h2><p>{}</p><p><code dir=\"ltr\">{}</code></p><pre dir=\"ltr\"><code>{}</code></pre>",
        esc(&t(l, "servers.key_rotate.staged_title")),
        esc(&t(l, "servers.key_rotate.staged_intro")),
        esc(line),
        esc(&authorize_command(line)),
    ));
    out.push(form(
        "/servers/key/test",
        &cx.csrf,
        &submit(l, "servers.key_rotate.test"),
    ));
    let switch = html!(
        "<p><label><input type=\"checkbox\" name=\"force\" value=\"yes\"> {}</label></p>{}",
        esc(&t(l, "servers.key_rotate.force")),
        submit(l, "servers.key_rotate.switch"),
    );
    out.push(form("/servers/key/switch", &cx.csrf, &switch));
    out.push(form(
        "/servers/key/discard",
        &cx.csrf,
        &submit(l, "servers.key_rotate.discard"),
    ));
    out
}

/// What the key page needs for the Owner: the affected count and the waiting key.
pub(in crate::web) async fn section_for(st: &AppState, cx: &Ctx) -> Markup {
    let count = affected(st).await.map_or(0, |v| v.len());
    let staged = staged_line(st.cfg.ssh_key_path.clone())
        .await
        .unwrap_or_else(|e| {
            tracing::error!("key rotation: staged key not read: {e}");
            None
        });
    section(cx, count, staged.as_deref())
}

#[derive(Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    confirm: String,
}

#[derive(Deserialize)]
pub struct SwitchForm {
    #[serde(default)]
    force: String,
}

pub async fn create_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let a = match owner_gate(&st, &cx, RESOURCE, KEY_PAGE).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if f.confirm != "yes" {
        return refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "servers.key_rotate.err_confirm",
        );
    }
    let _guard = match lock(&st, &cx) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let count = affected(&st).await.map_or(0, |v| v.len());
    let active = st.cfg.ssh_key_path.clone();
    let pass = st.cfg.ssh_key_passphrase_file.clone();
    let made =
        tokio::task::spawn_blocking(move || qalaa_ssh::create_staged_key(&active, pass.as_deref()))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    let (outcome, response) = match made {
        Ok(_) => (Outcome::Success, redirect(KEY_PAGE)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (
            Outcome::Failure,
            refused(&cx, StatusCode::CONFLICT, "servers.key_rotate.err_exists"),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
            Outcome::Failure,
            refused(
                &cx,
                StatusCode::CONFLICT,
                "servers.key_rotate.err_no_active",
            ),
        ),
        Err(e) => (
            Outcome::Failure,
            internal(
                cx.locale,
                format_args!("key rotation: new key not created: {e}"),
            ),
        ),
    };
    audit(
        &st,
        who(a),
        actions::SSH_KEY_ROTATE_CREATE,
        RESOURCE,
        outcome,
        serde_json::json!({ "servers": count }),
    )
    .await;
    response
}

pub async fn test_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match owner_gate(&st, &cx, RESOURCE, KEY_PAGE).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let _guard = match lock(&st, &cx) {
        Ok(g) => g,
        Err(r) => return r,
    };
    match staged_line(st.cfg.ssh_key_path.clone()).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return refused(
                &cx,
                StatusCode::CONFLICT,
                "servers.key_rotate.err_no_staged",
            );
        }
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("key rotation: staged key not read: {e}"),
            );
        }
    }
    let Some(servers) = affected(&st).await else {
        return internal(cx.locale, "servers for key rotation not read");
    };
    let results = probe_all(&st, servers, &qalaa_ssh::staged_path(&st.cfg.ssh_key_path)).await;
    audit(
        &st,
        who(a),
        actions::SSH_KEY_ROTATE_TEST,
        RESOURCE,
        Outcome::Success,
        serde_json::json!({ "servers": results.len(), "accepted": accepted(&results) }),
    )
    .await;
    done_page(
        &cx,
        StatusCode::OK,
        "servers.key_rotate.tested",
        &results_list(cx.locale, &results),
    )
}

pub async fn switch_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<SwitchForm>,
) -> Response {
    let a = match owner_gate(&st, &cx, RESOURCE, KEY_PAGE).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let _guard = match lock(&st, &cx) {
        Ok(g) => g,
        Err(r) => return r,
    };
    match staged_line(st.cfg.ssh_key_path.clone()).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return refused(
                &cx,
                StatusCode::CONFLICT,
                "servers.key_rotate.err_no_staged",
            );
        }
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("key rotation: staged key not read: {e}"),
            );
        }
    }
    let Some(servers) = affected(&st).await else {
        return internal(cx.locale, "servers for key rotation not read");
    };
    // Tested again now, under the lock: an earlier test says nothing about this moment.
    let results = probe_all(&st, servers, &qalaa_ssh::staged_path(&st.cfg.ssh_key_path)).await;
    let ok = accepted(&results);
    let all_ok = ok == results.len();
    let forced = f.force == "yes" && !all_ok;
    let detail = serde_json::json!({ "servers": results.len(), "accepted": ok, "forced": forced });
    if !all_ok && !forced {
        audit(
            &st,
            who(a),
            actions::SSH_KEY_ROTATE_SWITCH,
            RESOURCE,
            Outcome::Failure,
            detail,
        )
        .await;
        return done_page(
            &cx,
            StatusCode::CONFLICT,
            "servers.key_rotate.err_not_accepted",
            &results_list(cx.locale, &results),
        );
    }
    let active = st.cfg.ssh_key_path.clone();
    let switched = tokio::task::spawn_blocking(move || qalaa_ssh::switch_to_staged_key(&active))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = switched {
        tracing::error!("key rotation: switch failed, the old key stays: {e}");
        audit(
            &st,
            who(a),
            actions::SSH_KEY_ROTATE_SWITCH,
            RESOURCE,
            Outcome::Failure,
            detail,
        )
        .await;
        return refused(
            &cx,
            StatusCode::INTERNAL_SERVER_ERROR,
            "servers.key_rotate.err_switch",
        );
    }
    audit(
        &st,
        who(a),
        actions::SSH_KEY_ROTATE_SWITCH,
        RESOURCE,
        Outcome::Success,
        detail,
    )
    .await;
    done_page(
        &cx,
        StatusCode::OK,
        "servers.key_rotate.switched",
        &results_list(cx.locale, &results),
    )
}

pub async fn discard_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match owner_gate(&st, &cx, RESOURCE, KEY_PAGE).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let _guard = match lock(&st, &cx) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let active = st.cfg.ssh_key_path.clone();
    let removed = tokio::task::spawn_blocking(move || qalaa_ssh::discard_staged_key(&active))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    let (outcome, response) = match removed {
        Ok(true) => (Outcome::Success, redirect(KEY_PAGE)),
        Ok(false) => (
            Outcome::Failure,
            refused(
                &cx,
                StatusCode::CONFLICT,
                "servers.key_rotate.err_no_staged",
            ),
        ),
        Err(e) => (
            Outcome::Failure,
            internal(
                cx.locale,
                format_args!("key rotation: staged key not removed: {e}"),
            ),
        ),
    };
    audit(
        &st,
        who(a),
        actions::SSH_KEY_ROTATE_DISCARD,
        RESOURCE,
        outcome,
        serde_json::json!({}),
    )
    .await;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(m: &str) -> Option<Result<(), RuntimeError>> {
        Some(Err(RuntimeError::Connection(m.into())))
    }

    #[test]
    fn a_server_that_answers_has_accepted_the_key() {
        assert_eq!(classify(Some(Ok(()))), Verdict::Accepted);
        let failed: Option<Result<(), RuntimeError>> =
            Some(Err(RuntimeError::Command("docker is down".into())));
        assert_eq!(classify(failed), Verdict::Accepted);
    }

    #[test]
    fn a_refused_key_is_told_apart_from_an_unreachable_host() {
        assert_eq!(classify(conn(qalaa_ssh::AUTH_REJECTED)), Verdict::Rejected);
        assert_eq!(classify(conn("connection refused")), Verdict::Unreachable);
        assert_eq!(classify::<()>(None), Verdict::Unreachable);
        let host: Option<Result<(), RuntimeError>> =
            Some(Err(RuntimeError::HostKey("changed".into())));
        assert_eq!(classify(host), Verdict::HostKey);
    }

    #[test]
    fn equivalent_paths_name_the_same_key() {
        use std::path::Path;
        let a = Path::new("/no/such/dir/ssh/target_ed25519");
        assert!(same_key(Path::new("/no/such/dir/ssh/./target_ed25519"), a));
        assert!(same_key(Path::new("/no/such/dir//ssh/target_ed25519"), a));
        assert!(!same_key(Path::new("/no/such/dir/ssh/other"), a));
    }

    #[test]
    fn the_switch_needs_every_server_to_accept() {
        let all = vec![
            ("a".to_owned(), Verdict::Accepted),
            ("b".to_owned(), Verdict::Accepted),
        ];
        assert_eq!(accepted(&all), all.len());
        let some = vec![
            ("a".to_owned(), Verdict::Accepted),
            ("b".to_owned(), Verdict::Rejected),
        ];
        assert_ne!(accepted(&some), some.len());
        // No server uses the key: nothing can refuse it.
        assert_eq!(accepted(&[]), 0);
    }
}
