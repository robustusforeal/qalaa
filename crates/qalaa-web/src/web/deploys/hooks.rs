//! `POST /hooks/git/<app>`: the push webhook for GitHub, Gitea/Forgejo and GitLab. It has no
//! session and no CSRF token, so the HMAC signature (or GitLab's secret token) is the only
//! thing that lets a request in, and it is checked before any
//! other work. Order: rate limit, find the app, verify the signature in constant time,
//! pick the event, decide whether the push is for the app's branch, reject a replayed
//! delivery id, queue a build. The handler only queues; the worker does the build. A pull
//! request event goes to `previews.rs` once the same signature check has passed.

use std::net::SocketAddr;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::build::store::{self as builds, Enqueued};
use qalaa_core::build::{Branch, PushDecision, decide_push};
use qalaa_core::deploy::AppName;
use qalaa_core::hook::{EventKind, identify};
use qalaa_core::previews::is_preview;

use uuid::Uuid;

use crate::web::actions;
use crate::web::common::audit;
use crate::web::ctx::pick_ip;
use crate::web::deploys::previews;
use crate::web::state::AppState;

type Reply = (StatusCode, &'static str);

const BAD_SIGNATURE: Reply = (StatusCode::UNAUTHORIZED, "bad signature");

/// A delivery id as the git host sends it: a UUID. Anything odd is refused, because the
/// value is stored and used as the replay key.
fn delivery_ok(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn git_post(
    State(st): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(app_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let ip = pick_ip(
        &headers,
        peer.map(|Extension(ConnectInfo(a))| a.ip()),
        st.cfg.trust_proxy,
    );
    // The slot is taken before anything is checked and given back after a verified
    // delivery, so a burst of bad guesses cannot slip through a check-then-count gap.
    if let Acquire::Blocked { first } = st.limits.hook.try_acquire(&ip, Instant::now()) {
        if first {
            audit(
                &st,
                None,
                actions::HOOK_REJECTED,
                "hooks",
                Outcome::Denied,
                serde_json::json!({ "reason": "rate_limited", "ip": ip }),
            )
            .await;
        }
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }

    // Unknown and invalid names answer exactly like a bad signature, so the status
    // does not reveal which app names exist. The limiter slot stays taken.
    let Ok(name) = AppName::parse(&app_name) else {
        return BAD_SIGNATURE;
    };
    let cfg = match builds::get_config_by_app_name(&st.pool, name.as_str()).await {
        Ok(Some(c)) => c,
        Ok(None) => return BAD_SIGNATURE,
        Err(e) => {
            tracing::error!("hook: load build settings failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let resource = format!("app:{}", cfg.app_id);
    // A preview has no webhook of its own: it answers like an unknown name.
    match is_preview(&st.pool, cfg.app_id).await {
        Ok(false) => {}
        Ok(true) => return BAD_SIGNATURE,
        Err(e) => {
            tracing::error!("hook: preview check failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    }
    let secret = match builds::open_hook_secret(&st.vault, cfg.app_id, &cfg.hook_secret_enc) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("hook: cannot open the secret of app {}: {e}", cfg.app_id);
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    // The host (GitHub, Gitea, GitLab) is read from the headers by one fixed rule, and the
    // credential of that host alone is checked. A request with none is a bad signature.
    // Presence and readability are kept apart: an unreadable credential still decides.
    let incoming = identify(|n| headers.get(n).map(|v| v.to_str().ok()));
    let Some(incoming) = incoming.filter(|i| i.verified(secret.expose().as_bytes(), &body)) else {
        audit(
            &st,
            None,
            actions::HOOK_REJECTED,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "reason": "bad_signature", "ip": ip }),
        )
        .await;
        return BAD_SIGNATURE;
    };
    st.limits.hook.refund(&ip);

    let kind = incoming.kind();
    match kind {
        EventKind::Ping => return (StatusCode::OK, "pong"),
        EventKind::Push | EventKind::PullRequest => {}
        EventKind::Other => return (StatusCode::ACCEPTED, "event ignored"),
    }
    if !header(&headers, "content-type").is_some_and(|c| c.starts_with("application/json")) {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "send application/json");
    }
    if kind == EventKind::PullRequest {
        let Some(delivery) = incoming.delivery.filter(|d| delivery_ok(d)) else {
            return (StatusCode::BAD_REQUEST, "missing delivery id");
        };
        return previews::handle(&st, &cfg, incoming.host, &body, delivery).await;
    }
    let Ok(branch) = Branch::parse(&cfg.branch) else {
        tracing::error!("hook: stored branch of app {} is invalid", cfg.app_id);
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let sha = match decide_push(&body, &branch) {
        PushDecision::Build(sha) => sha,
        PushDecision::OtherBranch | PushDecision::Deleted => {
            return (StatusCode::ACCEPTED, "branch ignored");
        }
        PushDecision::Invalid => return (StatusCode::BAD_REQUEST, "bad payload"),
    };
    let Some(delivery) = incoming.delivery.filter(|d| delivery_ok(d)) else {
        return (StatusCode::BAD_REQUEST, "missing delivery id");
    };

    match builds::enqueue(
        &st.pool,
        cfg.app_id,
        sha.as_str(),
        "webhook",
        delivery,
        None,
    )
    .await
    {
        Ok(Enqueued::Queued(id)) => {
            audit(
                &st,
                None,
                actions::BUILD_ENQUEUE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "build": id, "commit": sha.as_str(), "source": "webhook",
                    "host": incoming.host.as_str(),
                }),
            )
            .await;
            supersede(&st, cfg.app_id, id).await;
            st.wake.build.notify_one();
            (StatusCode::ACCEPTED, "queued")
        }
        Ok(Enqueued::Replay(_)) => (StatusCode::OK, "replay"),
        Ok(Enqueued::Full) => (StatusCode::TOO_MANY_REQUESTS, "build queue is full"),
        Err(e) => {
            tracing::error!("hook: enqueue failed: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// A newer push replaces the webhook builds still waiting, so stale commits are not built
/// and deployed one after another. A failure only leaves them queued.
pub(in crate::web) async fn supersede(st: &AppState, app: Uuid, newest: Uuid) {
    match builds::supersede_queued(&st.pool, app, newest).await {
        Ok(skipped) => {
            for build in skipped {
                audit(
                    st,
                    None,
                    actions::BUILD_SUPERSEDE,
                    &format!("app:{app}"),
                    Outcome::Success,
                    serde_json::json!({ "build": build, "by": newest }),
                )
                .await;
            }
        }
        Err(e) => tracing::error!("older queued builds of app {app} not skipped: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_ids_are_plain() {
        assert!(delivery_ok("72d3162e-cc78-11e3-81ab-4c9367dc0958"));
        assert!(delivery_ok("manual:abc_1.2"));
        for bad in ["", "a b", "a/b", "a;b", "a\nb", &"x".repeat(129)] {
            assert!(!delivery_ok(bad), "{bad:?}");
        }
    }
}
