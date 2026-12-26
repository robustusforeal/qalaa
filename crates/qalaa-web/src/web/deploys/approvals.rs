//! Approval and freeze windows for deploys. Per app, the Owner can require that a second
//! user approves a deploy before it starts, and can freeze deploys at set times (UTC). During
//! a freeze only the Owner can deploy, by asking for the override on the deploy form. The
//! deploy button, the API and the build worker all go through `check`, so no path skips the
//! rules. Rollbacks are not held back: they are how a bad release is undone. Every request,
//! approval, refusal, override and refused deploy is audited.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, Begin};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::deploy::Digest;
use qalaa_core::deploy::gate::{self as deploy_gate, Gate, Policy};
use qalaa_core::deploy::gate_store::{self as gate_store, Approval, Decided, Requested};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::apps::app_pages::short;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::deploys::deploy::{Job, refused, run_job};
use crate::web::html::{alert, app_done, esc, field, form, submit, time};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

/// What a deploy request may do now.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::web) enum Verdict {
    /// Start it.
    Go,
    /// A freeze window refuses it.
    Frozen,
    /// It waits for a second person; the id is the request.
    Pending(Uuid),
    /// The app already has a request waiting for another digest. It is not replaced and this
    /// one is not queued: decide the first, then ask again.
    OtherPending,
}

/// The one gate every way of starting a deploy passes. It audits what it decides, except a
/// plain `Go`, which the caller audits as the deploy start. `key` is the idempotency key the
/// deploy will start under: a retry whose deploy already exists goes straight to the replay,
/// and an approved request starts under the key of the request that asked.
pub(in crate::web) async fn check(
    st: &AppState,
    app: Uuid,
    digest: &Digest,
    user: Uuid,
    actor: Option<(Uuid, Role)>,
    override_asked: bool,
    key: &str,
) -> Result<Verdict, sqlx::Error> {
    if apps::key_used(&st.pool, app, key).await? {
        return Ok(Verdict::Go);
    }
    let policy = gate_store::get_policy(&st.pool, app).await?;
    let owner = actor.is_some_and(|(_, r)| r == Role::Owner);
    let resource = format!("app:{app}");
    match deploy_gate::decide(&policy, now_secs(), owner, override_asked) {
        Gate::Run => Ok(Verdict::Go),
        Gate::RunOverride => {
            audit(
                st,
                actor,
                actions::DEPLOY_OVERRIDE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "digest": digest.as_str() }),
            )
            .await;
            Ok(Verdict::Go)
        }
        Gate::Frozen => {
            audit(
                st,
                actor,
                actions::DEPLOY_REFUSED,
                &resource,
                Outcome::Denied,
                serde_json::json!({ "digest": digest.as_str(), "reason": "freeze" }),
            )
            .await;
            Ok(Verdict::Frozen)
        }
        Gate::Approval { override_freeze } => {
            let asked = gate_store::request(
                &st.pool,
                app,
                digest.as_str(),
                user,
                policy.approval_hours,
                override_freeze,
                key,
            )
            .await?;
            let (id, new) = match asked {
                Requested::New(id) => (id, true),
                Requested::Existing(id) => (id, false),
                Requested::Different(_) => return Ok(Verdict::OtherPending),
            };
            if !new && override_freeze {
                // The Owner's override is added to the request already waiting. The requester and
                // the rule that they cannot approve it stay as they were.
                audit(
                    st,
                    actor,
                    actions::DEPLOY_OVERRIDE,
                    &resource,
                    Outcome::Success,
                    serde_json::json!({ "approval": id, "digest": digest.as_str() }),
                )
                .await;
            }
            if new {
                audit(
                    st,
                    actor,
                    actions::DEPLOY_APPROVAL_REQUEST,
                    &resource,
                    Outcome::Success,
                    serde_json::json!({
                        "approval": id, "digest": digest.as_str(), "override_freeze": override_freeze,
                    }),
                )
                .await;
            }
            Ok(Verdict::Pending(id))
        }
    }
}

// ---- the section on the app page ---------------------------------------------------

const DAYS: [&str; 7] = [
    "gate.day.mon",
    "gate.day.tue",
    "gate.day.wed",
    "gate.day.thu",
    "gate.day.fri",
    "gate.day.sat",
    "gate.day.sun",
];

fn pending_box(cx: &Ctx, app: &AppRecord, p: &Approval, me: Uuid, can_manage: bool) -> Markup {
    let l = cx.locale;
    let mut out = html!(
        "<p>{} <span class=\"mono\">{}</span> ({}: {}, {}: {})</p>",
        esc(&t(l, "gate.pending")),
        esc(short(&p.digest)),
        esc(&t(l, "gate.requested_by")),
        esc(&p.requested_by_name),
        esc(&t(l, "gate.expires")),
        time(&utc_text(p.expires_at)),
    );
    if !can_manage {
        return out;
    }
    let own = !deploy_gate::may_approve(p.requested_by, me);
    let base = format!("/apps/{}/approvals/{}", app.id, p.id);
    if own {
        out.push(html!("<p>{}</p>", esc(&t(l, "gate.own_wait"))));
    } else {
        out.push(form(
            &format!("{base}/approve"),
            &cx.csrf,
            &submit(l, "gate.approve"),
        ));
    }
    out.push(form(
        &format!("{base}/refuse"),
        &cx.csrf,
        &submit(l, "gate.refuse"),
    ));
    out
}

fn policy_form(cx: &Ctx, app: &AppRecord, p: &Policy) -> Markup {
    let l = cx.locale;
    let days: Markup = DAYS
        .iter()
        .enumerate()
        .map(|(i, key)| {
            html!(
                "<label><input type=\"checkbox\" name=\"d{i}\" value=\"on\"{}> {}</label> ",
                if p.freeze_days & (1 << i) != 0 {
                    " checked"
                } else {
                    ""
                },
                esc(&t(l, key)),
                i = i,
            )
        })
        .collect::<Markup>();
    let times = (p.freeze_days != 0).then(|| {
        (
            deploy_gate::clock_text(p.freeze_start),
            deploy_gate::clock_text(p.freeze_end),
        )
    });
    let (start, end) = times.unwrap_or_else(|| ("16:00".to_owned(), "24:00".to_owned()));
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"require\" value=\"on\"{}> {}</label></p>{}\
         <p>{}<br>{days}</p>{}{}{}",
        if p.require_approval { " checked" } else { "" },
        esc(&t(l, "gate.require")),
        field(
            l,
            "gate.hours",
            "hours",
            "number",
            &p.approval_hours.to_string(),
            "required min=\"1\" max=\"168\"",
        ),
        esc(&t(l, "gate.freeze_days")),
        field(
            l,
            "gate.freeze_start",
            "start",
            "text",
            &start,
            "maxlength=\"5\" dir=\"ltr\""
        ),
        field(
            l,
            "gate.freeze_end",
            "end",
            "text",
            &end,
            "maxlength=\"5\" dir=\"ltr\""
        ),
        submit(l, "gate.save"),
        days = days,
    );
    form(&format!("/apps/{}/deploy-policy", app.id), &cx.csrf, &inner)
}

/// True when a freeze window applies right now. An unreadable rule is an error, never "no
/// freeze": a handler that starts a deploy must refuse when it cannot tell.
pub(in crate::web) async fn frozen_now(st: &AppState, app: Uuid) -> Result<bool, sqlx::Error> {
    let p = gate_store::get_policy(&st.pool, app).await?;
    Ok(deploy_gate::frozen(&p, now_secs()))
}

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, me: &Authed) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "gate.title"));
    let (policy, pending) = match (
        gate_store::get_policy(&st.pool, app.id).await,
        gate_store::pending_for(&st.pool, app.id).await,
    ) {
        (Ok(p), Ok(w)) => (p, w),
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("deploy rules of app {} unavailable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let can_manage = policy::allowed(me.info.role, Action::ManageApps);
    let mut out = html!(
        "<h2>{title}</h2><p>{}</p>",
        esc(&t(l, "gate.intro")),
        title = title
    );
    if deploy_gate::frozen(&policy, now_secs()) {
        out.push(alert(l, "gate.frozen_now"));
    }
    if let Some(p) = &pending {
        out.push(pending_box(cx, app, p, me.info.user_id, can_manage));
    }
    if policy::allowed(me.info.role, Action::ManageDeployPolicy) {
        out.push(policy_form(cx, app, &policy));
    } else {
        let state = if policy.require_approval {
            t(l, "gate.state.approval")
        } else {
            t(l, "gate.state.open")
        };
        out.push(html!("<p>{}</p>", esc(&state)));
    }
    out
}

// ---- changing the rules ------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct PolicyForm {
    #[serde(default)]
    require: String,
    #[serde(default)]
    hours: String,
    #[serde(default)]
    d0: String,
    #[serde(default)]
    d1: String,
    #[serde(default)]
    d2: String,
    #[serde(default)]
    d3: String,
    #[serde(default)]
    d4: String,
    #[serde(default)]
    d5: String,
    #[serde(default)]
    d6: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
}

/// Input checked into the stored shape. The error is the i18n key to show.
fn validate(f: &PolicyForm) -> Result<Policy, &'static str> {
    let days = [&f.d0, &f.d1, &f.d2, &f.d3, &f.d4, &f.d5, &f.d6].map(|d| !d.is_empty());
    let (freeze_days, freeze_start, freeze_end) =
        deploy_gate::parse_window(days, &f.start, &f.end)?;
    Ok(Policy {
        require_approval: !f.require.is_empty(),
        approval_hours: deploy_gate::parse_hours(&f.hours)?,
        freeze_days,
        freeze_start,
        freeze_end,
    })
}

pub async fn policy_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PolicyForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageDeployPolicy, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let policy = match validate(&f) {
        Ok(p) => p,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match gate_store::set_policy(&st.pool, id, &policy).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_POLICY_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "require_approval": policy.require_approval,
                    "approval_hours": policy.approval_hours,
                    "freeze_days": policy.freeze_days,
                    "freeze_start": policy.freeze_start,
                    "freeze_end": policy.freeze_end,
                }),
            )
            .await;
            app_done(id, "approval_policy_saved")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("saving deploy rules of app {id} failed: {e}"),
        ),
    }
}

// ---- approving and refusing -------------------------------------------------------

#[expect(
    clippy::too_many_lines,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn approve_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, aid)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let (app, server, request) = match load(&st, &cx, id, aid).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // A freeze that began while the request waited holds it back, unless an Owner asked for
    // the override when requesting.
    let frozen = match frozen_now(&st, id).await {
        Ok(f) => f,
        Err(e) => {
            return internal(l, format_args!("deploy rules of app {id} unreadable: {e}"));
        }
    };
    if !request.override_freeze && frozen {
        audit(
            &st,
            who(a),
            actions::DEPLOY_REFUSED,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "approval": aid, "reason": "freeze" }),
        )
        .await;
        return refused(&cx, StatusCode::CONFLICT, "gate.frozen");
    }
    let digest = match Digest::parse(&request.digest) {
        Ok(d) => d,
        Err(_) => {
            return internal(
                l,
                format_args!("saved digest of approval {aid} is not valid"),
            );
        }
    };
    match gate_store::decide(&st.pool, aid, id, a.info.user_id, true).await {
        Ok(Decided::Done(done)) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_APPROVE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "approval": aid, "requested_by": done.requested_by, "digest": done.digest,
                    "override_freeze": done.override_freeze,
                }),
            )
            .await;
        }
        Ok(Decided::Own) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_APPROVE,
                &resource,
                Outcome::Denied,
                serde_json::json!({ "approval": aid, "reason": "own_request" }),
            )
            .await;
            return refused(&cx, StatusCode::FORBIDDEN, "gate.own");
        }
        Ok(Decided::NotPending) => return refused(&cx, StatusCode::CONFLICT, "gate.not_pending"),
        Ok(Decided::Missing) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("approval {aid} not decided: {e}"));
        }
    }
    // The deploy starts under the key of the request that asked, so a retry of that request
    // finds it. A request that came with no key falls back to the approval's id.
    let key = if request.idempotency_key.is_empty() {
        format!("approval-{aid}")
    } else {
        request.idempotency_key.clone()
    };
    match apps::begin_deployment(&st.pool, id, digest.as_str(), &key, request.requested_by).await {
        Ok(Begin::Started(dep)) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_START,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "deployment": dep, "digest": digest.as_str(), "approval": aid,
                }),
            )
            .await;
            // An override the Owner asked for with the request goes with the approved deploy.
            st.scan_overrides.carry(aid, dep);
            let job = Job {
                app,
                server,
                dep,
                digest,
                actor: who(a),
                rollback_of: None,
            };
            st.tasks.clone().job("deploy", run_job(st.clone(), job));
            app_done(id, "deploy_queued")
        }
        Ok(Begin::Replay(_)) => app_done(id, "deploy_queued"),
        // Approved, but another deploy holds the app: the request is used up, ask again.
        Ok(Begin::Busy | Begin::KeyReuse) => refused(&cx, StatusCode::CONFLICT, "deploy.busy"),
        Err(e) => internal(l, format_args!("begin approved deployment failed: {e}")),
    }
}

pub async fn refuse_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, aid)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match gate_store::decide(&st.pool, aid, id, a.info.user_id, false).await {
        Ok(Decided::Done(done)) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_REFUSE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "approval": aid, "requested_by": done.requested_by, "digest": done.digest,
                }),
            )
            .await;
            app_done(id, "approval_refused")
        }
        Ok(Decided::NotPending) => refused(&cx, StatusCode::CONFLICT, "gate.not_pending"),
        Ok(Decided::Missing | Decided::Own) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("approval {aid} not refused: {e}")),
    }
}

/// The app, its server and the request, for one approval.
async fn load(
    st: &AppState,
    cx: &Ctx,
    id: Uuid,
    aid: Uuid,
) -> Result<(AppRecord, store::ServerRecord, Approval), Response> {
    let l: Locale = cx.locale;
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(not_found(l)),
        Err(e) => {
            return Err(internal(l, format_args!("get app failed: {e}")));
        }
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return Err(not_found(l)),
        Err(e) => {
            return Err(internal(l, format_args!("get server failed: {e}")));
        }
    };
    match gate_store::get(&st.pool, aid).await {
        Ok(Some(r)) if r.app_id == id => Ok((app, server, r)),
        Ok(_) => Err(not_found(l)),
        Err(e) => Err(internal(l, format_args!("get approval failed: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(over: impl FnOnce(&mut PolicyForm)) -> PolicyForm {
        let mut f = PolicyForm {
            hours: "24".into(),
            ..PolicyForm::default()
        };
        over(&mut f);
        f
    }

    #[test]
    fn an_empty_form_means_no_rule_with_the_default_wait() {
        let p = validate(&form(|_| {})).unwrap();
        assert_eq!(p, Policy::default());
    }

    #[test]
    fn the_form_becomes_a_policy() {
        let p = validate(&form(|f| {
            f.require = "on".into();
            f.hours = "48".into();
            f.d4 = "on".into();
            f.start = "16:00".into();
            f.end = "24:00".into();
        }))
        .unwrap();
        assert!(p.require_approval);
        assert_eq!(
            (
                p.approval_hours,
                p.freeze_days,
                p.freeze_start,
                p.freeze_end
            ),
            (48, 16, 960, 1440)
        );
    }

    #[test]
    fn bad_input_is_refused_with_the_matching_key() {
        assert_eq!(
            validate(&form(|f| f.hours = "0".into())).unwrap_err(),
            "gate.invalid.hours"
        );
        assert_eq!(
            validate(&form(|f| {
                f.d0 = "on".into();
                f.start = "18:00".into();
                f.end = "17:00".into();
            }))
            .unwrap_err(),
            "gate.invalid.window"
        );
    }
}
