//! Delivery of monitoring alerts: email through the existing mailer, the signed webhook and
//! the chat channels. A notice is stored first (`monitor::outbox`) and one sender posts it,
//! so a slow receiver never delays the monitor, a failed send is tried again and a restart
//! loses nothing. What happened to each channel is written on the history row and into the
//! audit log.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qalaa_core::audit::{self, AuditEvent, Outcome};
use qalaa_core::monitor::channels::{self, ChannelConfig, Kind as ChanKind};
use qalaa_core::monitor::mutes;
use qalaa_core::monitor::outbox::{self, Due, Message};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::webhook::{self, AlertEvent, Resolve};
use qalaa_core::outgoing as retry;

use super::actions;
use super::alerts::{FailureAlert, Kind, MailFailure, RuleAlertText, one_line};
use super::state::AppState;

const HOOK_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the sender looks for retries that have become due.
const SENDER_TICK: Duration = Duration::from_secs(5);

/// DNS through the system resolver.
pub struct SystemResolver;

impl Resolve for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<IpAddr>> {
        if let Err(m) = qalaa_core::egress::check() {
            return Err(std::io::Error::other(m));
        }
        Ok(tokio::net::lookup_host((host, port))
            .await?
            .map(|a| a.ip())
            .collect())
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// A short reason that never holds the address or anything the receiver sent back.
fn describe(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "connection failed".into()
    } else {
        "request failed".into()
    }
}

/// Posts one signed event. The address is checked now, not only when it was saved, and
/// the connection goes to the addresses that check approved.
async fn post(url: &str, secret: &[u8], ev: &AlertEvent<'_>) -> Result<(), String> {
    let body = webhook::body(ev);
    let ts = now_secs();
    let headers = [
        ("x-qalaa-event", ev.event.to_owned()),
        ("x-qalaa-timestamp", ts.to_string()),
        ("x-qalaa-signature", webhook::sign(secret, ts, &body)),
    ];
    post_json(url, &headers, body).await
}

/// The trimmed address, only when it is an https one. This is the single gate every alert
/// send passes (`.github/codeql/extensions/qalaa-barriers` names it as a request-url barrier).
fn https_only(url: &str) -> Result<&str, String> {
    let u = url.trim();
    if u.len() > 8 && u[..8].eq_ignore_ascii_case("https://") {
        Ok(u)
    } else {
        Err("the address must start with https://".to_owned())
    }
}

/// One JSON POST to a public address: the address is checked now and the connection goes
/// to the addresses that check approved. No redirects, no proxy, short timeouts.
async fn post_json(url: &str, headers: &[(&str, String)], body: String) -> Result<(), String> {
    let status = post_json_status(url, headers, body).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("the receiver answered {status}"))
    }
}

/// The same request, but any answer is returned as its HTTP status, so a caller can tell a
/// receiver that refused the payload from one that may recover.
pub(super) async fn post_json_status(
    url: &str,
    headers: &[(&str, String)],
    body: String,
) -> Result<u16, String> {
    // One deadline for the whole attempt, the address lookup included.
    tokio::time::timeout(HOOK_TIMEOUT, post_json_attempt(url, headers, body))
        .await
        .unwrap_or_else(|_| Err("timed out".to_owned()))
}

async fn post_json_attempt(
    url: &str,
    headers: &[(&str, String)],
    body: String,
) -> Result<u16, String> {
    qalaa_core::egress::check().map_err(str::to_owned)?;
    let (parsed, addrs) = webhook::check(url, &SystemResolver)
        .await
        .map_err(|e| e.to_string())?;
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .timeout(HOOK_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .user_agent("qalaa-alerts");
    if parsed.literal.is_none() {
        b = b.resolve_to_addrs(&parsed.host, &addrs);
    }
    let client = b
        .build()
        .map_err(|_| "client could not be built".to_owned())?;
    let target = https_only(url)?;
    let mut req = client
        .post(target)
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| describe(&e.without_url()))?;
    Ok(resp.status().as_u16())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Hook {
    /// No webhook is set, or it is turned off.
    Off,
    Sent,
    Failed(String),
}

pub async fn send_webhook(st: &AppState, ev: &AlertEvent<'_>) -> Hook {
    match mstore::get_webhook(&st.pool, &st.vault).await {
        Ok(Some(cfg)) if cfg.enabled => match post(&cfg.url, &cfg.secret, ev).await {
            Ok(()) => Hook::Sent,
            Err(e) => Hook::Failed(e),
        },
        Ok(_) => Hook::Off,
        Err(e) => {
            tracing::error!("webhook settings not read: {e}");
            Hook::Failed("the settings could not be read".into())
        }
    }
}

async fn send_channel(c: &ChannelConfig, ev: &AlertEvent<'_>) -> Hook {
    match channels::request(c.kind, &c.secret, &c.chat_id, c.language, ev) {
        Ok(r) => match post_json(&r.url, &[], r.body).await {
            Ok(()) => Hook::Sent,
            Err(e) => Hook::Failed(e),
        },
        Err(e) => Hook::Failed(e.to_string()),
    }
}

/// The Owner's test button for one chat channel.
pub async fn send_channel_test(st: &AppState, kind: ChanKind) -> Hook {
    let list = match channels::list_enabled(&st.pool, &st.vault).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("alert channels not read: {e}");
            return Hook::Failed("the settings could not be read".into());
        }
    };
    match list.iter().find(|c| c.kind == kind) {
        Some(c) => send_channel(c, &test_event()).await,
        None => Hook::Off,
    }
}

/// The channels that would get an alert now.
async fn targets(st: &AppState, mail: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if mail && st.alerts.enabled() {
        out.push("email");
    }
    match mstore::get_webhook(&st.pool, &st.vault).await {
        Ok(Some(cfg)) if cfg.enabled => out.push("webhook"),
        Ok(_) => {}
        // Queued all the same: the sender reads the settings again and records a failure.
        Err(e) => {
            tracing::error!("webhook settings not read: {e}");
            out.push("webhook");
        }
    }
    match channels::list_enabled(&st.pool, &st.vault).await {
        Ok(list) => out.extend(list.iter().map(|c| c.kind.as_str())),
        // As for the webhook: queue them all, the sender drops the ones that are not set up.
        Err(e) => {
            tracing::error!("alert channels not read: {e}");
            out.extend(ChanKind::ALL.map(ChanKind::as_str));
        }
    }
    out
}

/// Everything the channels need to tell one alert event.
#[derive(Debug, Clone)]
pub struct Notice {
    pub history_id: i64,
    pub firing: bool,
    pub metric: String,
    pub severity: String,
    pub target: String,
    pub label: String,
    pub value: Option<f64>,
    pub threshold: f64,
    /// Why, when the value itself does not say it.
    pub detail: &'static str,
}

/// Stores the notice for every channel, for a caller that commits it together with the change
/// it reports. `false` when a mute holds it back; otherwise [`announce`] follows once it is
/// stored.
pub async fn queue_notice(
    st: &AppState,
    db: &mut sqlx::PgConnection,
    n: &Notice,
) -> Result<bool, sqlx::Error> {
    let muted = if n.firing {
        mutes::covers(&st.pool, &n.target, &n.metric).await
    } else {
        // Read through `db`: the row that ends the alert may not be committed yet.
        mutes::ends_a_muted_alert(&mut *db, n.history_id).await
    };
    match muted {
        Ok(false) => {}
        Ok(true) => {
            // Noting it is what keeps it to be sent later, so a failure is retried.
            mstore::set_delivery(&mut *db, n.history_id, mutes::MUTED).await?;
            return Ok(false);
        }
        // Sent: an alert too many is better than a lost one.
        Err(e) => tracing::error!("mutes not read, the alert is sent: {e}"),
    }
    let message = Message {
        history_id: Some(n.history_id),
        event: if n.firing { "firing" } else { "resolved" }.to_owned(),
        metric: n.metric.clone(),
        severity: n.severity.clone(),
        target: n.target.clone(),
        label: n.label.clone(),
        value: n.value,
        threshold: n.threshold,
        at: now_secs(),
        detail: n.detail.into(),
    };
    queue(st, db, &message, true).await?;
    Ok(true)
}

/// Wakes the sender and tells the outgoing webhooks.
pub fn announce(st: &AppState, n: &Notice) {
    st.alert_sender.notify_one();
    if let Some(event) = super::outgoing::monitor_event(&n.metric, n.firing, n.value) {
        super::outgoing::emit(
            st,
            event,
            n.target.clone(),
            // The same decision as the event: down is a failure, up is a success.
            if event == qalaa_core::outgoing::MONITOR_DOWN {
                "failure"
            } else {
                "success"
            },
            serde_json::json!({
                "metric": n.metric,
                "severity": n.severity,
                "label": one_line(&n.label, 200),
                "value": n.value,
                "threshold": n.threshold,
            }),
        );
    }
}

async fn queue(
    st: &AppState,
    db: &mut sqlx::PgConnection,
    message: &Message,
    mail: bool,
) -> Result<(), sqlx::Error> {
    let channels = targets(st, mail).await;
    if !channels.is_empty() {
        outbox::enqueue(db, message, &channels).await?;
    }
    Ok(())
}

/// A failed deployment, build or job goes to the webhook and chat channels. The mail for
/// these is sent by the existing path. `cause` is the error, already redacted.
pub fn spawn_job_failure(st: &AppState, a: &FailureAlert, cause: String) {
    let Some(message) = failure_message(a, cause) else {
        return;
    };
    let st = st.clone();
    // Nothing raises a job failure again, so a queue that cannot be written is retried.
    tokio::spawn(async move {
        let mut tries = 0;
        loop {
            let queued = match st.pool.acquire().await {
                Ok(mut db) => queue(&st, &mut db, &message, false).await,
                Err(e) => Err(e),
            };
            let Err(e) = queued else {
                st.alert_sender.notify_one();
                break;
            };
            tracing::error!("alert notification of {} not queued: {e}", message.metric);
            tries += 1;
            let Some(wait) = retry::backoff(tries) else {
                break;
            };
            tokio::time::sleep(wait).await;
        }
    });
}

fn failure_message(a: &FailureAlert, cause: String) -> Option<Message> {
    let on_server = || format!("{} ({})", a.app, a.server);
    let (metric, target, label) = match a.kind {
        Kind::BackupFailed => ("backup_failed", "backup-target", a.app.clone()),
        Kind::DrillFailed => ("drill_failed", "backup-target", a.app.clone()),
        Kind::RestoreFailed => ("restore_failed", "backup-target", a.app.clone()),
        Kind::AuditExportFailed => ("audit_export_failed", "backup-target", a.app.clone()),
        Kind::Deploy => ("deploy_failed", "app", on_server()),
        Kind::Rollback => ("rollback_failed", "app", on_server()),
        Kind::Build => ("build_failed", "app", on_server()),
        Kind::StackDeploy => ("deploy_failed", "stack", on_server()),
        Kind::AutoRollback => ("auto_rollback", "app", on_server()),
        Kind::Test => return None,
    };
    Some(Message {
        history_id: None,
        event: "firing".to_owned(),
        metric: metric.to_owned(),
        severity: "critical".to_owned(),
        target: format!("{target}:{}", a.app_id),
        label: one_line(&label, 200),
        value: None,
        threshold: 0.0,
        at: now_secs(),
        detail: cause,
    })
}

/// What one try of one channel came to.
#[derive(Debug, PartialEq, Eq)]
enum Attempt {
    Sent,
    /// Worth another try.
    Again(String),
    /// The receiver refused it, or the channel cannot be used as it is set up.
    Never(String),
    /// The channel was switched off or removed.
    Gone,
}

fn answered(res: Result<u16, String>) -> Attempt {
    match res {
        Ok(c) if (200..300).contains(&c) => Attempt::Sent,
        Ok(c) if retry::retryable(Some(c)) => Attempt::Again(format!("the receiver answered {c}")),
        Ok(c) => Attempt::Never(format!("the receiver answered {c}")),
        Err(e) => Attempt::Again(one_line(&e, 200)),
    }
}

async fn attempt(st: &AppState, due: &Due) -> Attempt {
    let m = &due.message;
    let ev = AlertEvent {
        event: &m.event,
        id: m.history_id.unwrap_or(0),
        metric: &m.metric,
        severity: &m.severity,
        target: &m.target,
        label: &m.label,
        value: m.value,
        threshold: m.threshold,
        at: m.at,
        detail: &m.detail,
    };
    let unread = || Attempt::Again("the settings could not be read".into());
    match due.channel.as_str() {
        "email" => {
            let text = RuleAlertText {
                firing: m.event == "firing",
                metric: m.metric.clone(),
                severity: m.severity.clone(),
                label: m.label.clone(),
                value: m.value,
                threshold: m.threshold,
                detail: m.detail.clone(),
            };
            let Some(mail) = st.alerts.prepare_rule_alert(&text) else {
                return Attempt::Gone;
            };
            match st.alerts.send_classified(&mail).await {
                Ok(()) => Attempt::Sent,
                Err((MailFailure::Refused, e)) => Attempt::Never(one_line(&e, 200)),
                Err((_, e)) => Attempt::Again(one_line(&e, 200)),
            }
        }
        "webhook" => match mstore::get_webhook(&st.pool, &st.vault).await {
            Ok(Some(cfg)) if cfg.enabled => {
                let body = webhook::body(&ev);
                let ts = now_secs();
                let headers = [
                    ("x-qalaa-event", ev.event.to_owned()),
                    ("x-qalaa-timestamp", ts.to_string()),
                    ("x-qalaa-signature", webhook::sign(&cfg.secret, ts, &body)),
                ];
                answered(post_json_status(&cfg.url, &headers, body).await)
            }
            Ok(_) => Attempt::Gone,
            Err(e) => {
                tracing::error!("webhook settings not read: {e}");
                unread()
            }
        },
        name => {
            let list = match channels::list_enabled(&st.pool, &st.vault).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!("alert channels not read: {e}");
                    return unread();
                }
            };
            let Some(c) = list.iter().find(|c| c.kind.as_str() == name) else {
                return Attempt::Gone;
            };
            match channels::request(c.kind, &c.secret, &c.chat_id, c.language, &ev) {
                Ok(r) => answered(post_json_status(&r.url, &[], r.body).await),
                Err(e) => Attempt::Never(e.to_string()),
            }
        }
    }
}

/// Writes down what a try came to: sent, to be tried again, or given up on.
async fn record(st: &AppState, due: &Due, result: Attempt) -> Result<(), sqlx::Error> {
    let done = due.attempts + 1;
    match result {
        Attempt::Sent => outbox::finish(&st.pool, due.id, done, true, "").await?,
        Attempt::Again(e) => match retry::backoff(done) {
            Some(wait) => return outbox::retry_later(&st.pool, due.id, done, wait, &e).await,
            None => {
                tracing::error!("alert {} failed for good: {e}", due.channel);
                outbox::finish(&st.pool, due.id, done, false, &e).await?;
            }
        },
        Attempt::Never(e) => {
            tracing::error!("alert {} failed: {e}", due.channel);
            outbox::finish(&st.pool, due.id, done, false, &e).await?;
        }
        Attempt::Gone => outbox::forget(&st.pool, due.id).await?,
    }
    // The sender writes history and audit, one at a time.
    st.alert_sender.notify_one();
    Ok(())
}

/// Writes what finished channels came to on the history row, and one audit row per notice
/// once every channel of it is finished. Whatever fails stays stored and is tried again.
async fn report(st: &AppState) -> Result<(), sqlx::Error> {
    for n in outbox::unreported(&st.pool).await? {
        if let Some(id) = n.history_id
            && let Err(e) = outbox::note_on_history(&st.pool, id).await
        {
            tracing::error!("alert delivery not written on history: {e}");
            continue;
        }
        if !n.done {
            continue;
        }
        let channels: Vec<String> = n
            .ended
            .iter()
            .map(|r| format!("{}:{}", r.channel, if r.ok { "ok" } else { "failed" }))
            .collect();
        let reasons: Vec<String> = n
            .ended
            .iter()
            .filter(|r| !r.ok)
            .map(|r| format!("{}: {}", r.channel, r.error))
            .collect();
        let (action, outcome) = if reasons.is_empty() {
            (actions::ALERT_SENT, Outcome::Success)
        } else {
            (actions::ALERT_FAILED, Outcome::Failure)
        };
        let event = AuditEvent {
            actor_kind: "system",
            actor_id: "anonymous".to_owned(),
            actor_role: None,
            action: action.to_owned(),
            resource: format!("alert:{}", n.metric),
            outcome,
            detail: serde_json::json!({
                "event": n.event,
                "channels": channels.join(" "),
                "reason": reasons.join("; "),
            }),
        };
        let mut tx = st.pool.begin().await?;
        audit::append(&mut *tx, &event).await?;
        outbox::mark_audited(&mut *tx, n.notice).await?;
        tx.commit().await?;
        super::outgoing::emit_for_audit(st, action, &event.resource, outcome, event.detail);
    }
    Ok(())
}

/// The one sender of queued notices. It also picks up what an earlier run left unsent.
/// Call once, after migrations.
pub fn start_sender(st: AppState) {
    tokio::spawn(async move {
        let busy: Arc<Mutex<HashSet<i64>>> = Arc::default();
        loop {
            // Taken before the read: a row finished while it runs must not be sent again.
            let was_busy = busy.lock().unwrap_or_else(PoisonError::into_inner).clone();
            match outbox::due(&st.pool).await {
                Ok(rows) => {
                    for due in rows {
                        let claimed = !was_busy.contains(&due.id)
                            && busy
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(due.id);
                        if !claimed {
                            continue;
                        }
                        let (st, busy) = (st.clone(), busy.clone());
                        tokio::spawn(async move {
                            let result = attempt(&st, &due).await;
                            if let Err(e) = record(&st, &due, result).await {
                                tracing::error!("alert delivery not recorded: {e}");
                            }
                            busy.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remove(&due.id);
                        });
                    }
                }
                Err(e) => tracing::error!("queued alerts not read: {e}"),
            }
            if let Err(e) = report(&st).await {
                tracing::error!("alert delivery not reported: {e}");
            }
            tokio::select! {
                () = st.alert_sender.notified() => {}
                () = tokio::time::sleep(SENDER_TICK) => {}
            }
        }
    });
}

/// The Owner's test button: one `test` event, sent now, and the answer shown.
pub async fn send_test(st: &AppState) -> Hook {
    send_webhook(st, &test_event()).await
}

fn test_event() -> AlertEvent<'static> {
    AlertEvent {
        event: "test",
        id: 0,
        metric: "test",
        severity: "warning",
        target: "test",
        label: "test",
        value: None,
        threshold: 0.0,
        at: now_secs(),
        detail: "",
    }
}

/// A fresh signing secret: 32 random bytes as 64 hex digits.
pub fn new_secret_hex() -> Result<String, qalaa_core::auth::AuthError> {
    use std::fmt::Write as _;
    let b = qalaa_core::auth::token::random_bytes::<32>()?;
    Ok(b.iter().fold(String::with_capacity(64), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn https_only_gate() {
        assert!(https_only("http://example.com/h").is_err());
        assert!(https_only("ftp://example.com").is_err());
        assert!(https_only("https://").is_err());
        assert_eq!(
            https_only("  https://example.com/h ").unwrap(),
            "https://example.com/h"
        );
    }

    use super::*;

    #[test]
    fn a_new_secret_is_64_hex_digits_and_never_repeats() {
        let a = new_secret_hex().unwrap();
        let b = new_secret_hex().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_receiver_that_fails_once_gets_the_alert_and_no_other_channel_gets_it_twice() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let vault = qalaa_core::auth::crypto::SecretBox::from_key_bytes(&key).unwrap();
        let st = AppState::new(pool.clone(), vault, super::super::state::Config::default());
        let target = format!("server:{}", uuid::Uuid::new_v4());
        let history = mstore::add_history(
            &pool,
            &mstore::NewHistory {
                event: "firing",
                rule_id: None,
                metric: "cpu_pct",
                severity: "warning",
                target: &target,
                label: "srv",
                value: Some(99.0),
                threshold: 90.0,
            },
        )
        .await
        .unwrap();
        let message = Message {
            history_id: Some(history),
            event: "firing".into(),
            metric: "cpu_pct".into(),
            severity: "warning".into(),
            target: target.clone(),
            label: "srv".into(),
            value: Some(99.0),
            threshold: 90.0,
            at: 0,
            detail: String::new(),
        };
        let notice = outbox::enqueue(&pool, &message, &["slack", "discord"])
            .await
            .unwrap();
        let mine = || async {
            let mut rows = outbox::due(&pool).await.unwrap();
            rows.retain(|d| d.notice == notice);
            rows
        };
        for due in mine().await {
            let result = if due.channel == "slack" {
                answered(Ok(503))
            } else {
                answered(Ok(204))
            };
            record(&st, &due, result).await.unwrap();
        }
        assert!(mine().await.is_empty(), "the retry waits");

        // The wait is over; a sender started afresh reads the same stored rows.
        sqlx::query("UPDATE alert_outbox SET next_at = now() WHERE notice = $1")
            .bind(notice)
            .execute(&pool)
            .await
            .unwrap();
        let again = mine().await;
        assert_eq!(again.len(), 1);
        assert_eq!((again[0].channel.as_str(), again[0].attempts), ("slack", 1));
        record(&st, &again[0], answered(Ok(200))).await.unwrap();
        assert!(mine().await.is_empty());
        report(&st).await.unwrap();
        report(&st).await.unwrap();

        let delivery: String =
            sqlx::query_scalar("SELECT delivery FROM alert_history WHERE id = $1")
                .bind(history)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(delivery, "slack:ok discord:ok");

        // A notice that expires without a try is still written down and audited once.
        let old = outbox::enqueue(&pool, &message, &["slack"]).await.unwrap();
        sqlx::query(
            "UPDATE alert_outbox SET created_at = now() - interval '2 days' WHERE notice = $1",
        )
        .bind(old)
        .execute(&pool)
        .await
        .unwrap();
        outbox::due(&pool).await.unwrap();
        report(&st).await.unwrap();
        let left: bool = sqlx::query_scalar(
            "SELECT bool_or(status <> 'failed' OR NOT audited) FROM alert_outbox WHERE notice = $1",
        )
        .bind(old)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!left);
    }

    #[test]
    fn every_kind_of_failure_but_the_test_reaches_the_channels_with_its_cause() {
        let alert = |kind| FailureAlert {
            kind,
            app_id: uuid::Uuid::from_u128(1),
            app: "shop".into(),
            server: "srv-1".into(),
            digest: String::new(),
            code: "pull_failed".into(),
            error: "raw".into(),
        };
        for (kind, metric) in [
            (Kind::Deploy, "deploy_failed"),
            (Kind::Rollback, "rollback_failed"),
            (Kind::Build, "build_failed"),
            (Kind::AutoRollback, "auto_rollback"),
        ] {
            let m = failure_message(&alert(kind), "pull_failed: no such image".into()).unwrap();
            assert_eq!(
                (m.metric.as_str(), m.label.as_str()),
                (metric, "shop (srv-1)")
            );
            assert!(m.target.starts_with("app:"));
            assert_eq!(m.detail, "pull_failed: no such image");
        }
        assert!(failure_message(&alert(Kind::Test), String::new()).is_none());
    }

    #[test]
    fn only_answers_that_can_change_are_tried_again() {
        assert_eq!(answered(Ok(204)), Attempt::Sent);
        for c in [408, 429, 500, 503] {
            assert!(matches!(answered(Ok(c)), Attempt::Again(_)), "{c}");
        }
        assert!(matches!(answered(Ok(404)), Attempt::Never(_)));
        assert!(matches!(
            answered(Err("timed out".into())),
            Attempt::Again(_)
        ));
    }

    #[tokio::test]
    async fn the_system_resolver_resolves_an_address_literal() {
        let ips = SystemResolver.resolve("127.0.0.1", 443).await.unwrap();
        assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn a_channel_pointing_off_its_service_or_inside_is_refused_without_the_secret() {
        for secret in [
            "https://169.254.169.254/services/T/B/SECRETPART",
            "https://hooks.slack.com.evil.example/services/T/B/SECRETPART",
        ] {
            let c = ChannelConfig {
                kind: ChanKind::Slack,
                secret: secret.to_owned(),
                chat_id: String::new(),
                enabled: true,
                language: qalaa_core::i18n::Locale::En,
            };
            match send_channel(&c, &test_event()).await {
                Hook::Failed(e) => assert!(!e.contains("SECRETPART") && !e.contains("://")),
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
        // Public host rules still apply: a private literal fails the address check.
        let err = post_json("https://10.0.0.5/x", &[], "{}".into())
            .await
            .unwrap_err();
        assert!(!err.contains("10.0.0.5"));
    }

    #[tokio::test]
    async fn a_delivery_to_a_private_address_is_refused_before_any_connection() {
        let ev = AlertEvent {
            detail: "",
            event: "firing",
            id: 1,
            metric: "cpu_pct",
            severity: "warning",
            target: "t",
            label: "l",
            value: Some(1.0),
            threshold: 1.0,
            at: 0,
        };
        for url in [
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest",
            "https://localhost/hook",
        ] {
            let secret = new_secret_hex().unwrap();
            let err = post(url, secret.as_bytes(), &ev).await.unwrap_err();
            assert!(!err.contains(url), "the reason never repeats the address");
        }
    }
}
