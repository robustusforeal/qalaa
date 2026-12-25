//! Delivery of monitoring alerts: email through the existing mailer and the signed
//! webhook. Sending runs in its own task, so a slow receiver never delays the monitor.
//! What happened to each channel is written on the history row and into the audit log.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qalaa_core::audit::Outcome;
use qalaa_core::monitor::channels::{self, ChannelConfig, Kind as ChanKind};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::webhook::{self, AlertEvent, Resolve};

use super::actions;
use super::alerts::{FailureAlert, Kind, RuleAlertText, one_line};
use super::common::audit;
use super::state::AppState;

const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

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

/// The signed webhook and every enabled chat channel, as (name, result). A channel that is
/// not set or is off is left out.
async fn deliver_all(st: &AppState, ev: &AlertEvent<'_>) -> Vec<(&'static str, Hook)> {
    let mut out = Vec::new();
    match send_webhook(st, ev).await {
        Hook::Off => {}
        h => out.push(("webhook", h)),
    }
    match channels::list_enabled(&st.pool, &st.vault).await {
        Ok(list) => {
            for c in &list {
                out.push((c.kind.as_str(), send_channel(c, ev).await));
            }
        }
        Err(e) => {
            tracing::error!("alert channels not read: {e}");
            out.push((
                "channels",
                Hook::Failed("the settings could not be read".into()),
            ));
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
}

pub fn spawn_notify(st: &AppState, n: Notice) {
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
    let st = st.clone();
    tokio::spawn(async move {
        let mut parts: Vec<&str> = Vec::new();
        let mut reason = String::new();

        let text = RuleAlertText {
            firing: n.firing,
            metric: n.metric.clone(),
            severity: n.severity.clone(),
            label: n.label.clone(),
            value: n.value,
            threshold: n.threshold,
        };
        if let Some(mail) = st.alerts.prepare_rule_alert(&text) {
            match st.alerts.send(&mail).await {
                Ok(()) => parts.push("email:ok"),
                Err(e) => {
                    tracing::error!("alert mail failed: {e}");
                    parts.push("email:failed");
                    reason = one_line(&e, 200);
                }
            }
        }

        let ev = AlertEvent {
            event: if n.firing { "firing" } else { "resolved" },
            id: n.history_id,
            metric: &n.metric,
            severity: &n.severity,
            target: &n.target,
            label: &n.label,
            value: n.value,
            threshold: n.threshold,
            at: now_secs(),
        };
        let mut sent: Vec<String> = Vec::new();
        for (name, hook) in deliver_all(&st, &ev).await {
            match hook {
                Hook::Off => {}
                Hook::Sent => sent.push(format!("{name}:ok")),
                Hook::Failed(e) => {
                    tracing::error!("alert {name} failed: {e}");
                    sent.push(format!("{name}:failed"));
                    reason = one_line(&e, 200);
                }
            }
        }
        parts.extend(sent.iter().map(String::as_str));

        let delivery = parts.join(" ");
        if let Err(e) = mstore::set_delivery(&st.pool, n.history_id, &delivery).await {
            tracing::error!("alert delivery not recorded: {e}");
        }
        if parts.is_empty() {
            return;
        }
        let failed = parts.iter().any(|p| p.ends_with("failed"));
        audit(
            &st,
            None,
            if failed {
                actions::ALERT_FAILED
            } else {
                actions::ALERT_SENT
            },
            &format!("alert:{}", n.metric),
            if failed {
                Outcome::Failure
            } else {
                Outcome::Success
            },
            serde_json::json!({
                "event": ev.event,
                "channels": delivery,
                "reason": reason,
            }),
        )
        .await;
    });
}

/// A failed backup, drill or audit export also goes to the webhook. The mail for these
/// is sent by the existing path, so only the webhook is handled here.
pub fn spawn_job_failure(st: &AppState, a: &FailureAlert) {
    let metric = match a.kind {
        Kind::BackupFailed => "backup_failed",
        Kind::DrillFailed => "drill_failed",
        Kind::RestoreFailed => "restore_failed",
        Kind::AuditExportFailed => "audit_export_failed",
        Kind::Deploy
        | Kind::Rollback
        | Kind::Build
        | Kind::StackDeploy
        | Kind::AutoRollback
        | Kind::Test => return,
    };
    let st = st.clone();
    let (target, label, code) = (
        format!("backup-target:{}", a.app_id),
        one_line(&a.app, 200),
        a.code.clone(),
    );
    tokio::spawn(async move {
        let ev = AlertEvent {
            event: "firing",
            id: 0,
            metric,
            severity: "critical",
            target: &target,
            label: &label,
            value: None,
            threshold: 0.0,
            at: now_secs(),
        };
        let results = deliver_all(&st, &ev).await;
        if results.is_empty() {
            return;
        }
        let reasons: Vec<String> = results
            .iter()
            .filter_map(|(n, h)| match h {
                Hook::Failed(e) => Some(format!("{n}: {}", one_line(e, 200))),
                _ => None,
            })
            .collect();
        let (outcome, detail) = if reasons.is_empty() {
            (
                Outcome::Success,
                serde_json::json!({ "metric": metric, "code": code }),
            )
        } else {
            (
                Outcome::Failure,
                serde_json::json!({ "metric": metric, "code": code, "reason": reasons.join("; ") }),
            )
        };
        let action = if outcome == Outcome::Success {
            actions::ALERT_SENT
        } else {
            actions::ALERT_FAILED
        };
        audit(
            &st,
            None,
            action,
            &format!("alert:{metric}"),
            outcome,
            detail,
        )
        .await;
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
