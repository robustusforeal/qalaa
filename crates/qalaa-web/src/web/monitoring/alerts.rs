//! One email alert when a deploy or rollback fails. The SMTP settings come only from
//! environment variables, never from the database or the UI. Sending runs in its own task:
//! a mail failure is logged and audited, and never fails or delays a deploy.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lettre::message::{Mailbox, header::ContentType};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use qalaa_core::audit::Outcome;
use qalaa_core::deploy::flow::redact;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::secret::Secret;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::audit;
use crate::web::state::AppState;

/// At most one alert mail per app in this window.
pub const MIN_GAP: Duration = Duration::from_secs(10 * 60);
const MAX_ERROR_CHARS: usize = 300;
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Deploy,
    Rollback,
    /// A build failed, or could not start the deploy it was set to start.
    Build,
    /// A stack deploy failed. `app_id` names the stack.
    StackDeploy,
    Test,
    /// A scheduled or manual backup failed. pp_id and pp name the backup target.
    BackupFailed,
    DrillFailed,
    AuditExportFailed,
    /// A restore failed or was cut off: `digest` holds the safety backup, and the app may
    /// be stopped.
    RestoreFailed,
    /// A new version was rolled back by itself because its health probes failed.
    AutoRollback,
}

impl Kind {
    fn subject_key(self) -> &'static str {
        match self {
            Kind::Deploy => "mail.subject.deploy_failed",
            Kind::Rollback => "mail.subject.rollback_failed",
            Kind::Build => "mail.subject.build_failed",
            Kind::StackDeploy => "mail.subject.deploy_failed",
            Kind::Test => "mail.subject.test",
            Kind::BackupFailed => "mail.subject.backup_failed",
            Kind::DrillFailed => "mail.subject.drill_failed",
            Kind::AuditExportFailed => "mail.subject.audit_export_failed",
            Kind::RestoreFailed => "mail.subject.restore_failed",
            Kind::AutoRollback => "mail.subject.auto_rollback",
        }
    }
}

/// What the mail says. Owned, so it can move into the sending task.
#[derive(Debug, Clone)]
pub struct FailureAlert {
    pub kind: Kind,
    pub app_id: Uuid,
    pub app: String,
    pub server: String,
    pub digest: String,
    pub code: String,
    pub error: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Mail {
    pub subject: String,
    pub body: String,
}

/// One mail per app per `MIN_GAP`. In memory: Qalaa runs as a single instance, and
/// losing the record on restart only allows one extra mail.
#[derive(Default)]
pub struct RateLimiter {
    last: Mutex<HashMap<Uuid, Instant>>,
}

impl RateLimiter {
    /// True, and records the send, if the app has had no mail within `MIN_GAP`.
    pub fn allow(&self, app: Uuid, now: Instant) -> bool {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match last.get(&app) {
            Some(prev) if now.saturating_duration_since(*prev) < MIN_GAP => false,
            _ => {
                last.insert(app, now);
                true
            }
        }
    }
}

pub(in crate::web) fn one_line(s: &str, max_chars: usize) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max_chars {
        let cut: String = flat.chars().take(max_chars).collect();
        format!("{cut}...")
    } else {
        flat
    }
}

fn section(l: Locale, a: &FailureAlert, link: &str, safe_error: &str) -> String {
    let line = |k: &str, v: &str| format!("{}: {v}\n", t(l, k));
    if a.kind == Kind::Test {
        return format!("{}\n", t(l, "mail.test_body"));
    }
    format!(
        "{}{}{}{}{}{}",
        line("mail.field.app", &a.app),
        line("mail.field.server", &a.server),
        line(
            if a.kind == Kind::RestoreFailed {
                "mail.field.safety_backup"
            } else {
                "mail.field.digest"
            },
            &a.digest
        ),
        line("mail.field.code", &a.code),
        line("mail.field.error", safe_error),
        line("mail.field.link", link),
    )
}

/// An error text that may leave the panel: env values are blanked first, then the known
/// secret shapes (API tokens, signatures, URL passwords).
fn safe_error(error: &str, env: &[(String, String)]) -> String {
    let masked = redact(error, env);
    one_line(&qalaa_core::logging::redact(&masked), MAX_ERROR_CHARS)
}

/// Subject and body in one language, the one set by `QALAA_ALERT_LANG`. The error summary is
/// the deploy error with every env value replaced, cut to one short line. Logs are never
/// included.
pub fn compose(
    a: &FailureAlert,
    l: Locale,
    public_url: Option<&str>,
    env: &[(String, String)],
) -> Mail {
    let base = public_url.unwrap_or("").trim_end_matches('/');
    let link = match a.kind {
        Kind::BackupFailed | Kind::DrillFailed | Kind::RestoreFailed => format!("{base}/backups"),
        Kind::AuditExportFailed => format!("{base}/backups/audit"),
        Kind::StackDeploy => format!("{base}/stacks/{}", a.app_id),
        Kind::Deploy | Kind::Rollback | Kind::Build | Kind::AutoRollback | Kind::Test => {
            format!("{base}/apps/{}", a.app_id)
        }
    };
    let safe_error = safe_error(&a.error, env);
    Mail {
        subject: format!("[Qalaa] {}", t(l, a.kind.subject_key())),
        body: section(l, a, &link, &safe_error),
    }
}

/// What a monitoring alert mail says. The rule's own cooldown limits how often one is sent.
#[derive(Debug, Clone)]
pub struct RuleAlertText {
    pub firing: bool,
    pub metric: String,
    pub severity: String,
    pub label: String,
    pub value: Option<f64>,
    pub threshold: f64,
    /// Why it ended, when the value does not say it. Empty for an ordinary change.
    pub detail: String,
}

fn rule_section(l: Locale, a: &RuleAlertText, link: &str) -> String {
    let line = |k: &str, v: &str| format!("{}: {v}\n", t(l, k));
    let value = a
        .value
        .map_or_else(|| "-".to_owned(), |v| format!("{v:.1}"));
    let why = match a.detail.as_str() {
        "" => None,
        "the rule was switched off" => Some(t(l, "mail.why.rule_off")),
        "the rule was deleted" => Some(t(l, "mail.why.rule_deleted")),
        "the target was removed" => Some(t(l, "mail.why.target_removed")),
        "the target is gone" => Some(t(l, "mail.why.target_gone")),
        "the container was replaced" => Some(t(l, "mail.why.replaced")),
        "it was muted until now" => Some(t(l, "mail.why.muted")),
        other => Some(other.to_owned()),
    };
    let why = why.map_or_else(String::new, |w| line("mail.field.reason", &w));
    format!(
        "{}{}{}{}{}{why}{}",
        line("mail.field.metric", &t(l, &format!("metric.{}", a.metric))),
        line("mail.field.target", &one_line(&a.label, MAX_ERROR_CHARS)),
        line("mail.field.value", &value),
        line("mail.field.threshold", &format!("{:.1}", a.threshold)),
        line(
            "mail.field.severity",
            &t(l, &format!("severity.{}", a.severity))
        ),
        line("mail.field.link", link),
        why = why,
    )
}

/// Subject and body of a monitoring alert, in the configured language like the others.
pub fn compose_rule_alert(a: &RuleAlertText, l: Locale, public_url: Option<&str>) -> Mail {
    let base = public_url.unwrap_or("").trim_end_matches('/');
    let link = format!("{base}/monitoring/history");
    let key = if a.firing {
        "mail.subject.alert_firing"
    } else {
        "mail.subject.alert_resolved"
    };
    Mail {
        subject: format!("[Qalaa] {}", t(l, key)),
        body: rule_section(l, a, &link),
    }
}

/// One plain address, never `Name <address>`: quotes, brackets, spaces, commas and control
/// characters are refused, so a value cannot add a recipient or a header line.
pub fn parse_recipient(raw: &str) -> Option<Mailbox> {
    let raw = raw.trim();
    let plain = !raw.is_empty()
        && raw.len() <= 254
        && raw
            .chars()
            .all(|c| c.is_ascii_graphic() && !"<>\"(),;:\\[]".contains(c));
    if !plain {
        return None;
    }
    raw.parse::<lettre::Address>()
        .ok()
        .map(|a| Mailbox::new(None, a))
}

/// The invite mail, Arabic then English. It holds the link and its expiry (UTC text), never a
/// password. The caller keeps it out of every log and audit row.
pub fn compose_invite(link: &str, expires_utc: &str) -> Mail {
    let section = |l: Locale| {
        format!(
            "{}\n{}: {link}\n{}: {expires_utc}\n",
            t(l, "mail.invite.intro"),
            t(l, "mail.invite.link"),
            t(l, "mail.invite.expires"),
        )
    };
    let key = "mail.subject.invite";
    Mail {
        subject: format!("[Qalaa] {} / {}", t(Locale::En, key), t(Locale::Ar, key)),
        body: format!("{}\n-----\n{}", section(Locale::Ar), section(Locale::En)),
    }
}

struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    to: Vec<Mailbox>,
}

pub struct Alerts {
    smtp: Option<Smtp>,
    public_url: Option<String>,
    limiter: RateLimiter,
    /// The language of the alert mails: one language per mail.
    language: Locale,
}

/// Why the settings were refused. Never carries the SMTP URL.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    SmtpUrl,
    Recipient,
    Sender,
    PublicUrl,
}

impl Alerts {
    pub fn disabled() -> Self {
        Self {
            smtp: None,
            public_url: None,
            limiter: RateLimiter::default(),
            language: Locale::Ar,
        }
    }

    /// Builds from the settings. `Ok` with alerts off when the URL or the recipients are
    /// absent. The transport does not connect here.
    pub fn configure(
        smtp_url: Option<&str>,
        to: Option<&str>,
        from: Option<&str>,
        public_url: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let public_url = match public_url.map(str::trim).filter(|u| !u.is_empty()) {
            Some(u) if u.starts_with("https://") || u.starts_with("http://") => {
                Some(u.trim_end_matches('/').to_owned())
            }
            Some(_) => return Err(ConfigError::PublicUrl),
            None => None,
        };
        let (Some(url), Some(to)) = (
            smtp_url.map(str::trim).filter(|u| !u.is_empty()),
            to.map(str::trim).filter(|u| !u.is_empty()),
        ) else {
            return Ok(Self {
                public_url,
                ..Self::disabled()
            });
        };
        let to: Vec<Mailbox> = to
            .split(',')
            .map(|a| a.trim().parse::<Mailbox>())
            .collect::<Result<_, _>>()
            .map_err(|_| ConfigError::Recipient)?;
        let from = match from.map(str::trim).filter(|f| !f.is_empty()) {
            Some(f) => f.parse::<Mailbox>().map_err(|_| ConfigError::Sender)?,
            None => to.first().cloned().ok_or(ConfigError::Recipient)?,
        };
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
            .map_err(|_| ConfigError::SmtpUrl)?
            .timeout(Some(SEND_TIMEOUT))
            .build();
        Ok(Self {
            smtp: Some(Smtp {
                transport,
                from,
                to,
            }),
            public_url,
            limiter: RateLimiter::default(),
            language: Locale::Ar,
        })
    }

    /// The same settings with the mail language replaced.
    pub fn in_language(self, language: Locale) -> Self {
        Self { language, ..self }
    }

    /// Reads `QALAA_SMTP_URL` (or `_FILE`), `QALAA_ALERT_TO`, `QALAA_ALERT_FROM` and
    /// `QALAA_PUBLIC_URL`, and logs one line saying whether alerts are on. `QALAA_ALERT_LANG`
    /// is the code of the mail language (Arabic when absent or unknown).
    pub fn from_env() -> Self {
        let url = Secret::load("QALAA_SMTP_URL").ok();
        let var = |n: &str| std::env::var(n).ok();
        let language = var("QALAA_ALERT_LANG")
            .and_then(|c| Locale::from_code(c.trim()))
            .unwrap_or(Locale::Ar);
        match Self::configure(
            url.as_ref().map(Secret::expose),
            var("QALAA_ALERT_TO").as_deref(),
            var("QALAA_ALERT_FROM").as_deref(),
            var("QALAA_PUBLIC_URL").as_deref(),
        ) {
            Ok(a) if a.enabled() => {
                tracing::info!("email alerts are on");
                a.in_language(language)
            }
            Ok(a) => {
                tracing::info!("email alerts are off: QALAA_SMTP_URL or QALAA_ALERT_TO is not set");
                a.in_language(language)
            }
            Err(e) => {
                tracing::warn!("email alerts are off: invalid alert settings ({e:?})");
                Self::disabled()
            }
        }
    }

    pub fn enabled(&self) -> bool {
        self.smtp.is_some()
    }

    /// The mail to send for a failure, or `None` when alerts are off or this app already
    /// had one in the last ten minutes. Recording the send is part of asking.
    pub fn prepare(
        &self,
        a: &FailureAlert,
        env: &[(String, String)],
        now: Instant,
    ) -> Option<Mail> {
        self.smtp.as_ref()?;
        // A restore is started by a person and may leave the app down: never held back.
        if a.kind != Kind::RestoreFailed && !self.limiter.allow(a.app_id, now) {
            return None;
        }
        Some(compose(a, self.language, self.public_url.as_deref(), env))
    }

    /// The mail for a monitoring alert, or `None` when email alerts are off.
    pub fn prepare_rule_alert(&self, a: &RuleAlertText) -> Option<Mail> {
        self.smtp.as_ref()?;
        Some(compose_rule_alert(
            a,
            self.language,
            self.public_url.as_deref(),
        ))
    }

    /// For the Owner's test button: no rate limit.
    pub fn prepare_test(&self, a: &FailureAlert) -> Option<Mail> {
        self.smtp.as_ref()?;
        Some(compose(a, self.language, self.public_url.as_deref(), &[]))
    }

    pub async fn send(&self, mail: &Mail) -> Result<(), String> {
        let smtp = self.smtp.as_ref().ok_or("alerts are off")?;
        self.deliver(&smtp.to, mail).await.map_err(|(_, e)| e)
    }

    /// Like `send`, and says what kind of failure it was.
    pub async fn send_classified(&self, mail: &Mail) -> Result<(), (MailFailure, String)> {
        let smtp = self
            .smtp
            .as_ref()
            .ok_or_else(|| (MailFailure::Other, "alerts are off".to_owned()))?;
        self.deliver(&smtp.to, mail).await
    }

    /// Sends to one address only, not to the alert recipients. For the invite mail. The error
    /// carries a safe category for the page next to the raw text for the log.
    pub async fn send_to(&self, to: &Mailbox, mail: &Mail) -> Result<(), (MailFailure, String)> {
        self.deliver(std::slice::from_ref(to), mail).await
    }

    async fn deliver(
        &self,
        recipients: &[Mailbox],
        mail: &Mail,
    ) -> Result<(), (MailFailure, String)> {
        let other = |e: String| (MailFailure::Other, e);
        qalaa_core::egress::check().map_err(|e| other(e.to_owned()))?;
        let smtp = self
            .smtp
            .as_ref()
            .ok_or_else(|| other("alerts are off".to_owned()))?;
        let mut b = Message::builder()
            .from(smtp.from.clone())
            .subject(mail.subject.clone())
            .header(ContentType::TEXT_PLAIN);
        for to in recipients {
            b = b.to(to.clone());
        }
        let msg = b
            .body(mail.body.clone())
            .map_err(|e| other(e.to_string()))?;
        smtp.transport
            .send(msg)
            .await
            .map(|_| ())
            .map_err(|e| (MailFailure::of(&e), e.to_string()))
    }
}

/// Why a send failed, in words that are safe to show: never the server's own text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailFailure {
    /// No connection, TLS or timeout.
    Connection,
    /// The server refused for good (sign-in or address).
    Refused,
    /// The server asked to try again later.
    Temporary,
    Other,
}

impl MailFailure {
    fn of(e: &lettre::transport::smtp::Error) -> Self {
        if e.is_permanent() {
            Self::Refused
        } else if e.is_transient() {
            Self::Temporary
        } else if e.is_client() {
            Self::Other
        } else {
            Self::Connection
        }
    }

    /// Locale key of the sentence for the page.
    pub fn key(self) -> &'static str {
        match self {
            Self::Connection => "invite.mail_why.connection",
            Self::Refused => "invite.mail_why.refused",
            Self::Temporary => "invite.mail_why.temporary",
            Self::Other => "invite.mail_why.other",
        }
    }
}

/// Tells about a failure by mail and on the chat channels, in the background. Returns at
/// once. Only the mail is limited per app: the channels get every failure.
pub fn spawn_failure(st: &AppState, alert: FailureAlert, env: Vec<(String, String)>) {
    let cause = format!("{}: {}", alert.code, safe_error(&alert.error, &env));
    crate::web::monitoring::monitor_notify::spawn_job_failure(st, &alert, cause);
    let Some(mail) = st.alerts.prepare(&alert, &env, Instant::now()) else {
        return;
    };
    spawn_send(st, alert, mail);
}

pub fn spawn_send(st: &AppState, alert: FailureAlert, mail: Mail) {
    let st = st.clone();
    st.tasks.clone().job("alert mail", async move {
        let resource = match alert.kind {
            Kind::Test => "alerts".to_owned(),
            Kind::BackupFailed | Kind::DrillFailed | Kind::RestoreFailed => {
                format!("backup-target:{}", alert.app_id)
            }
            Kind::AuditExportFailed => "audit-export".to_owned(),
            Kind::StackDeploy => format!("stack:{}", alert.app_id),
            Kind::Deploy | Kind::Rollback | Kind::Build | Kind::AutoRollback => {
                format!("app:{}", alert.app_id)
            }
        };
        let (action, outcome, detail) = match st.alerts.send(&mail).await {
            Ok(()) => (
                actions::ALERT_SENT,
                Outcome::Success,
                serde_json::json!({ "kind": format!("{:?}", alert.kind), "code": alert.code }),
            ),
            Err(e) => {
                tracing::error!("alert mail for app {} failed: {e}", alert.app_id);
                (
                    actions::ALERT_FAILED,
                    Outcome::Failure,
                    serde_json::json!({
                        "kind": format!("{:?}", alert.kind),
                        "reason": one_line(&e, 200),
                    }),
                )
            }
        };
        audit(&st, None, action, &resource, outcome, detail).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert() -> FailureAlert {
        FailureAlert {
            kind: Kind::Deploy,
            app_id: Uuid::new_v4(),
            app: "web".into(),
            server: "srv-1".into(),
            digest: "sha256:abc".into(),
            code: "health_timeout".into(),
            error: "not healthy: DB_PASSWORD=hunter2hunter2 refused\nsecond line".into(),
        }
    }

    fn env() -> Vec<(String, String)> {
        vec![
            ("DB_PASSWORD".into(), "hunter2hunter2".into()),
            ("TOKEN".into(), "tok-9f8e7d6c".into()),
        ]
    }

    #[test]
    fn the_limiter_allows_one_mail_per_app_per_ten_minutes() {
        let l = RateLimiter::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let t0 = Instant::now();
        assert!(l.allow(a, t0));
        assert!(!l.allow(a, t0 + Duration::from_secs(1)));
        assert!(!l.allow(a, t0 + MIN_GAP - Duration::from_secs(1)));
        assert!(
            l.allow(b, t0 + Duration::from_secs(1)),
            "other app is separate"
        );
        assert!(l.allow(a, t0 + MIN_GAP), "window over");
        assert!(
            !l.allow(a, t0 + MIN_GAP + Duration::from_secs(5)),
            "window restarts"
        );
    }

    #[test]
    fn the_mail_has_no_secret_and_names_the_failure() {
        let m = compose(
            &alert(),
            Locale::En,
            Some("https://panel.example.com/"),
            &env(),
        );
        let all = format!("{}\n{}", m.subject, m.body);
        assert!(!all.contains("hunter2") && !all.contains("tok-9f8e"));
        assert!(all.contains("[redacted]"));
        for want in [
            "web",
            "srv-1",
            "sha256:abc",
            "health_timeout",
            "https://panel.example.com/apps/",
        ] {
            assert!(all.contains(want), "{want}");
        }
        assert!(
            m.body.contains("refused second line"),
            "the summary is one line"
        );
        assert!(m.subject.starts_with("[Qalaa] "));
    }

    #[test]
    fn a_long_error_is_cut_and_the_link_is_relative_without_a_public_url() {
        let mut a = alert();
        a.error = "x".repeat(5000);
        let m = compose(&a, Locale::En, None, &[]);
        assert!(m.body.len() < 2000);
        assert!(m.body.contains(&format!(": /apps/{}", a.app_id)));
    }

    #[test]
    fn the_test_mail_carries_no_app_data() {
        let mut a = alert();
        a.kind = Kind::Test;
        let m = compose(&a, Locale::En, None, &[]);
        assert!(!m.body.contains("srv-1") && !m.body.contains("sha256"));
    }

    #[test]
    fn only_a_plain_address_is_a_recipient() {
        let ok = parse_recipient("  new.user+qalaa@example.com ").unwrap();
        assert_eq!(ok.email.to_string(), "new.user+qalaa@example.com");
        assert!(ok.name.is_none());
        for bad in [
            "",
            "   ",
            "no-at-sign",
            "a@b.com, c@d.com",
            "a@b.com;c@d.com",
            "Name <a@b.com>",
            "\"x\" <a@b.com>",
            "a@b.com\r\nBcc: evil@example.com",
            "a@b.com\nSubject: x",
            "a b@example.com",
            "a@exam\u{e9}ple.com",
        ] {
            assert!(parse_recipient(bad).is_none(), "{bad:?}");
        }
        let long = format!("{}@example.com", "a".repeat(260));
        assert!(parse_recipient(&long).is_none());
    }

    #[test]
    fn the_invite_mail_holds_the_link_and_the_expiry_only() {
        let m = compose_invite(
            "https://panel.example.com/invite/TOKEN123",
            "2026-12-20 10:00",
        );
        let all = format!("{}\n{}", m.subject, m.body);
        assert!(all.contains("https://panel.example.com/invite/TOKEN123"));
        assert!(all.contains("2026-12-20 10:00"));
        assert!(m.subject.starts_with("[Qalaa] ") && m.subject.contains(" / "));
        assert!(!all.to_lowercase().contains("password"));
    }

    #[tokio::test]
    async fn an_invite_is_not_sent_when_alerts_are_off() {
        let to = parse_recipient("a@example.com").unwrap();
        let m = compose_invite("l", "e");
        assert!(Alerts::disabled().send_to(&to, &m).await.is_err());
    }

    #[test]
    fn without_smtp_settings_nothing_is_prepared() {
        let off = Alerts::disabled();
        assert!(!off.enabled());
        assert!(off.prepare(&alert(), &[], Instant::now()).is_none());
        let none = Alerts::configure(None, Some("ops@example.com"), None, None).unwrap();
        assert!(!none.enabled());
        let none = Alerts::configure(Some("smtps://u:p@h:465"), None, None, None).unwrap();
        assert!(!none.enabled());
    }

    #[test]
    fn configured_alerts_prepare_once_per_window() {
        let on = Alerts::configure(
            Some("smtps://user:pass@smtp.example.com:465"),
            Some("ops@example.com, dev@example.com"),
            None,
            Some("https://panel.example.com"),
        )
        .unwrap();
        assert!(on.enabled());
        let a = alert();
        let now = Instant::now();
        assert!(on.prepare(&a, &env(), now).is_some());
        assert!(on.prepare(&a, &env(), now).is_none());
        assert!(
            on.prepare_test(&a).is_some(),
            "the test button is not limited"
        );
    }

    #[test]
    fn bad_settings_are_refused_without_echoing_the_url() {
        let url = Some("smtps://user:pass@smtp.example.com:465");
        assert_eq!(
            Alerts::configure(url, Some("not-an-address"), None, None).err(),
            Some(ConfigError::Recipient)
        );
        assert_eq!(
            Alerts::configure(url, Some("a@example.com"), Some("nope"), None).err(),
            Some(ConfigError::Sender)
        );
        assert_eq!(
            Alerts::configure(Some("not a url"), Some("a@example.com"), None, None).err(),
            Some(ConfigError::SmtpUrl)
        );
        assert_eq!(
            Alerts::configure(url, Some("a@example.com"), None, Some("ftp://x")).err(),
            Some(ConfigError::PublicUrl)
        );
    }

    #[test]
    fn a_monitoring_mail_names_the_metric_and_the_event() {
        let a = RuleAlertText {
            firing: true,
            metric: "disk_pct".into(),
            severity: "critical".into(),
            label: "srv-1:/\nmnt".into(),
            value: Some(91.26),
            threshold: 85.0,
            detail: String::new(),
        };
        let m = compose_rule_alert(&a, Locale::En, Some("https://panel.example.com/"));
        assert!(m.subject.starts_with("[Qalaa] Alert") && !m.subject.contains(" / "));
        assert!(m.body.contains("91.3") && m.body.contains("85.0"));
        assert!(m.body.contains("srv-1:/ mnt"), "one line");
        assert!(
            m.body
                .contains("https://panel.example.com/monitoring/history")
        );
        let resolved = compose_rule_alert(
            &RuleAlertText {
                firing: false,
                value: None,
                ..a
            },
            Locale::En,
            None,
        );
        assert!(resolved.subject.contains("resolved") || resolved.subject.contains("Resolved"));
        assert!(resolved.body.contains(": -"));
    }

    #[test]
    fn without_smtp_no_monitoring_mail_is_prepared() {
        let a = RuleAlertText {
            firing: true,
            metric: "cpu_pct".into(),
            severity: "warning".into(),
            label: "x".into(),
            value: None,
            threshold: 1.0,
            detail: String::new(),
        };
        assert!(Alerts::disabled().prepare_rule_alert(&a).is_none());
        let on = Alerts::configure(
            Some("smtps://u:p@smtp.example.com:465"),
            Some("a@example.com"),
            None,
            None,
        )
        .unwrap();
        assert!(on.prepare_rule_alert(&a).is_some());
        assert!(
            on.prepare_rule_alert(&a).is_some(),
            "no per-app limiter here"
        );
    }

    #[test]
    fn a_mail_is_in_one_language_that_follows_the_setting() {
        let a = alert();
        let en = compose(&a, Locale::En, None, &[]);
        let ar = compose(&a, Locale::Ar, None, &[]);
        assert_ne!(en.subject, ar.subject);
        assert!(!en.subject.contains(" / ") && !ar.body.contains("-----"));
        let on = Alerts::configure(
            Some("smtps://u:p@smtp.example.com:465"),
            Some("a@example.com"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(on.prepare_test(&a), Some(ar));
        let on = on.in_language(Locale::En);
        assert_eq!(on.prepare_test(&a), Some(en));
    }

    #[test]
    fn known_secret_shapes_are_masked_in_the_mail_even_when_not_in_the_env() {
        let mut a = alert();
        a.error =
            "pull failed: https://bob:s3cretpw@registry.example.com/x token qlk_abcdefgh12345678 \
                   DB_PASSWORD=hunter2hunter2"
                .into();
        let m = compose(&a, Locale::En, None, &env());
        for leak in ["s3cretpw", "qlk_abcdefgh12345678", "hunter2"] {
            assert!(!m.body.contains(leak), "{leak}: {}", m.body);
        }
    }

    #[test]
    fn every_mail_key_is_translated() {
        use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in [
            "mail.subject.deploy_failed",
            "mail.subject.rollback_failed",
            "mail.subject.auto_rollback",
            "mail.subject.test",
            "mail.test_body",
            "mail.field.app",
            "mail.field.server",
            "mail.field.digest",
            "mail.field.code",
            "mail.field.error",
            "mail.field.link",
            "mail.subject.invite",
            "mail.invite.intro",
            "mail.invite.link",
            "mail.invite.expires",
        ] {
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
    }

    #[test]
    fn a_stack_alert_links_to_the_stack() {
        let mut a = alert();
        a.kind = Kind::StackDeploy;
        let mail = compose(&a, Locale::En, Some("https://panel.example"), &[]);
        assert!(
            mail.body
                .contains(&format!("https://panel.example/stacks/{}", a.app_id))
        );
    }

    #[test]
    fn a_failed_restore_names_the_app_the_safety_backup_and_that_it_may_be_stopped() {
        let a = FailureAlert {
            kind: Kind::RestoreFailed,
            app: "web / main".into(),
            digest: "11111111-2222".into(),
            ..alert()
        };
        let mail = compose(&a, Locale::En, None, &[]);
        assert!(mail.subject.contains("may be stopped"));
        assert!(mail.body.contains("web / main"));
        assert!(mail.body.contains("Safety backup: 11111111-2222"));
    }
}
