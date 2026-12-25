//! Alert channels besides email and the signed webhook: Slack and Discord incoming
//! webhooks and a Telegram bot. This module knows what an address or token must look like,
//! what to post, and how the secret is stored (sealed, never read back by a page).
//!
//! The address of a Slack or Discord channel must be on that service's own host, so a
//! typed address cannot turn the panel into a request forger. The delivery code still runs
//! `webhook::check` (public addresses only) before every send.

use sqlx::{PgPool, Row};

use super::webhook::{AlertEvent, UrlError, is_public_ip, parse_url};
use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::i18n::{Locale, REFERENCE, t};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Slack,
    Discord,
    Telegram,
    /// A topic on an ntfy server, public or self-hosted. The topic address is the secret.
    Ntfy,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Slack, Kind::Discord, Kind::Telegram, Kind::Ntfy];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Slack => "slack",
            Kind::Discord => "discord",
            Kind::Telegram => "telegram",
            Kind::Ntfy => "ntfy",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Slack and Discord hold an address; Telegram holds a bot token.
    pub fn is_token(self) -> bool {
        self == Kind::Telegram
    }
}

/// Why a channel setting was refused. The text never repeats the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    #[error("the address is not allowed: {0}")]
    Url(UrlError),
    #[error("the address does not belong to this service")]
    Host,
    #[error("the bot token is not valid")]
    Token,
    #[error("the chat id is not valid")]
    Chat,
    #[error("an address or token is required")]
    Missing,
    #[error("the address must end with a topic name")]
    Topic,
}

impl ChannelError {
    /// Translation key of the message.
    pub fn key(self) -> &'static str {
        match self {
            ChannelError::Url(e) => e.key(),
            ChannelError::Host => "channel.invalid.host",
            ChannelError::Token => "channel.invalid.token",
            ChannelError::Chat => "channel.invalid.chat",
            ChannelError::Missing => "channel.invalid.secret_required",
            ChannelError::Topic => "channel.invalid.topic",
        }
    }
}

/// An ntfy topic address: https, any host that passes the usual address rules (a server of
/// the owner's own included) and one path segment naming the topic. Returns the server root
/// and the topic. The public-address check still runs before every delivery.
fn ntfy_parts(secret: &str) -> Result<(String, String), ChannelError> {
    let s = secret.trim();
    let parsed = parse_url(s).map_err(ChannelError::Url)?;
    // A private or loopback address (or a name for one) is refused at save time too.
    if parsed.host.eq_ignore_ascii_case("localhost")
        || parsed.literal.is_some_and(|ip| !is_public_ip(ip))
    {
        return Err(ChannelError::Url(UrlError::Private));
    }
    let rest = s.strip_prefix("https://").unwrap_or_default();
    let (authority, topic) = rest.split_once('/').unwrap_or((rest, ""));
    let topic_ok = (1..=64).contains(&topic.len())
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if topic_ok {
        Ok((format!("https://{authority}/"), topic.to_owned()))
    } else {
        Err(ChannelError::Topic)
    }
}

fn address_ok(kind: Kind, secret: &str) -> Result<(), ChannelError> {
    let s = secret.trim();
    parse_url(s).map_err(ChannelError::Url)?;
    let rest = s.strip_prefix("https://").unwrap_or_default();
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (hosts, prefix): (&[&str], &str) = match kind {
        Kind::Slack => (&["hooks.slack.com"], "services/"),
        _ => (&["discord.com", "discordapp.com"], "api/webhooks/"),
    };
    if hosts.iter().any(|h| authority.eq_ignore_ascii_case(h))
        && path.starts_with(prefix)
        && path.len() > prefix.len()
    {
        Ok(())
    } else {
        Err(ChannelError::Host)
    }
}

fn token_ok(t: &str) -> bool {
    let Some((id, key)) = t.split_once(':') else {
        return false;
    };
    (3..=15).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && (30..=50).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A numeric chat id (groups are negative) or an `@channelname`.
fn chat_ok(c: &str) -> bool {
    if let Some(name) = c.strip_prefix('@') {
        return (5..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = c.strip_prefix('-').unwrap_or(c);
    (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Syntax checks for what the Owner typed. No network access.
pub fn validate(kind: Kind, secret: &str, chat_id: &str) -> Result<(), ChannelError> {
    match kind {
        Kind::Slack | Kind::Discord => address_ok(kind, secret),
        Kind::Ntfy => ntfy_parts(secret).map(|_| ()),
        Kind::Telegram => {
            if !token_ok(secret.trim()) {
                Err(ChannelError::Token)
            } else if !chat_ok(chat_id.trim()) {
                Err(ChannelError::Chat)
            } else {
                Ok(())
            }
        }
    }
}

/// Only the chat id of a Telegram channel can change without a new token.
pub fn validate_chat(kind: Kind, chat_id: &str) -> Result<(), ChannelError> {
    if kind == Kind::Telegram && !chat_ok(chat_id.trim()) {
        return Err(ChannelError::Chat);
    }
    Ok(())
}

// ---- message ---------------------------------------------------------------

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect()
}

/// One plain line for people, in the language of the channel: what happened, where, and the
/// numbers.
pub fn message(l: Locale, e: &AlertEvent<'_>) -> String {
    if e.event == "test" {
        return t(l, "channel.msg.test");
    }
    let numbers = e.value.map_or_else(String::new, |v| {
        format!(
            " ({v:.1}, {} {:.1})",
            t(l, "channel.msg.threshold"),
            e.threshold
        )
    });
    let word = match e.event {
        "firing" => t(l, "channel.msg.firing"),
        "resolved" => t(l, "channel.msg.resolved"),
        other => other.to_uppercase(),
    };
    let cause = match e.detail {
        "" => String::new(),
        d => format!(" - {}", clean(d, 300)),
    };
    format!(
        "{} [{}] {}: {}{}{cause}",
        word,
        clean(e.severity, 20),
        clean(e.label, 200),
        clean(e.metric, 64),
        numbers
    )
}

/// Slack reads `&`, `<` and `>` as markup (`<!channel>` pings everyone).
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Where to post and what. The URL holds the secret, so it never goes in a log.
pub struct Request {
    pub url: String,
    pub body: String,
}

pub fn request(
    kind: Kind,
    secret: &str,
    chat_id: &str,
    l: Locale,
    e: &AlertEvent<'_>,
) -> Result<Request, ChannelError> {
    validate(kind, secret, chat_id)?;
    let text = message(l, e);
    let secret = secret.trim();
    Ok(match kind {
        Kind::Slack => Request {
            url: secret.to_owned(),
            body: serde_json::json!({ "text": slack_escape(&text) }).to_string(),
        },
        Kind::Discord => Request {
            url: secret.to_owned(),
            body: serde_json::json!({ "content": text, "allowed_mentions": { "parse": [] } })
                .to_string(),
        },
        Kind::Ntfy => {
            // ntfy takes a JSON publish at the server root, so the sender's JSON content
            // type is right and the topic never has to be a path in the request.
            let (url, topic) = ntfy_parts(secret)?;
            Request {
                url,
                body: serde_json::json!({
                    "topic": topic,
                    "title": "Qalaa",
                    "message": text,
                })
                .to_string(),
            }
        }
        Kind::Telegram => Request {
            url: format!("https://api.telegram.org/bot{secret}/sendMessage"),
            body: serde_json::json!({
                "chat_id": chat_id.trim(),
                "text": text,
                "disable_web_page_preview": true,
            })
            .to_string(),
        },
    })
}

// ---- storage ---------------------------------------------------------------

pub(crate) fn aad(kind: Kind) -> Vec<u8> {
    format!("alert-channel:{}", kind.as_str()).into_bytes()
}

/// What a page may show: never the secret.
#[derive(Debug, Clone)]
pub struct ChannelView {
    pub kind: Kind,
    pub chat_id: String,
    pub enabled: bool,
    /// The language this channel receives its alert text in.
    pub language: Locale,
}

pub struct ChannelConfig {
    pub kind: Kind,
    pub secret: String,
    pub chat_id: String,
    pub enabled: bool,
    pub language: Locale,
}

/// A stored language code; one the panel no longer knows falls back to the reference language.
fn language_of(code: &str) -> Locale {
    Locale::from_code(code).unwrap_or(REFERENCE)
}

impl std::fmt::Debug for ChannelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelConfig")
            .field("kind", &self.kind)
            .field("secret", &"<redacted>")
            .field("chat_id", &self.chat_id)
            .field("enabled", &self.enabled)
            .field("language", &self.language)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ChannelStoreError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("secret: {0}")]
    Seal(#[from] AuthError),
    #[error("stored secret is not text")]
    NotText,
}

pub async fn list_views(pool: &PgPool) -> Result<Vec<ChannelView>, sqlx::Error> {
    let rows =
        sqlx::query("SELECT kind, chat_id, enabled, language FROM alert_channels ORDER BY kind")
            .fetch_all(pool)
            .await?;
    let mut out = Vec::new();
    for r in &rows {
        let kind: String = r.try_get("kind")?;
        if let Some(kind) = Kind::parse(&kind) {
            out.push(ChannelView {
                kind,
                chat_id: r.try_get("chat_id")?,
                enabled: r.try_get("enabled")?,
                language: language_of(&r.try_get::<String, _>("language")?),
            });
        }
    }
    Ok(out)
}

/// Saves a channel. With a new `secret` the stored one is replaced; without one it stays.
/// Returns false when there is no secret yet and none was given.
pub async fn put(
    pool: &PgPool,
    vault: &SecretBox,
    kind: Kind,
    secret: Option<&str>,
    chat_id: &str,
    enabled: bool,
    language: Locale,
) -> Result<bool, ChannelStoreError> {
    match secret {
        Some(s) => {
            let sealed = vault.seal(s.trim().as_bytes(), &aad(kind))?;
            sqlx::query(
                "INSERT INTO alert_channels (kind, secret_enc, chat_id, enabled, language) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (kind) DO UPDATE
                   SET secret_enc = EXCLUDED.secret_enc, chat_id = EXCLUDED.chat_id,
                       enabled = EXCLUDED.enabled, language = EXCLUDED.language,
                       updated_at = now()",
            )
            .bind(kind.as_str())
            .bind(sealed)
            .bind(chat_id.trim())
            .bind(enabled)
            .bind(language.code())
            .execute(pool)
            .await?;
            Ok(true)
        }
        None => Ok(sqlx::query(
            "UPDATE alert_channels SET chat_id = $2, enabled = $3, language = $4, updated_at = now()
             WHERE kind = $1",
        )
        .bind(kind.as_str())
        .bind(chat_id.trim())
        .bind(enabled)
        .bind(language.code())
        .execute(pool)
        .await?
        .rows_affected()
            == 1),
    }
}

pub async fn delete(pool: &PgPool, kind: Kind) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_channels WHERE kind = $1")
        .bind(kind.as_str())
        .execute(pool)
        .await?;
    Ok(())
}

/// The channels that are on, with their secrets opened. Only the delivery code calls this.
pub async fn list_enabled(
    pool: &PgPool,
    vault: &SecretBox,
) -> Result<Vec<ChannelConfig>, ChannelStoreError> {
    let rows = sqlx::query(
        "SELECT kind, secret_enc, chat_id, enabled, language FROM alert_channels WHERE enabled ORDER BY kind",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let name: String = r.try_get("kind")?;
        let Some(kind) = Kind::parse(&name) else {
            continue;
        };
        let sealed: Vec<u8> = r.try_get("secret_enc")?;
        let secret = String::from_utf8(vault.open(&sealed, &aad(kind))?)
            .map_err(|_| ChannelStoreError::NotText)?;
        out.push(ChannelConfig {
            kind,
            secret,
            chat_id: r.try_get("chat_id")?,
            enabled: r.try_get("enabled")?,
            language: language_of(&r.try_get::<String, _>("language")?),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tok(id_len: usize, key_len: usize) -> String {
        format!("{}:{}", "1".repeat(id_len), "a".repeat(key_len))
    }

    #[test]
    fn token_ok_edges_of_the_id_and_the_key() {
        assert!(!token_ok(&tok(2, 35)), "2 digit id is too short");
        assert!(token_ok(&tok(3, 35)), "3 digit id is the shortest allowed");
        assert!(token_ok(&tok(15, 35)), "15 digit id is the longest allowed");
        assert!(!token_ok(&tok(16, 35)), "16 digit id is too long");
        assert!(!token_ok(&tok(9, 29)), "29 character key is too short");
        assert!(
            token_ok(&tok(9, 30)),
            "30 character key is the shortest allowed"
        );
        assert!(
            token_ok(&tok(9, 50)),
            "50 character key is the longest allowed"
        );
        assert!(!token_ok(&tok(9, 51)), "51 character key is too long");
        assert!(token_ok(&format!(
            "123456789:{}-_{}",
            "A".repeat(15),
            "9".repeat(15)
        )));
    }

    #[test]
    fn token_ok_refuses_the_wrong_shapes() {
        let key = "a".repeat(35);
        assert!(!token_ok(&format!("123456789{key}")), "no colon");
        assert!(!token_ok(&format!("123456789: {key}")), "space in the key");
        assert!(
            !token_ok(&format!("123456789:{}b c", "a".repeat(32))),
            "space inside"
        );
        assert!(!token_ok(&format!("12345678x:{key}")), "letter in the id");
        assert!(!token_ok(&format!("-12345678:{key}")), "sign in the id");
        assert!(!token_ok(&format!(":{key}")), "empty id");
        assert!(!token_ok("123456789:"), "empty key");
        assert!(!token_ok(&format!(
            "123456789:{}/{}",
            "a".repeat(20),
            "a".repeat(20)
        )));
        assert!(!token_ok(&format!("123456789:{key}:{key}")), "second colon");
        assert!(!token_ok(""), "empty");
    }

    #[test]
    fn chat_ok_channel_names() {
        let name = |n: usize| format!("@{}", "a".repeat(n));
        assert!(!chat_ok(&name(4)), "4 characters is too short");
        assert!(chat_ok(&name(5)), "5 characters is the shortest allowed");
        assert!(chat_ok(&name(32)), "32 characters is the longest allowed");
        assert!(!chat_ok(&name(33)), "33 characters is too long");
        assert!(chat_ok("@My_Channel1"), "letters, digits and underscore");
        assert!(!chat_ok("@my-channel"), "a hyphen is not allowed");
        assert!(!chat_ok("@my channel"), "a space is not allowed");
        assert!(!chat_ok("@"), "a bare at sign");
    }

    #[test]
    fn chat_ok_numeric_ids() {
        assert!(chat_ok("123456789"), "a user id");
        assert!(chat_ok("-1001234567890"), "a negative group id");
        assert!(chat_ok("1"), "one digit");
        assert!(!chat_ok("-"), "a minus sign alone");
        assert!(!chat_ok(""), "empty");
        assert!(chat_ok(&"9".repeat(20)), "20 digits is the longest allowed");
        assert!(!chat_ok(&"9".repeat(21)), "21 digits is too long");
        assert!(
            !chat_ok(&format!("-{}", "9".repeat(21))),
            "21 digits with a sign"
        );
        assert!(!chat_ok("--1"), "two signs");
        assert!(!chat_ok("+1"), "a plus sign");
        assert!(!chat_ok("12 34"), "a space");
        assert!(!chat_ok("12a"), "a letter");
    }

    const TOKEN: &str = "123456789:AAH-abcdefghijklmnopqrstuvwxyz012345";

    fn ev<'a>(event: &'a str, label: &'a str) -> AlertEvent<'a> {
        AlertEvent {
            detail: "",
            event,
            id: 1,
            metric: "disk_pct",
            severity: "critical",
            target: "t",
            label,
            value: Some(91.5),
            threshold: 85.0,
            at: 0,
        }
    }

    #[test]
    fn slack_and_discord_addresses_must_be_on_the_service_host() {
        for ok in [
            "https://hooks.slack.com/services/T000/B000/XXXXXXXX",
            "https://discord.com/api/webhooks/123/abcDEF",
            "https://discordapp.com/api/webhooks/123/abcDEF?wait=true",
        ] {
            let kind = if ok.contains("slack") {
                Kind::Slack
            } else {
                Kind::Discord
            };
            assert_eq!(validate(kind, ok, ""), Ok(()), "{ok}");
        }
        for (kind, bad) in [
            (Kind::Slack, "https://evil.example/services/T/B/X"),
            (
                Kind::Slack,
                "https://hooks.slack.com.evil.example/services/T/B/X",
            ),
            (
                Kind::Slack,
                "https://hooks.slack.com@evil.example/services/T",
            ),
            (Kind::Slack, "https://hooks.slack.com/other/path"),
            (Kind::Slack, "https://hooks.slack.com:8443/services/T/B/X"),
            (Kind::Discord, "https://127.0.0.1/api/webhooks/1/a"),
            (Kind::Discord, "https://discord.com/api/webhooks/"),
            (Kind::Discord, "https://hooks.slack.com/services/T/B/X"),
        ] {
            assert!(validate(kind, bad, "").is_err(), "{bad}");
        }
        assert_eq!(
            validate(Kind::Slack, "http://hooks.slack.com/services/T/B/X", ""),
            Err(ChannelError::Url(UrlError::Scheme))
        );
    }

    #[test]
    fn ntfy_needs_https_and_one_topic_segment() {
        for ok in [
            "https://ntfy.sh/my-alerts",
            "https://push.example.net:8443/Alerts_1",
            " https://ntfy.sh/abc ",
        ] {
            assert_eq!(validate(Kind::Ntfy, ok, ""), Ok(()), "{ok}");
        }
        for bad in [
            "https://ntfy.sh",
            "https://ntfy.sh/",
            "https://ntfy.sh/a/b",
            "https://ntfy.sh/a?x=1",
            "https://ntfy.sh/..",
        ] {
            assert_eq!(
                validate(Kind::Ntfy, bad, ""),
                Err(ChannelError::Topic),
                "{bad}"
            );
        }
        assert_eq!(
            validate(Kind::Ntfy, "http://ntfy.sh/abc", ""),
            Err(ChannelError::Url(UrlError::Scheme))
        );
        assert!(validate(Kind::Ntfy, "https://user:pw@ntfy.sh/abc", "").is_err());
        assert!(validate(Kind::Ntfy, "https://localhost/abc", "").is_err());
        assert!(validate(Kind::Ntfy, "https://127.0.0.1/abc", "").is_err());
    }

    #[test]
    fn ntfy_publishes_json_to_the_server_root_without_the_topic_in_the_url() {
        let r = request(
            Kind::Ntfy,
            "https://ntfy.sh/secret-topic",
            "",
            Locale::En,
            &ev("firing", "srv"),
        )
        .unwrap();
        assert_eq!(r.url, "https://ntfy.sh/");
        assert!(!r.url.contains("secret-topic"));
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v["topic"], "secret-topic");
        assert!(v["message"].as_str().unwrap().starts_with("FIRING"));
        assert!(
            request(
                Kind::Ntfy,
                "https://ntfy.sh/a/b",
                "",
                Locale::En,
                &ev("firing", "x")
            )
            .is_err()
        );
    }

    #[test]
    fn telegram_needs_a_token_and_a_chat() {
        assert_eq!(validate(Kind::Telegram, TOKEN, "-1001234567890"), Ok(()));
        assert_eq!(validate(Kind::Telegram, TOKEN, "@my_channel"), Ok(()));
        assert_eq!(
            validate(Kind::Telegram, "nope", "1"),
            Err(ChannelError::Token)
        );
        assert_eq!(
            validate(Kind::Telegram, "12:short", "1"),
            Err(ChannelError::Token)
        );
        for bad in ["", "abc", "12 3", "@ab", "--1", "1/2"] {
            assert_eq!(
                validate(Kind::Telegram, TOKEN, bad),
                Err(ChannelError::Chat),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_message_is_one_line_with_the_numbers() {
        let m = message(Locale::En, &ev("firing", "srv / disk /"));
        assert_eq!(
            m,
            "FIRING [critical] srv / disk /: disk_pct (91.5, threshold 85.0)"
        );
        let none = AlertEvent {
            detail: "",
            value: None,
            ..ev("firing", "app")
        };
        assert_eq!(
            message(Locale::En, &none),
            "FIRING [critical] app: disk_pct"
        );
        assert!(message(Locale::En, &ev("test", "x")).contains("test message"));
        let nl = message(Locale::En, &ev("resolved", "a\r\nb\u{7}c"));
        assert!(!nl.contains('\n') && !nl.contains('\r') && !nl.contains('\u{7}'));
        assert!(message(Locale::En, &ev("firing", &"x".repeat(5000))).len() < 400);
    }

    #[test]
    fn the_message_follows_the_language_of_the_channel() {
        let ar = message(Locale::Ar, &ev("firing", "srv"));
        let en = message(Locale::En, &ev("firing", "srv"));
        assert_ne!(ar, en);
        assert!(ar.contains("91.5") && ar.contains("85.0"), "{ar}");
        assert_ne!(
            message(Locale::Ar, &ev("resolved", "srv")),
            message(Locale::Ar, &ev("firing", "srv"))
        );
        assert_ne!(
            message(Locale::Ar, &ev("test", "x")),
            message(Locale::En, &ev("test", "x"))
        );
    }

    #[test]
    fn a_stored_language_the_panel_does_not_know_falls_back_to_the_reference() {
        assert_eq!(language_of("ar"), Locale::Ar);
        assert_eq!(language_of("xx"), REFERENCE);
        assert_eq!(language_of(""), REFERENCE);
    }
    #[test]
    fn each_kind_posts_its_own_shape_and_cannot_ping_everyone() {
        let e = ev("firing", "<!channel> & co");
        let s = request(
            Kind::Slack,
            "https://hooks.slack.com/services/T/B/X",
            "",
            Locale::En,
            &e,
        )
        .unwrap();
        assert_eq!(s.url, "https://hooks.slack.com/services/T/B/X");
        let v: serde_json::Value = serde_json::from_str(&s.body).unwrap();
        let text = v["text"].as_str().unwrap();
        assert!(text.contains("&lt;!channel&gt; &amp; co") && !text.contains("<!"));

        let d = request(
            Kind::Discord,
            "https://discord.com/api/webhooks/1/a",
            "",
            Locale::En,
            &e,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&d.body).unwrap();
        assert_eq!(v["allowed_mentions"]["parse"], serde_json::json!([]));
        assert!(v["content"].as_str().unwrap().starts_with("FIRING"));

        let t = request(Kind::Telegram, TOKEN, " -100123 ", Locale::En, &e).unwrap();
        assert_eq!(
            t.url,
            format!("https://api.telegram.org/bot{TOKEN}/sendMessage")
        );
        let v: serde_json::Value = serde_json::from_str(&t.body).unwrap();
        assert_eq!(v["chat_id"], "-100123");
        assert!(!t.body.contains(TOKEN), "the body never holds the token");
    }

    #[test]
    fn a_request_is_refused_for_a_bad_secret() {
        assert!(
            request(
                Kind::Slack,
                "https://evil.example/services/T",
                "",
                Locale::En,
                &ev("firing", "x")
            )
            .is_err()
        );
    }

    #[test]
    fn the_config_never_prints_its_secret() {
        let c = ChannelConfig {
            kind: Kind::Telegram,
            secret: TOKEN.to_owned(),
            chat_id: "1".into(),
            enabled: true,
            language: Locale::En,
        };
        assert!(!format!("{c:?}").contains("AAH"));
    }

    #[test]
    fn every_refusal_is_translated_and_kinds_round_trip() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for e in [
            ChannelError::Url(UrlError::Scheme),
            ChannelError::Host,
            ChannelError::Token,
            ChannelError::Chat,
            ChannelError::Missing,
            ChannelError::Topic,
        ] {
            assert!(
                ar.contains_key(e.key()) && en.contains_key(e.key()),
                "{e:?}"
            );
            assert!(!e.to_string().contains("://"));
        }
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
            let key = format!("channel.kind.{}", k.as_str());
            assert!(ar.contains_key(&key) && en.contains_key(&key));
        }
        assert_eq!(Kind::parse("sms"), None);
    }
}
