//! Log output shared by both binaries: the log format switch (`QALAA_LOG_FORMAT`) and a
//! redaction filter. `Secret` hides itself, but a token copied into a plain `String` and
//! logged is not caught by it, so every finished log line passes through [`redact`] before it
//! reaches stdout.

use std::borrow::Cow;
use std::io::{self, Write};

/// What replaces a secret value.
pub const MASK: &str = "[redacted]";

/// Fewest token characters after `qlk_` that count as a token (a real one has 43).
const MIN_TOKEN_BODY: usize = 8;
/// Fewest hex digits after `sha256=` that count as a signature (a real one has 64).
const MIN_SIGNATURE_HEX: usize = 8;

/// How log lines are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human readable lines, what the binaries always printed.
    Text,
    /// One JSON object per line.
    Json,
}

impl LogFormat {
    /// Parses the value of `QALAA_LOG_FORMAT`. An empty value means the default.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "QALAA_LOG_FORMAT must be 'text' or 'json', not '{other}'"
            )),
        }
    }

    /// Reads `QALAA_LOG_FORMAT`; unset means text. An unknown value is an error, so a typo
    /// stops the start instead of silently changing what a log shipper receives.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("QALAA_LOG_FORMAT") {
            Ok(v) => Self::parse(&v),
            Err(std::env::VarError::NotPresent) => Ok(Self::Text),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err("QALAA_LOG_FORMAT must be 'text' or 'json'".into())
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Shape {
    Token,
    Signature,
    Url,
}

const MARKERS: [(&str, Shape); 3] = [
    ("qlk_", Shape::Token),
    ("sha256=", Shape::Signature),
    ("://", Shape::Url),
];

/// Replaces the values of the known secret shapes in one log line with [`MASK`]:
/// `qlk_` API tokens, `sha256=` signatures and the user and password of
/// `scheme://user:password@host` URLs. Any other text is returned untouched, without a copy.
pub fn redact(line: &str) -> Cow<'_, str> {
    if !MARKERS.iter().any(|(m, _)| line.contains(*m)) {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    loop {
        let next = MARKERS
            .iter()
            .filter_map(|(m, shape)| rest.find(*m).map(|at| (at, m.len(), *shape)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, len, shape)) = next else {
            out.push_str(rest);
            break;
        };
        let (before, from_marker) = rest.split_at(at);
        out.push_str(before);
        let (marker, after) = from_marker.split_at(len);
        rest = match shape {
            Shape::Token => mask_run(&mut out, marker, after, is_token_char, MIN_TOKEN_BODY),
            Shape::Signature => mask_run(
                &mut out,
                marker,
                after,
                |b| b.is_ascii_hexdigit(),
                MIN_SIGNATURE_HEX,
            ),
            Shape::Url => mask_userinfo(&mut out, marker, after),
        };
    }
    Cow::Owned(out)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Writes `marker` and, when a run of at least `min` matching bytes follows, [`MASK`] in place
/// of that run. Returns the text after the run. Matching bytes are ASCII, so the cut is always
/// on a character boundary.
fn mask_run<'a>(
    out: &mut String,
    marker: &str,
    after: &'a str,
    is_member: fn(u8) -> bool,
    min: usize,
) -> &'a str {
    out.push_str(marker);
    let run = after.bytes().take_while(|b| is_member(*b)).count();
    if run < min {
        return after;
    }
    out.push_str(MASK);
    &after[run..]
}

/// After `://`: when the authority holds `user:password@`, writes [`MASK`] in place of
/// `user:password`. A user name without a password is not a secret and stays.
fn mask_userinfo<'a>(out: &mut String, marker: &str, after: &'a str) -> &'a str {
    out.push_str(marker);
    let end = after
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '\\' | '<' | '>')
        })
        .unwrap_or(after.len());
    let authority = &after[..end];
    match authority.rfind('@') {
        Some(at) if authority[..at].contains(':') => {
            out.push_str(MASK);
            &after[at..]
        }
        _ => after,
    }
}

/// A writer that holds one log line and passes it through [`redact`] when it is finished.
/// The `fmt` layer writes a whole event, then drops its writer, so a secret is never split
/// across two chunks.
pub struct RedactWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> RedactWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }

    fn emit(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.buf);
        let result = self.inner.write_all(redact(&text).as_bytes());
        self.buf.clear();
        result
    }
}

impl<W: Write> Write for RedactWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.emit()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactWriter<W> {
    fn drop(&mut self) {
        // A closed stdout cannot be reported anywhere; there is nothing left to do.
        let _ = self.emit();
    }
}

/// The writer of both binaries: redacted standard output. Pass it to
/// `tracing_subscriber::fmt().with_writer(..)`; a plain function is a `MakeWriter`.
pub fn stdout() -> RedactWriter<io::Stdout> {
    RedactWriter::new(io::stdout())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "qlk_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abc";
    const SIG: &str = "sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_token_is_masked_and_the_rest_stays() {
        let line = format!("auth failed for {TOKEN} from 10.0.0.1");
        let out = redact(&line);
        assert_eq!(out, "auth failed for qlk_[redacted] from 10.0.0.1");
    }

    #[test]
    fn a_signature_is_masked() {
        let line = format!("bad signature {SIG}, ignoring");
        let out = redact(&line);
        assert_eq!(out, "bad signature sha256=[redacted], ignoring");
    }

    #[test]
    fn url_credentials_are_masked_and_the_host_stays() {
        assert_eq!(
            redact("db at postgres://qalaa:s3cr@t@db.internal:5432/qalaa?sslmode=require"),
            "db at postgres://[redacted]@db.internal:5432/qalaa?sslmode=require"
        );
        assert_eq!(
            redact(r#"{"url":"https://bob:pw@example.com"}"#),
            r#"{"url":"https://[redacted]@example.com"}"#
        );
    }

    #[test]
    fn several_secrets_in_one_line_are_all_masked() {
        let line = format!("{TOKEN} {SIG} https://u:p@h/x {TOKEN}");
        let out = redact(&line);
        assert_eq!(
            out,
            "qlk_[redacted] sha256=[redacted] https://[redacted]@h/x qlk_[redacted]"
        );
    }

    #[test]
    fn normal_lines_are_returned_unchanged_without_a_copy() {
        for line in [
            "listening on 127.0.0.1:3000",
            "deploy finished app=web server=main digest=sha256:abc",
            "visit https://example.com/path?a=b@c now",
            "https://user@example.com has no password",
            "the qlk_ prefix and sha256= label alone, or qlk_short",
            "سجل عربي بدون أسرار ://",
        ] {
            assert_eq!(redact(line), line);
        }
        assert!(matches!(
            redact("listening on 127.0.0.1:3000"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn non_ascii_text_around_a_secret_survives() {
        let line = format!("فشل {TOKEN} للمستخدم");
        let out = redact(&line);
        assert_eq!(out, "فشل qlk_[redacted] للمستخدم");
    }

    #[test]
    fn the_writer_masks_a_secret_split_over_several_writes() {
        let mut sink = Vec::new();
        {
            let mut w = RedactWriter::new(&mut sink);
            w.write_all(b"token qlk_AbCdEf").unwrap();
            w.write_all(b"GhIjKlMnOpQrStUv done\n").unwrap();
        }
        assert_eq!(
            String::from_utf8(sink).unwrap(),
            "token qlk_[redacted] done\n"
        );
    }

    #[test]
    fn a_json_line_stays_valid_json_after_masking() {
        let line = format!(r#"{{"level":"INFO","fields":{{"message":"x {TOKEN} {SIG}"}}}}"#);
        let out = redact(&line);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["fields"]["message"], "x qlk_[redacted] sha256=[redacted]");
    }

    #[test]
    fn redaction_is_fast_enough_for_a_log_loop() {
        let line = "deploy finished app=web server=main digest=sha256:abc code=ok";
        let start = std::time::Instant::now();
        for _ in 0..100_000 {
            assert!(matches!(redact(line), Cow::Borrowed(_)));
        }
        // 100k clean lines: a generous bound that a per-line regex or copy would still meet,
        // so it only catches something quadratic.
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn log_format_accepts_text_json_and_rejects_the_rest() {
        assert_eq!(LogFormat::parse(""), Ok(LogFormat::Text));
        assert_eq!(LogFormat::parse("text"), Ok(LogFormat::Text));
        assert_eq!(LogFormat::parse(" JSON "), Ok(LogFormat::Json));
        let err = LogFormat::parse("xml").unwrap_err();
        assert!(err.contains("QALAA_LOG_FORMAT") && err.contains("'xml'"));
    }
}
