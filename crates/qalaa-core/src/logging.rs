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

/// Replaces secrets in one log line with [`MASK`]: `qlk_` API tokens, `sha256=` signatures,
/// the user and password of `scheme://user:password@host` URLs, and the value of every
/// `KEY=value`, `KEY: value` or JSON `"key":"value"` pair whose key names a secret (see
/// [`key_is_sensitive`]). Any other text is returned untouched, without a copy.
pub fn redact(line: &str) -> Cow<'_, str> {
    let shaped = redact_shapes(line);
    match mask_pairs(&shaped) {
        Some(masked) => Cow::Owned(masked),
        None => shaped,
    }
}

/// Key words (case-insensitive, anywhere in one `_`, `-` or `.` separated part of a key) that
/// mark the value as a secret.
const SENSITIVE_WORDS: [&[u8]; 8] = [
    b"password",
    b"passwd",
    b"secret",
    b"token",
    b"credential",
    b"apikey",
    b"accesskey",
    b"privatekey",
];

fn contains_ci(hay: &str, needle: &[u8]) -> bool {
    hay.as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Whether a key names a secret: it holds a sensitive word, is exactly `auth` or
/// `authorization`, or is `api_key`, `access_key` or `private_key` split over two parts.
/// `author`, `monkey` and `keyboard` are not secrets.
fn key_is_sensitive(key: &str) -> bool {
    let mut prev = "";
    for part in key.split(['_', '-', '.']) {
        if SENSITIVE_WORDS.iter().any(|w| contains_ci(part, w))
            || part.eq_ignore_ascii_case("auth")
            || part.eq_ignore_ascii_case("authorization")
        {
            return true;
        }
        if part.eq_ignore_ascii_case("key")
            && ["api", "access", "private"]
                .iter()
                .any(|p| prev.eq_ignore_ascii_case(p))
        {
            return true;
        }
        prev = part;
    }
    false
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_quote(b: Option<&u8>) -> bool {
    matches!(b, Some(b'"' | b'\''))
}

/// After a key ending at `at`: where its value starts, when a `=` or `:` (optionally after a
/// closing quote, escaped or not, and spaces) follows. `://` is a URL, not a pair.
fn pair_value_start(b: &[u8], at: usize) -> Option<(usize, &'static str)> {
    let mut j = at;
    // The quote text that keeps the line valid JSON when the value is not a string.
    let mut wrap = "";
    if b.get(j) == Some(&b'\\') && b.get(j + 1) == Some(&b'"') {
        j += 2;
        wrap = "\\\"";
    } else if b.get(j) == Some(&b'\\') && is_quote(b.get(j + 1)) {
        j += 2;
    } else if is_quote(b.get(j)) {
        if b.get(j) == Some(&b'"') {
            wrap = "\"";
        }
        j += 1;
    }
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    match b.get(j) {
        Some(b'=') => {}
        // Only `://` is a URL scheme; `:/secret` is a value that starts with a slash.
        Some(b':') if !(b.get(j + 1) == Some(&b'/') && b.get(j + 2) == Some(&b'/')) => {}
        _ => return None,
    }
    j += 1;
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    Some((j, wrap))
}

/// The byte range of the value that starts at `vs`: the inside of a quoted value (a quote
/// escaped with a backslash, as in embedded JSON, is handled), or a bare run up to whitespace
/// or one of `, ; & " }`. A `Bearer` or `Basic` scheme word takes the credential after it
/// along. A quote that never closes runs to the end of the line, so nothing is left in the
/// clear. Every cut is on an ASCII byte, so the range is on character boundaries.
fn value_span(line: &str, vs: usize) -> (usize, usize) {
    let b = line.as_bytes();
    let slashes = b
        .get(vs..)
        .map_or(0, |r| r.iter().take_while(|&&c| c == b'\\').count());
    let quoted = match b.get(vs + slashes) {
        Some(&q) if q == b'"' || q == b'\'' => Some((slashes + 1, slashes, q)),
        _ => None,
    };
    if let Some((open, depth, quote)) = quoted {
        let from = vs + open;
        let mut k = from;
        while k < b.len() {
            if b[k] == b'\\' {
                // The value ends at a quote written with as many backslashes as its opening
                // one. A quote with more is part of the value (embedded JSON).
                let run = b[k..].iter().take_while(|&&c| c == b'\\').count();
                let quote_follows = b.get(k + run) == Some(&quote);
                if depth > 0 && quote_follows && run == depth {
                    break;
                }
                k += run + usize::from(quote_follows);
            } else if depth == 0 && b[k] == quote {
                break;
            } else {
                k += 1;
            }
        }
        return (from, k.min(b.len()));
    }
    // A bare run ends at whitespace or `, ; & " }`. An escaped quote means the run sits inside a
    // JSON string: it then goes on to that string's unescaped closing quote, so no tail is left.
    let run_end = |from: usize| {
        let mut k = from;
        let mut in_string = false;
        while k < b.len() {
            let c = b[k];
            if c == b'\\' {
                let run = b[k..].iter().take_while(|&&x| x == b'\\').count();
                let escaped_quote = run % 2 == 1 && b.get(k + run) == Some(&b'"');
                in_string |= escaped_quote;
                k += run + usize::from(escaped_quote);
                continue;
            }
            let stop = if in_string {
                c == b'"'
            } else {
                c.is_ascii_whitespace() || matches!(c, b',' | b';' | b'&' | b'"' | b'}')
            };
            if stop {
                break;
            }
            k += 1;
        }
        k
    };
    let mut end = run_end(vs);
    let word = &line[vs..end];
    if (word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic"))
        && matches!(b.get(end), Some(b' ' | b'\t'))
    {
        let mut next = end;
        while matches!(b.get(next), Some(b' ' | b'\t')) {
            next += 1;
        }
        end = run_end(next);
    }
    (vs, end)
}

/// Masks the value of every pair whose key names a secret. `None` when nothing changed, so
/// the caller keeps the borrowed line.
fn mask_pairs(line: &str) -> Option<String> {
    let b = line.as_bytes();
    if !b.iter().any(|c| matches!(c, b'=' | b':')) {
        return None;
    }
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut i = 0;
    while i < b.len() {
        if !is_key_byte(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_key_byte(b[i]) {
            i += 1;
        }
        let Some((vs, wrap)) = pair_value_start(b, i) else {
            continue;
        };
        if !key_is_sensitive(&line[start..i]) {
            continue;
        }
        let (from, to) = value_span(line, vs);
        i = to.max(i);
        if from == to || line[from..to] == *MASK {
            continue;
        }
        let buf = out.get_or_insert_with(|| String::with_capacity(line.len()));
        buf.push_str(&line[copied..from]);
        // A bare value after a JSON key (a number, true, null) gets quotes, so the line stays JSON.
        let wrap = if from == vs { wrap } else { "" };
        buf.push_str(wrap);
        buf.push_str(MASK);
        buf.push_str(wrap);
        copied = to;
    }
    out.map(|mut masked| {
        masked.push_str(&line[copied..]);
        masked
    })
}

fn redact_shapes(line: &str) -> Cow<'_, str> {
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
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\\' | '<' | '>'))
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
    fn secret_named_pairs_are_masked_in_every_notation() {
        assert_eq!(
            redact("login password=hunter2 ok"),
            "login password=[redacted] ok"
        );
        assert_eq!(redact("DB_PASSWORD: s3cr3t"), "DB_PASSWORD: [redacted]");
        assert_eq!(
            redact("api_key=abc&user=bob"),
            "api_key=[redacted]&user=bob"
        );
        assert_eq!(
            redact("AWS_SECRET_ACCESS_KEY=xyz"),
            "AWS_SECRET_ACCESS_KEY=[redacted]"
        );
        assert_eq!(
            redact("private-key='a b c' x"),
            "private-key='[redacted]' x"
        );
        assert_eq!(redact("accessKey = k1 end"), "accessKey = [redacted] end");
        assert_eq!(
            redact("Authorization: Bearer abc.def"),
            "Authorization: [redacted]"
        );
        assert_eq!(
            redact("x-auth-token=t1,next=2"),
            "x-auth-token=[redacted],next=2"
        );
    }

    #[test]
    fn secret_named_json_pairs_keep_the_json_valid() {
        let line = r#"{"user":"bob","password":"p\"w d","api_key" : "k","n":1}"#;
        let out = redact(line);
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&out) else {
            panic!("not valid JSON after masking: {out}");
        };
        assert_eq!(v["password"], "[redacted]");
        assert_eq!(v["api_key"], "[redacted]");
        assert_eq!(v["user"], "bob");
        let embedded = r#"{"message":"sent {\"token\":\"abc\",\"ok\":true}"}"#;
        let out = redact(embedded);
        assert!(!out.contains("abc"), "{out}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{out}"
        );
    }

    #[test]
    fn a_secret_with_an_escaped_quote_inside_embedded_json_is_masked_whole() {
        let line = r#"{"message":"{\"token\":\"abc\\\"suffix\"}"}"#;
        let out = redact(line);
        assert!(!out.contains("abc") && !out.contains("suffix"), "{out}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{out}"
        );
    }

    #[test]
    fn a_colon_value_that_starts_with_a_slash_is_masked() {
        assert_eq!(redact("token:/s3cr3t"), "token:[redacted]");
        assert_eq!(redact("token: /s3cr3t"), "token: [redacted]");
        assert_eq!(redact("token://host"), "token://host");
    }

    #[test]
    fn a_bare_value_with_an_escaped_quote_is_masked_to_the_end_of_its_json_string() {
        let line = r#"{"message":"token:/first\"tail, more"}"#;
        let out = redact(line);
        assert!(!out.contains("tail") && !out.contains("more"), "{out}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{out}"
        );
    }

    #[test]
    fn a_tab_separated_credential_is_masked_whole() {
        assert_eq!(
            redact("Authorization:\tBearer\tabc.def"),
            "Authorization:\t[redacted]"
        );
    }

    #[test]
    fn only_a_value_equal_to_the_mask_is_kept() {
        let out = redact("token=[redacted]actual-secret");
        assert!(!out.contains("actual-secret"), "{out}");
        assert_eq!(redact("token=[redacted]"), "token=[redacted]");
    }

    #[test]
    fn a_non_string_secret_keeps_the_json_valid() {
        let out = redact(r#"{"token":123456,"ok":true,"password":null}"#);
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&out) else {
            panic!("not valid JSON after masking: {out}");
        };
        assert_eq!(v["token"], "[redacted]");
        assert_eq!(v["password"], "[redacted]");
        assert_eq!(v["ok"], true);
        assert_eq!(redact("token=123456"), "token=[redacted]");
    }

    #[test]
    fn harmless_pairs_and_words_stay() {
        for line in [
            "author=bob authority=x",
            "monkey=1 keyboard: us key=value",
            "status: ok path=/etc/passwd",
            "the password was reset",
            "password=",
            "secret: [redacted]",
            "token",
            "a:b c=d",
        ] {
            assert_eq!(redact(line), line);
        }
    }

    #[test]
    fn a_secret_pair_after_a_masked_shape_is_masked_once() {
        let line = format!("password={TOKEN} next");
        assert_eq!(redact(&line), "password=[redacted] next");
    }

    #[test]
    fn an_unclosed_quote_masks_to_the_end() {
        assert_eq!(redact(r#"password="abc def"#), r#"password="[redacted]"#);
    }

    #[test]
    fn no_input_makes_redact_panic() {
        const PIECES: [&str; 16] = [
            "password", "=", ":", "\"", "'", "\\", " ", "token", "é", "中", "://", "Bearer", "{",
            "}", ",", "api_key",
        ];
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        for _ in 0..4000 {
            let mut line = String::new();
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            for step in 0..(seed >> 60) + 1 {
                let pick = (seed >> (step * 4)) as usize % PIECES.len();
                line.push_str(PIECES[pick]);
            }
            let out = redact(&line);
            assert!(!out.is_empty() || line.is_empty());
        }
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
