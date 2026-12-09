//! AWS Signature Version 4 for S3-compatible stores, and the two time formats it needs.
//! Only what Qalaa sends is supported: headers are signed, the payload hash is always
//! the real SHA-256 of the body (no chunked or unsigned payloads).

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    // An HMAC accepts a key of any length, so this cannot fail; the fallback keeps the
    // function total without a panic path.
    HmacSha256::new_from_slice(key).map_or_else(
        |_| Vec::new(),
        |mut m| {
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        },
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn parts(secs: i64) -> (i64, u32, u32, i64, i64, i64) {
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    (y, m, d, t / 3600, (t % 3600) / 60, t % 60)
}

/// `20130524T000000Z`, the form SigV4 uses.
pub fn amz_date(secs: i64) -> String {
    let (y, mo, d, h, mi, s) = parts(secs);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// `2013-05-24T00:00:00Z`, the form of an Object Lock retain-until date.
pub fn iso_date(secs: i64) -> String {
    let (y, mo, d, h, mi, s) = parts(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// `20130524`, used in object keys.
pub fn day_stamp(secs: i64) -> String {
    let (y, mo, d, ..) = parts(secs);
    format!("{y:04}{mo:02}{d:02}")
}

pub struct Credentials<'a> {
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub region: &'a str,
}

pub struct Request<'a> {
    pub method: &'a str,
    /// The `Host` header value, with the port when it is not the default.
    pub host: &'a str,
    /// Already percent-encoded, starting with `/`.
    pub path: &'a str,
    /// Raw (not encoded) pairs. They are encoded and sorted here.
    pub query: &'a [(&'a str, &'a str)],
    /// Extra headers to sign (lower-case names), for example `range`.
    pub headers: &'a [(&'a str, &'a str)],
    pub payload_sha256: &'a str,
}

/// Percent-encoding of SigV4: everything but `A-Za-z0-9-_.~`, with `/` kept when asked.
pub fn encode(s: &str, keep_slash: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (encode(k, false), encode(v, false)))
        .collect();
    q.sort();
    q.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// The headers to add to the request: `x-amz-date`, `x-amz-content-sha256` and
/// `authorization`. `host` and the extra headers are signed and the caller sends them too.
pub fn sign(
    creds: &Credentials<'_>,
    r: &Request<'_>,
    unix_secs: i64,
) -> Vec<(&'static str, String)> {
    let date = amz_date(unix_secs);
    let day = &date[..8];

    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    headers.push(("host".into(), r.host.to_owned()));
    headers.push(("x-amz-content-sha256".into(), r.payload_sha256.to_owned()));
    headers.push(("x-amz-date".into(), date.clone()));
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed}\n{}",
        r.method,
        r.path,
        canonical_query(r.query),
        r.payload_sha256
    );
    let scope = format!("{day}/{}/s3/aws4_request", creds.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let signature = hex(&hmac(
        &signing_key(creds.secret_key, day, creds.region, "s3"),
        to_sign.as_bytes(),
    ));
    vec![
        ("x-amz-date", date),
        ("x-amz-content-sha256", r.payload_sha256.to_owned()),
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
                creds.access_key
            ),
        ),
    ]
}

fn signing_key(secret: &str, day: &str, region: &str, service: &str) -> Vec<u8> {
    let k = hmac(format!("AWS4{secret}").as_bytes(), day.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both inputs are the public example values from the AWS documentation.
    const EXAMPLE_SECRET: &str = concat!("wJalrXUtnFEMI/K7MDENG", "+bPxRfiCYEXAMPLEKEY");

    #[test]
    fn signing_key_matches_the_documented_vector() {
        let k = signing_key(EXAMPLE_SECRET, "20120215", "us-east-1", "iam");
        assert_eq!(
            hex(&k),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
    }

    #[test]
    fn dates_are_formatted_from_unix_seconds() {
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(iso_date(1_369_353_600 + 3661), "2013-05-24T01:01:01Z");
        assert_eq!(day_stamp(0), "19700101");
        // leap day
        assert_eq!(amz_date(1_709_164_800), "20240229T000000Z");
        assert_eq!(amz_date(-1), "19691231T235959Z");
    }

    #[test]
    fn get_object_with_range_matches_the_documented_signature() {
        let creds = Credentials {
            access_key: concat!("AKIAIOSFODNN7", "EXAMPLE"),
            secret_key: concat!("wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYEXAMPLEKEY"),
            region: "us-east-1",
        };
        let empty = sha256_hex(b"");
        let h = sign(
            &creds,
            &Request {
                method: "GET",
                host: "examplebucket.s3.amazonaws.com",
                path: "/test.txt",
                query: &[],
                headers: &[("range", "bytes=0-9")],
                payload_sha256: &empty,
            },
            1_369_353_600,
        );
        let auth = &h.iter().find(|(k, _)| *k == "authorization").unwrap().1;
        assert!(auth.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
        assert!(
            auth.ends_with(concat!(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed31",
                "0bd44f0170aba48dd91039c6036bdb41"
            )),
            "{auth}"
        );
    }

    #[test]
    fn query_is_encoded_and_sorted() {
        assert_eq!(
            canonical_query(&[("uploadId", "a b/c"), ("partNumber", "2")]),
            "partNumber=2&uploadId=a%20b%2Fc"
        );
        assert_eq!(encode("a/b c", true), "a/b%20c");
    }
}
