//! Cloudflare API v4: what is asked and how the answer is read. Pure: the HTTP call is in
//! the web crate. An error holds numbers only, never the token or anything the API wrote.

use std::net::IpAddr;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::limits::within_size;
use crate::monitor::webhook::is_public_ip;
use crate::proxy::config::Hostname;

pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";
/// A page of 50 zones or 100 records is far below this.
pub const MAX_RESPONSE: usize = 1024 * 1024;
/// 50 zones a page; a token that sees more than this many pages is refused.
pub const MAX_ZONE_PAGES: u32 = 20;
const MAX_TOKEN: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Patch,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    /// Appended to [`API_BASE`].
    pub path: String,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Zone {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub content: String,
}

/// What a record of the domain should say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `A`, `AAAA` or `CNAME`.
    pub kind: &'static str,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// No address record for the name.
    Create,
    /// The one address record already says the target.
    Same,
    /// The one address record says something else: it changes only after a confirmation.
    Different(Record),
    /// More than one address record: the panel does not choose which to replace.
    Several(Vec<Record>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    /// The address check refused the connection.
    Blocked,
    Unreachable,
    TooLarge,
    Malformed,
    TooManyZones,
    /// The API said no: the HTTP status and its first error number (0 when it gave none).
    Refused {
        status: u16,
        code: i64,
    },
}

impl ApiError {
    /// For the audit log.
    pub fn code(self) -> String {
        match self {
            ApiError::Blocked => "address_refused".to_owned(),
            ApiError::Unreachable => "unreachable".to_owned(),
            ApiError::TooLarge => "answer_too_large".to_owned(),
            ApiError::Malformed => "answer_malformed".to_owned(),
            ApiError::TooManyZones => "too_many_zones".to_owned(),
            ApiError::Refused { status, code } => format!("refused_{status}_{code}"),
        }
    }

    /// The i18n key shown to the user.
    pub fn key(self) -> &'static str {
        match self {
            ApiError::Blocked | ApiError::Unreachable => "dns.error.unreachable",
            ApiError::Refused {
                status: 401 | 403, ..
            } => "dns.error.auth",
            _ => "dns.error.api",
        }
    }
}

/// An API token is one run of printable ASCII; anything else is a paste mistake and would
/// not be a valid header.
pub fn valid_token(token: &str) -> bool {
    (1..=MAX_TOKEN).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Ids go into request paths, so only plain letters and digits pass.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The record that points `name` at a server stored as `server_host`: A or AAAA for a
/// public address, CNAME for a host name. Errors are i18n keys.
pub fn target_for(server_host: &str, name: &Hostname) -> Result<Target, &'static str> {
    const BAD: &str = "dns.server_not_public";
    if let Ok(ip) = server_host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(BAD);
        }
        let kind = if ip.is_ipv4() { "A" } else { "AAAA" };
        return Ok(Target {
            kind,
            content: ip.to_string(),
        });
    }
    let host = Hostname::parse(server_host.trim_end_matches('.')).map_err(|_| BAD)?;
    if host == *name {
        return Err(BAD);
    }
    Ok(Target {
        kind: "CNAME",
        content: host.as_str().to_owned(),
    })
}

/// The zone with the longest name that is `name` or a parent of it, on label boundaries.
pub fn zone_for<'a>(name: &str, zones: &'a [Zone]) -> Option<&'a Zone> {
    let name = name.to_ascii_lowercase();
    zones
        .iter()
        .filter(|z| {
            name.strip_suffix(&z.name.to_ascii_lowercase())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
        .max_by_key(|z| z.name.len())
}

fn same_content(a: &str, b: &str) -> bool {
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.trim_end_matches('.')),
    }
}

/// True when the record still says this.
pub fn says(r: &Record, kind: &str, content: &str) -> bool {
    r.kind == kind && same_content(&r.content, content)
}

/// What to do about `name`, from the records the API returned. Other names and record
/// types are ignored.
pub fn decide(records: Vec<Record>, name: &str, target: &Target) -> Decision {
    let mut here: Vec<Record> = records
        .into_iter()
        .filter(|r| {
            matches!(r.kind.as_str(), "A" | "AAAA" | "CNAME") && r.name.eq_ignore_ascii_case(name)
        })
        .collect();
    if here.len() > 1 {
        return Decision::Several(here);
    }
    match here.pop() {
        None => Decision::Create,
        Some(r) if says(&r, target.kind, &target.content) => Decision::Same,
        Some(r) => Decision::Different(r),
    }
}

fn request(method: Method, path: String, body: Option<String>) -> Request {
    Request { method, path, body }
}

pub fn zones_request(page: u32) -> Request {
    request(Method::Get, format!("/zones?per_page=50&page={page}"), None)
}

/// Every record of exactly this name. A `Hostname` needs no escaping in a query.
pub fn records_request(zone_id: &str, name: &Hostname) -> Request {
    let path = format!(
        "/zones/{zone_id}/dns_records?per_page=100&name={}",
        name.as_str()
    );
    request(Method::Get, path, None)
}

fn record_path(zone_id: &str, record_id: &str) -> String {
    format!("/zones/{zone_id}/dns_records/{record_id}")
}

/// Unproxied, so the certificate challenge reaches the server; `ttl` 1 means automatic.
fn record_body(name: &Hostname, target: &Target) -> String {
    serde_json::json!({
        "type": target.kind,
        "name": name.as_str(),
        "content": target.content,
        "ttl": 1,
        "proxied": false,
    })
    .to_string()
}

pub fn create_request(zone_id: &str, name: &Hostname, target: &Target) -> Request {
    let path = format!("/zones/{zone_id}/dns_records");
    request(Method::Post, path, Some(record_body(name, target)))
}

pub fn update_request(zone_id: &str, record_id: &str, name: &Hostname, target: &Target) -> Request {
    let body = Some(record_body(name, target));
    request(Method::Patch, record_path(zone_id, record_id), body)
}

pub fn get_request(zone_id: &str, record_id: &str) -> Request {
    request(Method::Get, record_path(zone_id, record_id), None)
}

pub fn delete_request(zone_id: &str, record_id: &str) -> Request {
    request(Method::Delete, record_path(zone_id, record_id), None)
}

/// Adds a chunk of the answer. False, with nothing added, when it would pass the cap.
pub fn append_capped(body: &mut Vec<u8>, chunk: &[u8]) -> bool {
    if body.len() + chunk.len() > MAX_RESPONSE {
        return false;
    }
    body.extend_from_slice(chunk);
    true
}

#[derive(Deserialize)]
struct Envelope {
    /// The documented answer to a delete leaves it out.
    success: Option<bool>,
    #[serde(default)]
    errors: Vec<Problem>,
    #[serde(default)]
    result: serde_json::Value,
    #[serde(default)]
    result_info: Option<PageInfo>,
}

#[derive(Deserialize)]
struct Problem {
    #[serde(default)]
    code: i64,
}

#[derive(Deserialize)]
struct PageInfo {
    #[serde(default)]
    total_pages: u32,
}

/// The `result` of an answer and the number of pages (0 when the answer is not a list).
pub fn parse<T: DeserializeOwned>(status: u16, body: &[u8]) -> Result<(T, u32), ApiError> {
    let body = within_size(body, MAX_RESPONSE).ok_or(ApiError::TooLarge)?;
    let ok = (200..300).contains(&status);
    let Ok(e) = serde_json::from_slice::<Envelope>(body) else {
        return Err(if ok {
            ApiError::Malformed
        } else {
            ApiError::Refused { status, code: 0 }
        });
    };
    if !ok || e.success == Some(false) {
        let code = e.errors.first().map_or(0, |p| p.code);
        return Err(ApiError::Refused { status, code });
    }
    let pages = e.result_info.map_or(0, |i| i.total_pages);
    serde_json::from_value(e.result)
        .map(|r| (r, pages))
        .map_err(|_| ApiError::Malformed)
}

/// Refuses ids that could not safely go back into a request path.
pub fn checked_ids<'a>(mut ids: impl Iterator<Item = &'a str>) -> Result<(), ApiError> {
    if ids.all(valid_id) {
        Ok(())
    } else {
        Err(ApiError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str) -> Zone {
        Zone {
            id: name.replace(['.', '-'], ""),
            name: name.to_owned(),
        }
    }

    fn host(s: &str) -> Hostname {
        Hostname::parse(s).unwrap()
    }

    fn record(kind: &str, name: &str, content: &str) -> Record {
        Record {
            id: "r1".into(),
            kind: kind.into(),
            name: name.into(),
            content: content.into(),
        }
    }

    #[test]
    fn the_longest_zone_wins_on_label_boundaries() {
        let zones = [zone("example.com"), zone("eu.example.com")];
        let name = |n: &str| zone_for(n, &zones).map(|z| z.name.as_str());
        assert_eq!(name("app.example.com"), Some("example.com"));
        assert_eq!(name("app.eu.example.com"), Some("eu.example.com"));
        assert_eq!(name("example.com"), Some("example.com"));
        assert_eq!(name("evil-example.com"), None);
        assert_eq!(name("example.com.evil.net"), None);
    }

    #[test]
    fn the_target_follows_how_the_server_is_stored() {
        let name = host("app.example.com");
        let kind = |h: &str| target_for(h, &name).map(|t| t.kind);
        assert_eq!(kind("8.8.8.8"), Ok("A"));
        assert_eq!(kind("2001:4860:4860::8888"), Ok("AAAA"));
        assert_eq!(kind("srv.example.net"), Ok("CNAME"));
        for bad in [
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "localhost",
            "app.example.com",
        ] {
            assert_eq!(kind(bad), Err("dns.server_not_public"), "{bad}");
        }
    }

    #[test]
    fn an_existing_record_is_never_silently_replaced() {
        let t = Target {
            kind: "A",
            content: "8.8.8.8".into(),
        };
        let n = "app.example.com";
        let go = |r: Vec<Record>| decide(r, n, &t);
        assert_eq!(go(vec![]), Decision::Create);
        assert_eq!(
            go(vec![
                record("TXT", n, "x"),
                record("A", "b.example.com", "1.1.1.1")
            ]),
            Decision::Create
        );
        assert_eq!(go(vec![record("A", n, "8.8.8.8")]), Decision::Same);
        for other in [
            record("A", n, "1.1.1.1"),
            record("CNAME", n, "a.example.net"),
        ] {
            assert_eq!(go(vec![other.clone()]), Decision::Different(other));
        }
        let two = vec![record("A", n, "8.8.8.8"), record("AAAA", n, "2001:db8::1")];
        assert_eq!(go(two.clone()), Decision::Several(two));
    }

    #[test]
    fn request_bodies_are_unproxied_and_paths_are_fixed() {
        let t = Target {
            kind: "CNAME",
            content: "srv.example.net".into(),
        };
        let name = host("app.example.com");
        let c = create_request("z1", &name, &t);
        assert_eq!(c.method, Method::Post);
        assert_eq!(c.path, "/zones/z1/dns_records");
        let body: serde_json::Value = serde_json::from_str(c.body.as_deref().unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "type": "CNAME", "name": "app.example.com",
                "content": "srv.example.net", "ttl": 1, "proxied": false })
        );
        let u = update_request("z1", "r1", &name, &t);
        assert_eq!((u.method, u.body), (Method::Patch, c.body));
        assert_eq!(u.path, "/zones/z1/dns_records/r1");
        assert_eq!(delete_request("z1", "r1").method, Method::Delete);
        assert_eq!(
            records_request("z1", &name).path,
            "/zones/z1/dns_records?per_page=100&name=app.example.com"
        );
    }

    #[test]
    fn answers_are_read_and_errors_keep_numbers_only() {
        let ok = br#"{"success":true,"errors":[],"result":[{"id":"a1","name":"example.com"}],
            "result_info":{"total_pages":3}}"#;
        let (zones, pages): (Vec<Zone>, u32) = parse(200, ok).unwrap();
        assert_eq!((zones.len(), pages), (1, 3));
        // The API's message could echo what was sent: none of it survives.
        let no = br#"{"success":false,"errors":[{"code":10000,"message":"bad token s3cret"}]}"#;
        let e = parse::<Vec<Zone>>(403, no).unwrap_err();
        assert_eq!(
            e,
            ApiError::Refused {
                status: 403,
                code: 10000
            }
        );
        assert_eq!(e.key(), "dns.error.auth");
        assert!(!format!("{e:?} {}", e.code()).contains("s3cret"));
        assert_eq!(parse::<Vec<Zone>>(200, b"<html>"), Err(ApiError::Malformed));
        assert_eq!(
            parse::<Vec<Zone>>(502, b"<html>"),
            Err(ApiError::Refused {
                status: 502,
                code: 0
            })
        );
        assert_eq!(
            parse::<Vec<Zone>>(200, br#"{"success":true,"result":{}}"#),
            Err(ApiError::Malformed)
        );
    }

    #[test]
    fn an_oversized_answer_is_refused() {
        let big = vec![b' '; MAX_RESPONSE + 1];
        assert_eq!(parse::<Vec<Zone>>(200, &big), Err(ApiError::TooLarge));
        let mut body = vec![0; MAX_RESPONSE];
        assert!(!append_capped(&mut body, b"x"));
        assert_eq!(body.len(), MAX_RESPONSE);
    }

    #[test]
    fn tokens_and_ids_are_plain_text_only() {
        assert!(valid_token("abc_DEF-123"));
        for bad in ["", "a b", "a\nb", &"a".repeat(201)] {
            assert!(!valid_token(bad), "{bad:?}");
        }
        assert!(checked_ids(["ab12"].into_iter()).is_ok());
        assert!(checked_ids(["a/../b"].into_iter()).is_err());
    }
}
