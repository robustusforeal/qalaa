//! The S3-compatible object store over HTTPS. Requests are signed with SigV4 by
//! `qalaa_core::backup::sigv4`. The endpoint is resolved once, checked against the same
//! forbidden-address list as the server probe, and then pinned, so a second lookup cannot
//! send the request somewhere else. Redirects are never followed. Error text never holds
//! the keys or the signed headers.

use std::net::SocketAddr;
use std::time::Duration;

use qalaa_core::backup::records::StorageConfig;
use qalaa_core::backup::sigv4::{self, Credentials, Request};
use qalaa_core::backup::store::{ObjectStore, StoreError};
use reqwest::{Method, StatusCode};

use qalaa_core::clock::now_secs;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub struct S3Store {
    http: reqwest::Client,
    scheme_host: String,
    /// The value signed as the `Host` header.
    host_header: String,
    bucket: String,
    path_style: bool,
    region: String,
    access_key: String,
    secret_key: String,
}

fn fail(msg: impl Into<String>) -> StoreError {
    StoreError::Failed(msg.into())
}

/// `host` and optional `:port` of `https://host[:port]`.
fn split_endpoint(endpoint: &str) -> Option<(&str, u16)> {
    let rest = endpoint.strip_prefix("https://")?;
    match rest.split_once(':') {
        Some((h, p)) => Some((h, p.parse().ok()?)),
        None => Some((rest, 443)),
    }
}

/// Pulls `<Tag>value</Tag>` out of a small XML answer. The answers are tiny and fixed,
/// so a full XML parser is not worth a dependency.
fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(&xml[start..end])
}

fn complete_xml(parts: &[(u32, String)]) -> String {
    let mut s = String::from("<CompleteMultipartUpload>");
    for (n, etag) in parts {
        // The etag is store-provided text: escape it before it goes into XML.
        let etag = etag
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        s.push_str(&format!(
            "<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag></Part>"
        ));
    }
    s.push_str("</CompleteMultipartUpload>");
    s
}

impl S3Store {
    pub async fn connect(cfg: &StorageConfig) -> Result<Self, StoreError> {
        qalaa_core::egress::check().map_err(fail)?;
        let v = &cfg.view;
        let (host, port) =
            split_endpoint(&v.endpoint).ok_or_else(|| fail("the endpoint is not valid"))?;
        let dial_host = if v.path_style {
            host.to_owned()
        } else {
            format!("{}.{host}", v.bucket)
        };
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((dial_host.as_str(), port))
            .await
            .map_err(|_| fail("the endpoint name did not resolve"))?
            .collect();
        if addrs.iter().any(|a| qalaa_ssh::is_forbidden_target(a.ip())) {
            return Err(fail("the endpoint address is not allowed"));
        }
        let addr = addrs
            .first()
            .copied()
            .ok_or_else(|| fail("the endpoint name did not resolve"))?;
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&dial_host, addr)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| fail("the HTTP client could not be built"))?;
        let host_header = if port == 443 {
            dial_host.clone()
        } else {
            format!("{dial_host}:{port}")
        };
        Ok(Self {
            http,
            scheme_host: host_header.clone(),
            host_header,
            bucket: v.bucket.clone(),
            path_style: v.path_style,
            region: v.region.clone(),
            access_key: cfg.access_key.expose().to_owned(),
            secret_key: cfg.secret_key.expose().to_owned(),
        })
    }

    fn path(&self, key: &str) -> String {
        let k = sigv4::encode(key, true);
        if self.path_style {
            format!("/{}/{k}", sigv4::encode(&self.bucket, false))
        } else {
            format!("/{k}")
        }
    }

    async fn call(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<(StatusCode, reqwest::header::HeaderMap, String), StoreError> {
        let path = self.path(key);
        let payload = qalaa_core::digest::sha256_hex(&body);
        let signed_in: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let signed = sigv4::sign(
            &Credentials {
                access_key: &self.access_key,
                secret_key: &self.secret_key,
                region: &self.region,
            },
            &Request {
                method: method.as_str(),
                host: &self.host_header,
                path: &path,
                query,
                headers: &signed_in,
                payload_sha256: &payload,
            },
            now_secs(),
        );
        let qs = sigv4::canonical_query(query);
        let url = if qs.is_empty() {
            format!("https://{}{path}", self.scheme_host)
        } else {
            format!("https://{}{path}?{qs}", self.scheme_host)
        };
        let mut req = self.http.request(method, url);
        for (k, v) in headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .chain(signed.iter().map(|(k, v)| (*k, v.as_str())))
        {
            req = req.header(k, v);
        }
        let resp = req.body(body).send().await.map_err(|e| {
            fail(format!(
                "the store could not be reached ({})",
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp
            .text()
            .await
            .map_err(|_| fail("the store answer could not be read"))?;
        Ok((status, headers, text))
    }

    fn failure(status: StatusCode, body: &str) -> StoreError {
        if status == StatusCode::NOT_FOUND {
            return StoreError::NotFound;
        }
        let code = xml_tag(body, "Code").unwrap_or("-");
        fail(format!(
            "the store answered {status} ({})",
            code.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(40)
                .collect::<String>()
        ))
    }

    fn check(status: StatusCode, body: &str) -> Result<(), StoreError> {
        if status.is_success() {
            Ok(())
        } else {
            Err(Self::failure(status, body))
        }
    }
    fn lock_headers(retain_until: Option<i64>) -> Vec<(&'static str, String)> {
        match retain_until {
            Some(t) => vec![
                ("x-amz-object-lock-mode", "GOVERNANCE".to_owned()),
                ("x-amz-object-lock-retain-until-date", sigv4::iso_date(t)),
            ],
            None => Vec::new(),
        }
    }
}

impl ObjectStore for S3Store {
    async fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        retain_until: Option<i64>,
    ) -> Result<(), StoreError> {
        let (s, _, text) = self
            .call(
                Method::PUT,
                key,
                &[],
                &Self::lock_headers(retain_until),
                body,
            )
            .await?;
        Self::check(s, &text)
    }

    async fn create_multipart(
        &self,
        key: &str,
        retain_until: Option<i64>,
    ) -> Result<String, StoreError> {
        let (s, _, text) = self
            .call(
                Method::POST,
                key,
                &[("uploads", "")],
                &Self::lock_headers(retain_until),
                Vec::new(),
            )
            .await?;
        Self::check(s, &text)?;
        xml_tag(&text, "UploadId")
            .map(str::to_owned)
            .ok_or_else(|| fail("the store did not return an upload id"))
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        number: u32,
        body: Vec<u8>,
    ) -> Result<String, StoreError> {
        let n = number.to_string();
        let (s, h, text) = self
            .call(
                Method::PUT,
                key,
                &[("partNumber", &n), ("uploadId", upload_id)],
                &[],
                body,
            )
            .await?;
        Self::check(s, &text)?;
        h.get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| fail("the store did not return an etag"))
    }

    async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<(), StoreError> {
        let (s, _, text) = self
            .call(
                Method::POST,
                key,
                &[("uploadId", upload_id)],
                &[],
                complete_xml(parts).into_bytes(),
            )
            .await?;
        Self::check(s, &text)?;
        // S3 may answer 200 and still report a failure in the body.
        if text.contains("<Error>") {
            return Err(Self::failure(StatusCode::INTERNAL_SERVER_ERROR, &text));
        }
        Ok(())
    }

    async fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<(), StoreError> {
        let (s, _, text) = self
            .call(
                Method::DELETE,
                key,
                &[("uploadId", upload_id)],
                &[],
                Vec::new(),
            )
            .await?;
        Self::check(s, &text)
    }

    async fn get_range(&self, key: &str, start: u64, len: u64) -> Result<Vec<u8>, StoreError> {
        let range = format!("bytes={start}-{}", start + len.max(1) - 1);
        // Read as bytes: the body is ciphertext, so `call` (which reads text) is not used.
        let path = self.path(key);
        let payload = qalaa_core::digest::sha256_hex(b"");
        let signed = sigv4::sign(
            &Credentials {
                access_key: &self.access_key,
                secret_key: &self.secret_key,
                region: &self.region,
            },
            &Request {
                method: "GET",
                host: &self.host_header,
                path: &path,
                query: &[],
                headers: &[("range", range.as_str())],
                payload_sha256: &payload,
            },
            now_secs(),
        );
        let mut req = self
            .http
            .get(format!("https://{}{path}", self.scheme_host))
            .header("range", &range);
        for (k, v) in &signed {
            req = req.header(*k, v.as_str());
        }
        let resp = req.send().await.map_err(|e| {
            fail(format!(
                "the store could not be reached ({})",
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| fail("the store answer could not be read"))?;
        if !status.is_success() {
            Self::check(status, &String::from_utf8_lossy(&bytes))?;
        }
        Ok(bytes.to_vec())
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        let (s, _, text) = self.call(Method::DELETE, key, &[], &[], Vec::new()).await?;
        // Deleting what is already gone is the goal reached.
        if s == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Self::check(s, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        assert_eq!(
            split_endpoint("https://s3.example.org"),
            Some(("s3.example.org", 443))
        );
        assert_eq!(
            split_endpoint("https://minio-host:9000"),
            Some(("minio-host", 9000))
        );
        assert_eq!(split_endpoint("http://x"), None);
        assert_eq!(split_endpoint("https://x:notaport"), None);
    }

    #[test]
    fn small_xml_answers_are_read() {
        let x = "<?xml version=\"1.0\"?><InitiateMultipartUploadResult><UploadId>abc123</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(xml_tag(x, "UploadId"), Some("abc123"));
        assert_eq!(xml_tag(x, "Nope"), None);
        assert_eq!(
            xml_tag("<Error><Code>AccessDenied</Code></Error>", "Code"),
            Some("AccessDenied")
        );
    }

    #[test]
    fn complete_body_escapes_the_etag_and_orders_parts() {
        let x = complete_xml(&[(1, "\"a&b\"".into()), (2, "\"c\"".into())]);
        assert!(x.contains("<ETag>\"a&amp;b\"</ETag>"));
        assert!(x.find("<PartNumber>1<").unwrap() < x.find("<PartNumber>2<").unwrap());
    }

    #[test]
    fn errors_name_the_store_code_and_nothing_else() {
        let e = S3Store::check(
            StatusCode::FORBIDDEN,
            "<Error><Code>AccessDenied</Code><Message>secret?</Message></Error>",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("403") && e.contains("AccessDenied") && !e.contains("secret?"));
        assert!(matches!(
            S3Store::check(StatusCode::NOT_FOUND, ""),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn lock_headers_are_signed_extras_only_when_asked() {
        assert!(S3Store::lock_headers(None).is_empty());
        let h = S3Store::lock_headers(Some(1_369_353_600));
        assert_eq!(h[0].1, "GOVERNANCE");
        assert_eq!(h[1].1, "2013-05-24T00:00:00Z");
    }
}
