#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Every command against a small mock of the panel API on a local TCP port.

use qalaa_cli::{CliError, Command, Config, Env, parse, run};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FAST: Duration = Duration::from_millis(5);
const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone)]
struct Seen {
    auth: Option<String>,
    key: Option<String>,
    body: String,
}

struct Mock {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

type Routes = HashMap<String, VecDeque<(u16, String)>>;

/// `routes`: "METHOD /path" -> answers in order (the last one repeats).
async fn mock(routes: Vec<(&str, Vec<(u16, &str)>)>) -> Mock {
    let table: Routes = routes
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                v.into_iter().map(|(s, b)| (s, b.to_string())).collect(),
            )
        })
        .collect();
    let table = Arc::new(Mutex::new(table));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (t, s) = (table.clone(), seen.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (t, s) = (t.clone(), s.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head, body) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((h, b)) = text.split_once("\r\n\r\n") {
                        let len = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if b.len() >= len {
                            break (h.to_string(), b.to_string());
                        }
                    }
                };
                let header = |name: &str| {
                    head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                    })
                };
                let line = head.lines().next().unwrap_or("").to_string();
                let route = line
                    .rsplit_once(' ')
                    .map_or(line.clone(), |(r, _)| r.to_string());
                s.lock().unwrap().push(Seen {
                    auth: header("authorization"),
                    key: header("idempotency-key"),
                    body,
                });
                let (status, payload) = {
                    let mut t = t.lock().unwrap();
                    match t.get_mut(&route) {
                        Some(q) if q.len() > 1 => q.pop_front().unwrap(),
                        Some(q) => q.front().cloned().unwrap(),
                        None => (
                            404,
                            r#"{"error":{"code":"not_found","message":"Not found."}}"#.to_string(),
                        ),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Mock { addr, seen }
}

static N: AtomicU32 = AtomicU32::new(0);

fn unique() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{t:x}{:x}", N.fetch_add(1, Ordering::SeqCst))
}

/// A throw-away credential, different on every run.
fn cred() -> String {
    format!("qlk_{}", unique())
}

fn env(m: &Mock, cred: &str) -> Env {
    Env {
        url: Some(format!("http://{}", m.addr)),
        token: Some(cred.to_string()),
        dir: None,
    }
}

fn tmp_dir() -> PathBuf {
    std::env::temp_dir().join(format!("qalaa-cli-test-{}", unique()))
}

fn args(a: &str) -> Vec<String> {
    a.split_whitespace().map(String::from).collect()
}

async fn go(m: &Mock, c: &str, line: &str) -> Result<String, CliError> {
    run(parse(&args(line)).unwrap(), &env(m, c), FAST).await
}

const APPS: &str = r#"{"apps":[{"id":"app-1","name":"web","server":{"id":"s","name":"s1"},"image":"ghcr.io/acme/web","digest":"sha256:ab12","status":"succeeded"}]}"#;

#[tokio::test]
async fn apps_lists_and_authenticates() {
    let c = cred();
    let m = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    let out = go(&m, &c, "apps").await.unwrap();
    assert!(
        out.contains("web") && out.contains("s1") && out.contains("succeeded"),
        "{out}"
    );
    let auth = m.seen.lock().unwrap()[0].auth.clone();
    assert_eq!(auth.as_deref(), Some(format!("Bearer {c}").as_str()));
    let raw = go(&m, &c, "apps --json").await.unwrap();
    assert!(raw.starts_with(r#"{"apps""#));
}

#[tokio::test]
async fn status_shows_app_and_one_deployment() {
    let c = cred();
    let app = r#"{"id":"app-1","name":"web","server":{"name":"s1"},"image":"img","digest":"sha256:ab","status":"failed","deployments":[{"id":"d-1","status":"failed","digest":"sha256:ab","created_at":"2026-12-12 10:00:00"}]}"#;
    let dep = r#"{"deployment":{"id":"d-1","status":"failed","digest":"sha256:ab","error_code":"pull_failed","created_at":"x"}}"#;
    let m = mock(vec![
        ("GET /api/v1/apps/app-1", vec![(200, app)]),
        ("GET /api/v1/apps/app-1/deployments/d-1", vec![(200, dep)]),
    ])
    .await;
    let out = go(&m, &c, "status app-1").await.unwrap();
    assert!(out.contains("web") && out.contains("d-1"), "{out}");
    let out = go(&m, &c, "status app-1 d-1").await.unwrap();
    assert!(out.contains("pull_failed"), "{out}");
}

#[tokio::test]
async fn deploy_sends_digest_and_key_and_prints_the_id() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/deploy",
        vec![(202, r#"{"deployment":{"id":"d-9","replayed":false}}"#)],
    )])
    .await;
    let out = go(
        &m,
        &c,
        &format!("deploy app-1 --digest {DIGEST} --key job-7"),
    )
    .await
    .unwrap();
    assert_eq!(out, "d-9\n");
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen[0].key.as_deref(), Some("job-7"));
    assert_eq!(seen[0].body, format!(r#"{{"digest":"{DIGEST}"}}"#));
}

#[tokio::test]
async fn deploy_wait_polls_until_done() {
    let c = cred();
    let st =
        |s: &str| format!(r#"{{"deployment":{{"id":"d-9","status":"{s}","error_code":null}}}}"#);
    let (run_, ok) = (st("running"), st("succeeded"));
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, run_.as_str()), (200, ok.as_str())],
        ),
    ])
    .await;
    let out = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait"))
        .await
        .unwrap();
    assert_eq!(out, "d-9\n");
    assert_eq!(m.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn deploy_wait_fails_when_the_deployment_fails() {
    let c = cred();
    let bad = r#"{"deployment":{"id":"d-9","status":"failed","error_code":"health_check"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        ("GET /api/v1/apps/app-1/deployments/d-9", vec![(200, bad)]),
    ])
    .await;
    let e = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("health_check"));
    assert_eq!(e.exit_code(), 1);
}

#[tokio::test]
async fn deploy_wait_times_out() {
    let c = cred();
    let running = r#"{"deployment":{"id":"d-9","status":"running"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, running)],
        ),
    ])
    .await;
    let cmd = Command::Deploy {
        app: "app-1".into(),
        digest: DIGEST.into(),
        key: None,
        wait: Some(Duration::from_millis(30)),
    };
    let e = run(cmd, &env(&m, &c), FAST).await.unwrap_err();
    assert!(e.to_string().contains("timed out"));
}

#[tokio::test]
async fn rollback_names_the_deployment() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/rollback",
        vec![(202, r#"{"deployment":{"id":"d-10"}}"#)],
    )])
    .await;
    let out = go(&m, &c, "rollback app-1 --deployment d-3").await.unwrap();
    assert_eq!(out, "d-10\n");
    assert_eq!(m.seen.lock().unwrap()[0].body, r#"{"deployment":"d-3"}"#);
}

#[tokio::test]
async fn api_errors_fail_and_never_show_the_credential() {
    let c = cred();
    let m = mock(vec![(
        "GET /api/v1/apps",
        vec![(
            401,
            r#"{"error":{"code":"unauthorized","message":"Sign in again."}}"#,
        )],
    )])
    .await;
    let e = go(&m, &c, "apps").await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("401") && text.contains("unauthorized"));
    assert!(!text.contains(&c));
    assert_eq!(e.exit_code(), 1);
}

#[tokio::test]
async fn unreachable_server_is_an_error() {
    let c = cred();
    let m = mock(vec![]).await;
    let e = Env {
        url: Some("http://127.0.0.1:1".into()),
        ..env(&m, &c)
    };
    let err = run(Command::Apps { json: false }, &e, FAST)
        .await
        .unwrap_err();
    assert!(matches!(err, CliError::Network(_)));
    assert!(!err.to_string().contains(&c));
}

#[test]
fn clear_text_http_is_refused_except_on_localhost() {
    let c = cred();
    assert!(Config::new("http://panel.example.com", c.clone()).is_err());
    assert!(Config::new("https://user:pw@panel.example.com", c.clone()).is_err());
    assert!(Config::new("http://localhost:3000", c.clone()).is_ok());
    let cfg = Config::new("https://panel.example.com/", c.clone()).unwrap();
    assert_eq!(cfg.base(), "https://panel.example.com/api/v1");
    assert!(!format!("{cfg:?}").contains(&c));
}

#[tokio::test]
async fn login_saves_only_a_working_login_with_private_permissions() {
    let c = cred();
    let dir = tmp_dir();
    let good = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    let bad = mock(vec![(
        "GET /api/v1/apps",
        vec![(401, r#"{"error":{"code":"unauthorized","message":"x"}}"#)],
    )])
    .await;

    let mut e = env(&bad, &c);
    e.dir = Some(dir.clone());
    let cmd = Command::Login { url: None };
    assert!(run(cmd, &e, FAST).await.is_err());
    assert!(!dir.join("credentials.json").exists());

    let mut e = env(&good, &c);
    e.dir = Some(dir.clone());
    let out = run(Command::Login { url: None }, &e, FAST).await.unwrap();
    assert!(!out.contains(&c));
    #[cfg(unix)]
    let file = dir.join("credentials.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // A later run with no environment uses the saved login.
    let later = Env {
        url: None,
        token: None,
        dir: Some(dir.clone()),
    };
    // The saved URL is the mock's, so the call works.
    assert!(
        run(Command::Apps { json: false }, &later, FAST)
            .await
            .is_ok()
    );
    assert_eq!(
        good.seen.lock().unwrap().last().unwrap().auth.as_deref(),
        Some(format!("Bearer {c}").as_str())
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = run(Command::Apps { json: false }, &later, FAST)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("other users"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn missing_configuration_is_an_error() {
    let none = Env {
        dir: Some(tmp_dir()),
        ..Env::default()
    };
    let e = run(Command::Apps { json: false }, &none, FAST)
        .await
        .unwrap_err();
    assert!(matches!(e, CliError::Config(_)));
}

#[test]
fn bad_command_lines_are_usage_errors() {
    for line in [
        "deploy",
        "deploy app-1",
        "deploy app-1 --digest",
        "deploy app-1 --digest x --nope",
        "rollback app-1",
        "apps extra",
        "frobnicate",
        "deploy app-1 --digest x --wait --timeout 0",
    ] {
        let e = parse(&args(line)).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{line}");
    }
    assert_eq!(parse(&[]).unwrap(), Command::Help);
}

#[tokio::test]
async fn bad_digest_and_ids_are_refused_before_any_request() {
    let c = cred();
    let m = mock(vec![]).await;
    let e = go(&m, &c, "deploy app-1 --digest sha256:abc")
        .await
        .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    let e = go(&m, &c, &format!("status ../x{}", "")).await.unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(m.seen.lock().unwrap().is_empty());
}
