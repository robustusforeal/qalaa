use crate::client::Client;
use crate::config::{self, Config, Env, Store};
use crate::{CliError, Command, USAGE};
use serde_json::{Value, json};
use std::io::{IsTerminal, Read};
use std::time::{Duration, Instant};

/// Runs one command and returns what goes to stdout. `poll` is the pause between status
/// checks of `--wait`.
#[expect(
    clippy::too_many_lines,
    reason = "the steps of one operation, each failure handled where it happens"
)]
pub async fn run(cmd: Command, env: &Env, poll: Duration) -> Result<String, CliError> {
    if cmd == Command::Help {
        return Ok(USAGE.to_string());
    }
    if cmd == Command::Version {
        return Ok(format!("qalaa {}\n", env!("CARGO_PKG_VERSION")));
    }
    if let Command::Login { url, store } = cmd {
        return login(url, store, env).await;
    }
    if cmd == Command::Logout {
        return logout(env);
    }
    let client = Client::new(&config::resolve(env)?)?;
    match cmd {
        Command::Apps { json } => {
            let v = client.get("/apps").await?;
            if json {
                return Ok(format!("{v}\n"));
            }
            let rows = v["apps"].as_array().map(Vec::as_slice).unwrap_or_default();
            let mut t = vec![row(&["ID", "NAME", "SERVER", "STATUS", "DIGEST", "IMAGE"])];
            for a in rows {
                t.push(row(&[
                    field(a, &["id"]),
                    field(a, &["name"]),
                    field(a, &["server", "name"]),
                    field(a, &["status"]),
                    short_digest(field(a, &["digest"])),
                    field(a, &["image"]),
                ]));
            }
            Ok(table(&t))
        }
        Command::Status {
            app,
            deployment,
            json,
        } => {
            let (app, found) = resolve_app(&client, &app).await?;
            let v = match (&deployment, found) {
                (Some(d), _) => {
                    client
                        .get(&format!("/apps/{app}/deployments/{}", id(d)?))
                        .await?
                }
                (None, Some(v)) => v,
                (None, None) => client.get(&format!("/apps/{app}")).await?,
            };
            if json {
                return Ok(format!("{v}\n"));
            }
            let Some(dep) = deployment else {
                return Ok(app_status(&v));
            };
            let mut out = one_deployment(&v["deployment"]);
            if v["deployment"]["status"] == "failed" {
                out.push_str(&why_failed(&client, &app, id(&dep)?).await?);
            }
            Ok(out)
        }
        Command::Logs { app, tail, json } => {
            let (app, _) = resolve_app(&client, &app).await?;
            let tail = tail.map(|n| n.to_string());
            let query: Vec<(&str, &str)> = tail.iter().map(|n| ("tail", n.as_str())).collect();
            let v = client
                .get_with(&format!("/apps/{app}/logs"), &query)
                .await?;
            if json {
                return Ok(format!("{v}\n"));
            }
            Ok(log_text(&v))
        }
        Command::Deploy {
            app,
            digest,
            key,
            wait,
            json,
        } => {
            check_digest(&digest)?;
            let body = json!({ "digest": digest });
            let (path, status, v) =
                post_to_app(&client, &app, "deploy", &body, key.as_deref()).await?;
            started(&client, &path, status, &v, wait, json, poll).await
        }
        Command::Rollback {
            app,
            deployment,
            key,
            wait,
            json,
        } => {
            let dep = id(&deployment)?;
            let body = json!({ "deployment": dep });
            let (path, status, v) =
                post_to_app(&client, &app, "rollback", &body, key.as_deref()).await?;
            started(&client, &path, status, &v, wait, json, poll).await
        }
        Command::Help | Command::Version | Command::Login { .. } | Command::Logout => {
            Ok(String::new())
        }
    }
}

/// Printed on stderr when the server answers 200: the key was seen before.
const REPLAY_NOTE: &str =
    "note: this idempotency key was used before; the id printed is the existing deployment";

/// Prints the new deployment id (so a script can capture it) and optionally waits for it.
/// With `json` it prints the API answer instead, after the wait, so the status is final.
async fn started(
    client: &Client,
    app_path: &str,
    status: u16,
    v: &Value,
    wait: Option<Duration>,
    json: bool,
    poll: Duration,
) -> Result<String, CliError> {
    let dep = v["deployment"]["id"]
        .as_str()
        .ok_or_else(|| CliError::Failed("the server answered without a deployment id".into()))?;
    if status == 200 {
        eprintln!("{REPLAY_NOTE}");
    }
    let mut answer = v.clone();
    if let Some(timeout) = wait {
        // Said before waiting, so a failed or timed out wait still leaves the id behind.
        eprintln!("deployment {dep} accepted, waiting");
        answer = wait_for(
            client,
            &format!("{app_path}/deployments/{}", id(dep)?),
            timeout,
            poll,
            json,
        )
        .await?;
    }
    if json {
        return Ok(format!("{answer}\n"));
    }
    Ok(format!("{dep}\n"))
}

/// Failures in a row (transport error or 5xx) that end a `--wait`.
const MAX_POLL_FAILURES: u32 = 3;

/// Only a short outage is worth a retry: no answer, or the server broke. A 4xx means something
/// (401 wrong token, 404 unknown deployment), so it ends the wait at once.
fn is_transient(e: &CliError) -> bool {
    match e {
        CliError::Network(_) => true,
        CliError::Api { status, .. } | CliError::NotApi(status) => *status >= 500,
        _ => false,
    }
}

async fn wait_for(
    client: &Client,
    path: &str,
    timeout: Duration,
    poll: Duration,
    json: bool,
) -> Result<Value, CliError> {
    let timed_out = || CliError::Failed("timed out waiting for the deployment".into());
    let start = Instant::now();
    let mut failures = 0;
    loop {
        // The total timeout bounds every request and pause, and an answer that arrives
        // after it is a timeout, never a success.
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(timed_out());
        }
        let answer = tokio::time::timeout(left, client.get(path))
            .await
            .map_err(|_| timed_out())?;
        if start.elapsed() >= timeout {
            return Err(timed_out());
        }
        match answer {
            Ok(v) => {
                failures = 0;
                let status = v["deployment"]["status"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned();
                match status.as_str() {
                    "succeeded" => return Ok(v),
                    "failed" => {
                        let code = v["deployment"]["error_code"].as_str().unwrap_or("unknown");
                        return Err(CliError::DeploymentFailed {
                            code: code.to_string(),
                            json: json.then(|| format!("{v}\n")),
                        });
                    }
                    _ => {}
                }
            }
            Err(e) if is_transient(&e) => {
                failures += 1;
                if failures >= MAX_POLL_FAILURES {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        tokio::time::sleep(poll.min(timeout.saturating_sub(start.elapsed()))).await;
    }
}

fn logout(env: &Env) -> Result<String, CliError> {
    let dir = env
        .dir
        .as_deref()
        .ok_or_else(|| CliError::Config("no config directory: set QALAA_CONFIG_DIR".into()))?;
    config::forget(dir)
}

async fn login(url: Option<String>, store: Store, env: &Env) -> Result<String, CliError> {
    let dir = env
        .dir
        .as_deref()
        .ok_or_else(|| CliError::Config("no config directory: set QALAA_CONFIG_DIR".into()))?;
    let url = url
        .or_else(|| env.url.clone())
        .ok_or_else(|| CliError::Usage("give the panel address with --url or QALAA_URL".into()))?;
    let token = match env.token.clone() {
        Some(t) => t,
        None => read_token()?,
    };
    let cfg = Config::new(&url, token)?;
    // Save only a login that works.
    Client::new(&cfg)?.get("/apps").await?;
    let saved = config::store(dir, &cfg, store)?;
    for note in &saved.notes {
        eprintln!("note: {note}");
    }
    if saved.in_keychain {
        return Ok(format!(
            "Logged in to {}. The token is in the system keychain; the address is saved in {}\n",
            cfg.url(),
            saved.path.display()
        ));
    }
    Ok(format!(
        "Logged in to {}. Saved in {}\n",
        cfg.url(),
        saved.path.display()
    ))
}

/// The token comes from stdin, never from an argument (arguments land in shell history
/// and in the process list).
fn read_token() -> Result<String, CliError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("Paste the API token and press Enter (it is shown as you type):");
    }
    let mut buf = String::new();
    stdin
        .lock()
        .take(4096)
        .read_to_string(&mut buf)
        .map_err(|_| CliError::Config("cannot read the token from stdin".into()))?;
    Ok(buf.lines().next().unwrap_or("").trim().to_string())
}

/// Longest app name the lookup sends.
const MAX_NAME: usize = 200;

/// The id of the one app with exactly this name, `None` when there is none. No partial match.
async fn lookup_name(client: &Client, name: &str) -> Result<Option<String>, CliError> {
    if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(CliError::Usage(format!("'{name}' is not a valid app name")));
    }
    let v = client.get_with("/apps", &[("name", name)]).await?;
    let rows = v["apps"].as_array().map(Vec::as_slice).unwrap_or_default();
    // The name is compared again here, so a server that ignores the filter cannot mislead.
    let mut found = rows
        .iter()
        .filter(|a| a["name"].as_str() == Some(name))
        .filter_map(|a| a["id"].as_str());
    match (found.next(), found.next()) {
        (Some(one), None) => Ok(Some(id(one)?.to_string())),
        (None, _) => Ok(None),
        (Some(_), Some(_)) => Err(CliError::Failed(format!(
            "more than one app is named '{name}': use the id"
        ))),
    }
}

fn no_such_app(name: &str) -> CliError {
    CliError::Failed(format!("no app is named '{name}'"))
}

/// An app id or an exact app name, as the id, for `status`. A value shaped like an id is
/// asked for as an id first (that answer is returned too, so an id costs one request); only
/// a 404, or a value that cannot be an id, falls back to the name lookup.
async fn resolve_app(client: &Client, given: &str) -> Result<(String, Option<Value>), CliError> {
    if id(given).is_ok() {
        match client.get(&format!("/apps/{given}")).await {
            Ok(v) => return Ok((given.to_string(), Some(v))),
            Err(CliError::Api { status: 404, .. }) => {}
            Err(e) => return Err(e),
        }
    }
    let found = lookup_name(client, given).await?;
    found.map(|i| (i, None)).ok_or_else(|| no_such_app(given))
}

/// POSTs `action` to the app and returns its path, the status and the answer. An id is one
/// request. Only when that answers 404 (nothing was done) or the value is not an id shape is
/// the name looked up, and the post is then made once to the app found. When no app has that
/// name the first 404 is the answer, as it names what was really missing.
async fn post_to_app(
    client: &Client,
    given: &str,
    action: &str,
    body: &Value,
    key: Option<&str>,
) -> Result<(String, u16, Value), CliError> {
    let mut first = None;
    if id(given).is_ok() {
        let path = format!("/apps/{given}");
        match client.post(&format!("{path}/{action}"), body, key).await {
            Ok((status, v)) => return Ok((path, status, v)),
            Err(e @ CliError::Api { status: 404, .. }) => first = Some(e),
            Err(e) => return Err(e),
        }
    }
    let Some(found) = lookup_name(client, given).await? else {
        return Err(first.unwrap_or_else(|| no_such_app(given)));
    };
    let path = format!("/apps/{found}");
    let (status, v) = client.post(&format!("{path}/{action}"), body, key).await?;
    Ok((path, status, v))
}

/// Ids go into a URL path: letters, digits and dashes only.
fn id(s: &str) -> Result<&str, CliError> {
    let ok =
        !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok {
        Ok(s)
    } else {
        Err(CliError::Usage(format!("'{s}' is not a valid id")))
    }
}

fn check_digest(d: &str) -> Result<(), CliError> {
    let ok = d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if ok {
        Ok(())
    } else {
        Err(CliError::Usage(
            "--digest must be sha256: followed by 64 lower case hex characters".into(),
        ))
    }
}

/// The table shows `sha256:` and the first 12 hex characters; `--json` has the whole digest.
fn short_digest(d: &str) -> &str {
    const KEEP: usize = "sha256:".len() + 12;
    if d.starts_with("sha256:") {
        d.get(..KEEP).unwrap_or(d)
    } else {
        d
    }
}

/// The error text and log of a failed deployment. Nothing for a Viewer token, or a panel
/// too old to have the address: the error code is already printed.
async fn why_failed(client: &Client, app: &str, dep: &str) -> Result<String, CliError> {
    let v = match client
        .get(&format!("/apps/{app}/deployments/{dep}/log"))
        .await
    {
        Ok(v) => v,
        Err(CliError::Api {
            status: 403 | 404, ..
        }) => return Ok(String::new()),
        Err(e) => return Err(e),
    };
    let error = v["error"].as_str().map(|e| json!({ "lines": [e] }));
    Ok(error.map(|e| log_text(&e)).unwrap_or_default() + &log_text(&v))
}

/// The lines of a log answer. Control characters (but tab) are dropped: a container must not
/// be able to drive the terminal that reads its log.
fn log_text(v: &Value) -> String {
    let lines = v["lines"].as_array().map(Vec::as_slice).unwrap_or_default();
    lines
        .iter()
        .filter_map(Value::as_str)
        .map(|l| {
            let clean: String = l
                .chars()
                .filter(|c| *c == '\t' || !c.is_control())
                .collect();
            clean + "\n"
        })
        .collect()
}

fn field<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .fold(v, |cur, p| &cur[*p])
        .as_str()
        .unwrap_or("-")
}

fn row(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|c| (*c).to_string()).collect()
}

fn table(rows: &[Vec<String>]) -> String {
    let cols = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..cols)
        .map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0))
        .collect();
    rows.iter()
        .map(|r| {
            let line: Vec<String> = r
                .iter()
                .zip(&widths)
                .map(|(c, w)| format!("{c:<w$}"))
                .collect();
            format!("{}\n", line.join("  ").trim_end())
        })
        .collect()
}

fn one_deployment(d: &Value) -> String {
    let mut out = format!(
        "{}  {}  {}  {}\n",
        field(d, &["id"]),
        field(d, &["status"]),
        short_digest(field(d, &["digest"])),
        field(d, &["created_at"])
    );
    if let Some(code) = d["error_code"].as_str() {
        out.push_str(&format!("error: {code}\n"));
    }
    out
}

fn app_status(v: &Value) -> String {
    let a = v;
    let mut out = format!(
        "{} ({})  server {}  {}\n  image {}\n  digest {}\n",
        field(a, &["name"]),
        field(a, &["id"]),
        field(a, &["server", "name"]),
        field(a, &["status"]),
        field(a, &["image"]),
        short_digest(field(a, &["digest"]))
    );
    if let Some(deps) = a["deployments"].as_array() {
        let mut t = vec![row(&["DEPLOYMENT", "STATUS", "DIGEST", "CREATED"])];
        for d in deps {
            t.push(row(&[
                field(d, &["id"]),
                field(d, &["status"]),
                short_digest(field(d, &["digest"])),
                field(d, &["created_at"]),
            ]));
        }
        out.push_str(&table(&t));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(r: &[&[&str]]) -> Vec<Vec<String>> {
        r.iter().map(|x| row(x)).collect()
    }

    #[test]
    fn digest_is_lower_case_hex_only() {
        let lower = format!("sha256:{}", "ab01".repeat(16));
        assert!(check_digest(&lower).is_ok());
        let upper = lower.to_uppercase().replace("SHA256", "sha256");
        let Err(e) = check_digest(&upper) else {
            panic!("an upper case digest must be refused");
        };
        assert!(e.to_string().contains("lower case"), "{e}");
        assert_eq!(e.exit_code(), 2);
    }

    #[test]
    fn the_table_shows_twelve_hex_characters_of_a_digest() {
        let full = format!("sha256:{}", "0123456789abcdef".repeat(4));
        assert_eq!(short_digest(&full), "sha256:0123456789ab");
        assert!(full.starts_with(short_digest(&full)));
        assert_eq!(short_digest("sha256:cc"), "sha256:cc", "already short");
        assert_eq!(short_digest("-"), "-", "missing digest");
        let odd = format!("sha256:a{}", "é".repeat(10));
        assert_eq!(short_digest(&odd), odd, "never cuts inside a character");
    }

    #[test]
    fn the_replay_note_says_the_id_is_the_existing_deployment() {
        assert!(REPLAY_NOTE.contains("used before"));
        assert!(REPLAY_NOTE.contains("existing deployment"));
        assert!(!REPLAY_NOTE.contains("first deployment"));
    }

    #[test]
    fn table_of_nothing_is_empty() {
        assert_eq!(table(&[]), "");
    }

    #[test]
    fn table_with_one_row_has_no_trailing_spaces() {
        assert_eq!(table(&rows(&[&["ID", "NAME"]])), "ID  NAME\n");
        assert_eq!(
            table(&rows(&[&["ID", ""]])),
            "ID\n",
            "an empty last cell is trimmed"
        );
    }

    #[test]
    fn table_pads_every_column_to_its_widest_cell() {
        let t = table(&rows(&[
            &["ID", "NAME", "STATUS"],
            &["1", "alpha", "ok"],
            &["22", "b", "failed"],
        ]));
        assert_eq!(t, "ID  NAME   STATUS\n1   alpha  ok\n22  b      failed\n");
    }

    #[test]
    fn table_counts_characters_not_bytes() {
        // "café" is 5 bytes and 4 characters; the Arabic word is 2 characters.
        let t = table(&rows(&[
            &["NAME", "ST"],
            &["café", "ok"],
            &["ab", "x"],
            &["من", "y"],
        ]));
        assert_eq!(t, "NAME  ST\ncafé  ok\nab    x\nمن    y\n");
    }

    #[test]
    fn field_follows_a_path_and_falls_back_to_a_dash() {
        let v = json!({"name": "web", "server": {"name": "alpha"}, "n": 3, "none": null});
        assert_eq!(field(&v, &["name"]), "web");
        assert_eq!(field(&v, &["server", "name"]), "alpha");
        assert_eq!(field(&v, &["missing"]), "-", "missing key");
        assert_eq!(field(&v, &["server", "missing"]), "-", "missing nested key");
        assert_eq!(field(&v, &["missing", "deeper"]), "-", "missing parent");
        assert_eq!(field(&v, &["n"]), "-", "a number is not text");
        assert_eq!(field(&v, &["none"]), "-", "null");
        assert_eq!(field(&v, &["name", "x"]), "-", "a path through a string");
    }

    #[test]
    fn one_deployment_prints_the_error_code_only_when_there_is_one() {
        let ok = json!({"id": "d1", "status": "succeeded", "digest": "sha256:aa", "created_at": "2026-01-02T03:04:05Z"});
        assert_eq!(
            one_deployment(&ok),
            "d1  succeeded  sha256:aa  2026-01-02T03:04:05Z\n"
        );
        let failed = json!({"id": "d2", "status": "failed", "digest": "sha256:bb", "created_at": "t", "error_code": "health_check"});
        assert_eq!(
            one_deployment(&failed),
            "d2  failed  sha256:bb  t\nerror: health_check\n"
        );
        let null_code = json!({"id": "d3", "status": "running", "error_code": null});
        assert_eq!(
            one_deployment(&null_code),
            "d3  running  -  -\n",
            "null is no code"
        );
    }

    #[test]
    fn app_status_lists_deployments_only_when_the_array_is_there() {
        let head = json!({
            "id": "a1", "name": "web", "status": "running", "image": "reg/web", "digest": "sha256:cc",
            "server": {"name": "alpha"}
        });
        let want_head = "web (a1)  server alpha  running\n  image reg/web\n  digest sha256:cc\n";
        assert_eq!(app_status(&head), want_head);

        let mut with = head.clone();
        with["deployments"] = json!([
            {"id": "d1", "status": "succeeded", "digest": "sha256:cc", "created_at": "t1"},
            {"id": "d22", "status": "failed", "created_at": "t2"}
        ]);
        assert_eq!(
            app_status(&with),
            format!(
                "{want_head}DEPLOYMENT  STATUS     DIGEST     CREATED\n\
                 d1          succeeded  sha256:cc  t1\n\
                 d22         failed     -          t2\n"
            )
        );

        let mut empty = head;
        empty["deployments"] = json!([]);
        assert_eq!(
            app_status(&empty),
            format!("{want_head}DEPLOYMENT  STATUS  DIGEST  CREATED\n"),
            "an empty list still prints its header"
        );
        assert_eq!(
            app_status(&json!({})),
            "- (-)  server -  -\n  image -\n  digest -\n"
        );
    }
}
