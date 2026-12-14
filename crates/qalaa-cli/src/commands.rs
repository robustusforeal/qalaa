use crate::client::Client;
use crate::config::{self, Config, Env};
use crate::{CliError, Command, USAGE};
use serde_json::{Value, json};
use std::io::{IsTerminal, Read};
use std::time::{Duration, Instant};

/// Runs one command and returns what goes to stdout. `poll` is the pause between status
/// checks of `--wait`.
pub async fn run(cmd: Command, env: &Env, poll: Duration) -> Result<String, CliError> {
    if cmd == Command::Help {
        return Ok(USAGE.to_string());
    }
    if let Command::Login { url } = cmd {
        return login(url, env).await;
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
                    field(a, &["digest"]),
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
            let app = id(&app)?;
            let v = match &deployment {
                Some(d) => {
                    client
                        .get(&format!("/apps/{app}/deployments/{}", id(d)?))
                        .await?
                }
                None => client.get(&format!("/apps/{app}")).await?,
            };
            if json {
                return Ok(format!("{v}\n"));
            }
            Ok(match deployment {
                Some(_) => one_deployment(&v["deployment"]),
                None => app_status(&v),
            })
        }
        Command::Deploy {
            app,
            digest,
            key,
            wait,
        } => {
            check_digest(&digest)?;
            let path = format!("/apps/{}", id(&app)?);
            let body = json!({ "digest": digest });
            let (status, v) = client
                .post(&format!("{path}/deploy"), &body, key.as_deref())
                .await?;
            started(&client, &path, status, &v, wait, poll).await
        }
        Command::Rollback {
            app,
            deployment,
            key,
            wait,
        } => {
            let path = format!("/apps/{}", id(&app)?);
            let body = json!({ "deployment": id(&deployment)? });
            let (status, v) = client
                .post(&format!("{path}/rollback"), &body, key.as_deref())
                .await?;
            started(&client, &path, status, &v, wait, poll).await
        }
        Command::Help | Command::Login { .. } => Ok(String::new()),
    }
}

/// Prints the new deployment id (so a script can capture it) and optionally waits for it.
async fn started(
    client: &Client,
    app_path: &str,
    status: u16,
    v: &Value,
    wait: Option<Duration>,
    poll: Duration,
) -> Result<String, CliError> {
    let dep = v["deployment"]["id"]
        .as_str()
        .ok_or_else(|| CliError::Failed("the server answered without a deployment id".into()))?;
    if status == 200 {
        eprintln!("note: this idempotency key was used before; this is the first deployment");
    }
    if let Some(timeout) = wait {
        wait_for(
            client,
            &format!("{app_path}/deployments/{}", id(dep)?),
            timeout,
            poll,
        )
        .await?;
    }
    Ok(format!("{dep}\n"))
}

async fn wait_for(
    client: &Client,
    path: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<(), CliError> {
    let start = Instant::now();
    loop {
        let v = client.get(path).await?;
        match v["deployment"]["status"].as_str().unwrap_or("unknown") {
            "succeeded" => return Ok(()),
            "failed" => {
                let code = v["deployment"]["error_code"].as_str().unwrap_or("unknown");
                return Err(CliError::Failed(format!("the deployment failed ({code})")));
            }
            _ => {}
        }
        if start.elapsed() >= timeout {
            return Err(CliError::Failed(
                "timed out waiting for the deployment".into(),
            ));
        }
        tokio::time::sleep(poll).await;
    }
}

async fn login(url: Option<String>, env: &Env) -> Result<String, CliError> {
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
    let path = config::store(dir, &cfg)?;
    Ok(format!(
        "Logged in to {}. Saved in {}\n",
        cfg.url(),
        path.display()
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
    let ok = d
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(())
    } else {
        Err(CliError::Usage(
            "--digest must be sha256: followed by 64 hex characters".into(),
        ))
    }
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
        field(d, &["digest"]),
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
        field(a, &["digest"])
    );
    if let Some(deps) = a["deployments"].as_array() {
        let mut t = vec![row(&["DEPLOYMENT", "STATUS", "DIGEST", "CREATED"])];
        for d in deps {
            t.push(row(&[
                field(d, &["id"]),
                field(d, &["status"]),
                field(d, &["digest"]),
                field(d, &["created_at"]),
            ]));
        }
        out.push_str(&table(&t));
    }
    out
}
