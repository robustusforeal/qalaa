//! Reading another panel's export as a list of apps to register. This is our own
//! parser of the documented JSON shapes (see docs/import.md). It is pure: it reads text
//! and returns a plan. Nothing here opens a network connection or touches a container.
//! Env values stay inside the plan; they are never shown, logged or echoed back, and the
//! plan that travels between the preview and the apply step is sealed with `SecretBox`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::apps::adopt::app_name_for;
use crate::apps::env as app_env;
use crate::apps::{self, CreateOutcome, NewApp};
use crate::auth::crypto::SecretBox;
use crate::deploy::{Digest, ImageRepo, parse_health_path, parse_port};

/// Every i18n key this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "import.error.too_big",
    "import.error.json",
    "import.error.too_many",
    "import.skip.no_image",
    "import.skip.bad_image",
    "import.skip.bad_port",
    "import.skip.no_name",
    "import.skip.duplicate_in_file",
    "import.skip.unsupported",
    "import.skip.exists",
];

pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_APPS: usize = 200;
const MAX_ENV: usize = 100;
const MAX_DEPTH: usize = 4;
const LABEL_LEN: usize = 60;
/// A sealed plan older than this is refused at the apply step.
pub const PLAN_TTL_SECS: u64 = 15 * 60;
/// Exports hold a tag, not a digest, and resolving one would need the network. The app is
/// registered with this value, which names no image, so a deploy cannot run it by mistake.
/// The first deploy of the app takes a real digest.
pub const UNPINNED_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    AppList,
    ProjectExport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedApp {
    pub name: String,
    pub repo: String,
    pub tag: String,
    pub digest: String,
    pub port: u16,
    pub health: String,
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The name from the file, shortened. It is untrusted text: escape it before showing.
    pub label: String,
    /// An i18n key.
    pub reason: &'static str,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub apps: Vec<PlannedApp>,
    pub skipped: Vec<Skipped>,
    /// Variables left out because the name or value is not valid here, or a repeat.
    pub dropped_env: usize,
}

fn label(s: &str) -> String {
    let flat: String = s.chars().filter(|c| !c.is_control()).collect();
    flat.chars().take(LABEL_LEN).collect()
}

fn text<'a>(o: &'a Value, key: &str) -> Option<&'a str> {
    o.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// `repo[:tag][@sha256:...]` into its parts. The tag defaults to `latest`.
fn split_image(image: &str) -> Result<(ImageRepo, String, Option<Digest>), &'static str> {
    let (rest, digest) = match image.split_once('@') {
        Some((r, d)) => (r, Some(Digest::parse(d)?)),
        None => (image, None),
    };
    let last_start = rest.rfind('/').map_or(0, |i| i + 1);
    let (repo, tag) = match rest[last_start..].rfind(':') {
        Some(i) => (&rest[..last_start + i], &rest[last_start + i + 1..]),
        None => (rest, "latest"),
    };
    let tag_ok = !tag.is_empty()
        && tag.len() <= 128
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !tag_ok {
        return Err("import.skip.bad_image");
    }
    let repo = ImageRepo::parse(repo).map_err(|_| "import.skip.bad_image")?;
    Ok((repo, tag.to_owned(), digest))
}

fn port_of(v: Option<&Value>) -> Result<u16, &'static str> {
    match v {
        None | Some(Value::Null) => Ok(80),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p >= 1)
            .ok_or("import.skip.bad_port"),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(80),
        Some(Value::String(s)) => parse_port(s).map_err(|_| "import.skip.bad_port"),
        Some(_) => Err("import.skip.bad_port"),
    }
}

/// Adds the pairs that are valid and not repeated. Returns how many were left out.
fn keep_env(pairs: impl IntoIterator<Item = (String, String)>) -> (Vec<(String, String)>, usize) {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut dropped = 0;
    for (k, v) in pairs {
        let ok = app_env::validate_name(&k).is_ok()
            && app_env::validate_value(&v).is_ok()
            && out.len() < MAX_ENV
            && !out.iter().any(|(e, _)| *e == k);
        if ok {
            out.push((k, v));
        } else {
            dropped += 1;
        }
    }
    (out, dropped)
}

/// A project export keeps the env as one string of `KEY=value` lines.
fn project_env(o: &Value) -> Vec<(String, String)> {
    text(o, "env")
        .map(|s| {
            s.lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .map(|l| match l.split_once('=') {
                    Some((k, v)) => (k.trim().to_owned(), v.to_owned()),
                    None => (l.trim().to_owned(), String::new()),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// An application list gives variables as objects with `key` and `value`. Preview-only ones are left out.
fn app_list_env(o: &Value) -> Vec<(String, String)> {
    let list = ["environment_variables", "envs"]
        .iter()
        .find_map(|k| o.get(*k).and_then(Value::as_array));
    list.map(|a| {
        a.iter()
            .filter(|e| e.get("is_preview").and_then(Value::as_bool) != Some(true))
            .filter_map(|e| {
                let k = e.get("key").and_then(Value::as_str)?;
                let v = e.get("value").and_then(Value::as_str).unwrap_or("");
                Some((k.to_owned(), v.to_owned()))
            })
            .collect()
    })
    .unwrap_or_default()
}

fn source_of(o: &Value) -> Source {
    if ["dockerImage", "appName", "sourceType"]
        .iter()
        .any(|k| o.get(*k).is_some())
    {
        Source::ProjectExport
    } else {
        Source::AppList
    }
}

/// The fields of one application object, or the reason it is skipped.
fn read_app(o: &Value) -> Result<(PlannedApp, usize), (&'static str, String)> {
    let src = source_of(o);
    let raw_name = text(o, "name").or_else(|| text(o, "appName"));
    let lbl = label(raw_name.unwrap_or(""));
    let fail = |r: &'static str| (r, lbl.clone());
    let raw_name = raw_name.ok_or_else(|| fail("import.skip.no_name"))?;
    let image = match src {
        Source::ProjectExport => {
            let docker = o.get("sourceType").and_then(Value::as_str) == Some("docker")
                || o.get("sourceType").is_none();
            text(o, "dockerImage").filter(|_| docker).map(str::to_owned)
        }
        Source::AppList => text(o, "docker_registry_image_name").map(|n| {
            match text(o, "docker_registry_image_tag") {
                Some(t)
                    if !n.contains('@') && !n.rsplit('/').next().unwrap_or("").contains(':') =>
                {
                    format!("{n}:{t}")
                }
                _ => n.to_owned(),
            }
        }),
    };
    let image = image.ok_or_else(|| fail("import.skip.no_image"))?;
    let (repo, tag, digest) = split_image(&image).map_err(fail)?;
    let port = match src {
        Source::ProjectExport => port_of(
            o.get("ports")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|p| p.get("targetPort")),
        ),
        Source::AppList => {
            let first = text(o, "ports_exposes").and_then(|s| s.split(',').next());
            port_of(first.map(|s| Value::String(s.to_owned())).as_ref())
        }
    }
    .map_err(fail)?;
    let health = text(o, "health_check_path")
        .and_then(|h| parse_health_path(h).ok())
        .unwrap_or_else(|| "/".to_owned());
    let pairs = match src {
        Source::ProjectExport => project_env(o),
        Source::AppList => app_list_env(o),
    };
    let (env, dropped) = keep_env(pairs);
    Ok((
        PlannedApp {
            name: app_name_for(raw_name),
            repo: repo.as_str().to_owned(),
            tag,
            digest: digest.map_or_else(|| UNPINNED_DIGEST.to_owned(), |d| d.as_str().to_owned()),
            port,
            health,
            env,
        },
        dropped,
    ))
}

const UNSUPPORTED_KEYS: &[&str] = &[
    "compose",
    "services",
    "databases",
    "postgres",
    "mysql",
    "mariadb",
    "mongo",
    "redis",
    "libsql",
];

/// Walks the documented wrappers (a list, a project, a project with environments) and
/// collects application objects, plus the names of entries that are not applications.
fn collect<'a>(v: &'a Value, depth: usize, apps: &mut Vec<&'a Value>, other: &mut Vec<String>) {
    if depth > MAX_DEPTH {
        return;
    }
    match v {
        Value::Array(a) => a.iter().for_each(|x| collect(x, depth + 1, apps, other)),
        Value::Object(o) => {
            let mut wrapper = false;
            for (k, val) in o {
                let Some(items) = val.as_array() else {
                    continue;
                };
                if k == "applications" {
                    wrapper = true;
                    apps.extend(items.iter().filter(|x| x.is_object()));
                } else if k == "environments" {
                    wrapper = true;
                    items
                        .iter()
                        .for_each(|x| collect(x, depth + 1, apps, other));
                } else if UNSUPPORTED_KEYS.contains(&k.as_str()) {
                    wrapper = true;
                    other.extend(items.iter().map(|x| {
                        label(x.get("name").and_then(Value::as_str).unwrap_or(k.as_str()))
                    }));
                }
            }
            let looks_like_app = [
                "name",
                "appName",
                "dockerImage",
                "docker_registry_image_name",
            ]
            .iter()
            .any(|k| o.contains_key(*k));
            if !wrapper && looks_like_app {
                apps.push(v);
            }
        }
        _ => {}
    }
}

/// Parses an export. The error is an i18n key.
pub fn parse(input: &str) -> Result<Plan, &'static str> {
    if input.len() > MAX_BYTES {
        return Err("import.error.too_big");
    }
    let root = input.parse::<Value>().map_err(|_| "import.error.json")?;
    let (mut found, mut other) = (Vec::new(), Vec::new());
    collect(&root, 0, &mut found, &mut other);
    if found.len() + other.len() > MAX_APPS {
        return Err("import.error.too_many");
    }
    let mut plan = Plan::default();
    for o in found {
        match read_app(o) {
            Ok((app, dropped)) if plan.apps.iter().any(|a| a.name == app.name) => {
                plan.dropped_env += dropped;
                plan.skipped.push(Skipped {
                    label: label(&app.name),
                    reason: "import.skip.duplicate_in_file",
                });
            }
            Ok((app, dropped)) => {
                plan.dropped_env += dropped;
                plan.apps.push(app);
            }
            Err((reason, label)) => plan.skipped.push(Skipped { label, reason }),
        }
    }
    plan.skipped.extend(other.into_iter().map(|label| Skipped {
        label,
        reason: "import.skip.unsupported",
    }));
    Ok(plan)
}

// ---- the plan between preview and apply --------------------------------------

#[derive(Serialize, Deserialize)]
struct Sealed {
    server: Uuid,
    expires: u64,
    apps: Vec<PlannedApp>,
}

fn plan_aad(user: Uuid) -> Vec<u8> {
    let mut aad = b"import-plan:".to_vec();
    aad.extend_from_slice(user.as_bytes());
    aad
}

/// The plan as one opaque string for a hidden form field: sealed, and bound to the user.
pub fn seal_plan(
    vault: &SecretBox,
    user: Uuid,
    server: Uuid,
    now: u64,
    apps: &[PlannedApp],
) -> Option<String> {
    let json = serde_json::to_vec(&Sealed {
        server,
        expires: now + PLAN_TTL_SECS,
        apps: apps.to_vec(),
    })
    .ok()?;
    let sealed = vault.seal(&json, &plan_aad(user)).ok()?;
    Some(STANDARD.encode(sealed))
}

/// The server and apps of a sealed plan, or `None` if it is forged, another user's, or old.
pub fn open_plan(
    vault: &SecretBox,
    user: Uuid,
    now: u64,
    sealed: &str,
) -> Option<(Uuid, Vec<PlannedApp>)> {
    let raw = STANDARD.decode(sealed.trim()).ok()?;
    let json = vault.open(&raw, &plan_aad(user)).ok()?;
    let p: Sealed = serde_json::from_slice(&json).ok()?;
    (p.expires >= now && p.apps.len() <= MAX_APPS).then_some((p.server, p.apps))
}

// ---- apply -------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct Applied {
    pub created: Vec<(Uuid, String)>,
    pub skipped: Vec<Skipped>,
    /// Why the import stopped early. What is in `created` stays.
    pub stopped: Option<ApplyError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyError {
    NoServer,
    Store,
}

/// Registers every planned app on `server`. Only the database is written. An app whose
/// name exists is skipped, so running the same import again creates nothing new. The
/// name is the whole identity: the unique index decides, so two imports at once cannot
/// both create it.
pub async fn apply(
    pool: &sqlx::PgPool,
    vault: &SecretBox,
    server: Uuid,
    planned: &[PlannedApp],
) -> Applied {
    let mut out = Applied::default();
    for p in planned {
        let id = Uuid::new_v4();
        let Ok(sealed) = apps::seal_env(vault, id, &p.env) else {
            tracing::error!("import: sealing the env of {} failed", p.name);
            out.stopped = Some(ApplyError::Store);
            break;
        };
        let new = NewApp {
            id,
            name: &p.name,
            server_id: server,
            image_repo: &p.repo,
            digest: &p.digest,
            port: p.port,
            health_path: &p.health,
            env_enc: &sealed,
        };
        match apps::create_app(pool, &new).await {
            Ok(CreateOutcome::Created) => out.created.push((id, p.name.clone())),
            Ok(CreateOutcome::DuplicateName) => out.skipped.push(Skipped {
                label: p.name.clone(),
                reason: "import.skip.exists",
            }),
            Ok(CreateOutcome::NoServer) => {
                out.stopped = Some(ApplyError::NoServer);
                break;
            }
            Err(e) => {
                tracing::error!("import: creating app {} failed: {e}", p.name);
                out.stopped = Some(ApplyError::Store);
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse as parse_catalog};

    const APP_LIST: &str = r#"[
      {"uuid":"a1","name":"Web Shop","docker_registry_image_name":"ghcr.io/acme/web",
       "docker_registry_image_tag":"1.4","ports_exposes":"3000,3001","health_check_path":"/healthz",
       "environment_variables":[
         {"key":"APP_MODE","value":"prod"},
         {"key":"PREVIEW_ONLY","value":"x","is_preview":true},
         {"key":"bad name","value":"y"}]},
      {"uuid":"a2","name":"From Git","git_repository":"acme/site","build_pack":"nixpacks"},
      {"uuid":"a3","name":"Odd Port","docker_registry_image_name":"nginx","ports_exposes":"99999"}
    ]"#;

    const PROJECT_EXPORT: &str = r#"[{"name":"Team","environments":[{"name":"production",
      "applications":[
        {"name":"API","appName":"team-api-x1","sourceType":"docker",
         "dockerImage":"registry.example.com:5000/acme/api:2.0","env":"API_URL=http://x\n# c\nMODE=live\nMODE=twice",
         "ports":[{"publishedPort":8080,"targetPort":4000,"protocol":"tcp"}]},
        {"name":"Pinned","sourceType":"docker","dockerImage":"acme/p@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {"name":"Repo build","sourceType":"github"}],
      "compose":[{"name":"stack"}],"postgres":[{"name":"db1"}]}]}]"#;

    #[test]
    fn app_list_apps_are_read_and_the_unusable_are_skipped_with_a_reason() {
        let p = parse(APP_LIST).unwrap();
        assert_eq!(p.apps.len(), 1);
        let a = &p.apps[0];
        assert_eq!(a.name, "web-shop");
        assert_eq!(
            (a.repo.as_str(), a.tag.as_str()),
            ("ghcr.io/acme/web", "1.4")
        );
        assert_eq!((a.port, a.health.as_str()), (3000, "/healthz"));
        assert_eq!(a.digest, UNPINNED_DIGEST);
        assert_eq!(a.env, vec![("APP_MODE".to_owned(), "prod".to_owned())]);
        assert_eq!(p.dropped_env, 1);
        let reasons: Vec<_> = p.skipped.iter().map(|s| s.reason).collect();
        assert_eq!(reasons, ["import.skip.no_image", "import.skip.bad_port"]);
    }

    #[test]
    fn project_export_projects_environments_and_env_text_are_read() {
        let p = parse(PROJECT_EXPORT).unwrap();
        let names: Vec<_> = p.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["api", "pinned"]);
        let api = &p.apps[0];
        assert_eq!(api.repo, "registry.example.com:5000/acme/api");
        assert_eq!((api.tag.as_str(), api.port), ("2.0", 4000));
        assert_eq!(api.env.len(), 2);
        assert_eq!(p.dropped_env, 1);
        assert!(p.apps[1].digest.starts_with("sha256:aaaa"));
        let skipped: Vec<_> = p
            .skipped
            .iter()
            .map(|s| (s.label.as_str(), s.reason))
            .collect();
        assert!(skipped.contains(&("Repo build", "import.skip.no_image")));
        assert!(skipped.contains(&("stack", "import.skip.unsupported")));
        assert!(skipped.contains(&("db1", "import.skip.unsupported")));
    }

    #[test]
    fn a_single_application_object_and_repeated_names_work() {
        let one = r#"{"name":"Solo","dockerImage":"acme/solo:1"}"#;
        assert_eq!(parse(one).unwrap().apps.len(), 1);
        let twice = r#"[{"name":"A B","dockerImage":"x/y"},{"name":"a-b","dockerImage":"x/z"}]"#;
        let p = parse(twice).unwrap();
        assert_eq!(p.apps.len(), 1);
        assert_eq!(p.skipped[0].reason, "import.skip.duplicate_in_file");
    }

    #[test]
    fn hostile_or_broken_input_is_refused_or_skipped() {
        assert_eq!(parse("not json").err(), Some("import.error.json"));
        assert!(parse(&" ".repeat(MAX_BYTES + 1)).is_err());
        let many: String = (0..=MAX_APPS)
            .map(|i| format!(r#"{{"name":"a{i}","dockerImage":"x/y"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse(&format!("[{many}]")).err(),
            Some("import.error.too_many")
        );
        let bad = r#"[{"name":"x","dockerImage":"HTTP://Evil/\u0000img"},{"dockerImage":"a/b"}]"#;
        let p = parse(bad).unwrap();
        let reasons: Vec<_> = p.skipped.iter().map(|s| s.reason).collect();
        assert_eq!(reasons, ["import.skip.bad_image", "import.skip.no_name"]);
        assert!(parse("[[[[[[[[1]]]]]]]]").unwrap().apps.is_empty());
    }

    #[test]
    fn no_file_content_becomes_a_network_target() {
        // Only the image reference is kept, as text for a later deploy. A URL scheme in it
        // is not a valid repository, so it is skipped instead of being kept.
        let p = parse(r#"[{"name":"u","dockerImage":"https://evil.example/x"}]"#).unwrap();
        assert!(p.apps.is_empty());
    }

    #[test]
    fn the_sealed_plan_hides_values_and_is_bound_to_the_user() {
        let vault =
            SecretBox::from_key_bytes(&crate::auth::token::random_bytes::<32>().unwrap()).unwrap();
        let (user, other, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let p = parse(APP_LIST).unwrap();
        let s = seal_plan(&vault, user, server, 1000, &p.apps).unwrap();
        assert!(!s.contains("prod"));
        let (srv, apps) = open_plan(&vault, user, 1000, &s).unwrap();
        assert_eq!((srv, apps), (server, p.apps.clone()));
        assert!(open_plan(&vault, other, 1000, &s).is_none());
        assert!(open_plan(&vault, user, 1000 + PLAN_TTL_SECS + 1, &s).is_none());
        assert!(open_plan(&vault, user, 1000, "AAAA").is_none());
    }

    #[test]
    fn every_error_key_is_translated() {
        let ar = parse_catalog(AR_JSON).unwrap();
        let en = parse_catalog(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
