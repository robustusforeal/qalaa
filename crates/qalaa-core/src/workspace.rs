//! The workspace file: apps, domains, env variable names and health settings written down in
//! one JSON file. The panel reads it strictly, compares it with its own state and lists what
//! would change (the plan). Only after that is a plan applied, through the same stores the app
//! pages use.
//!
//! What the file holds: for each app its name, server (by name), image repository (no tag, no
//! digest), port, optional health settings, env variable NAMES and domains. Values never
//! appear: an env entry is a name, and a name with an `=` in it is refused. Unknown fields are
//! refused, so a typo or a pasted secret cannot slip in as a field.
//!
//! What applying does: it creates the apps that do not exist yet (with the all-zero placeholder
//! digest of an import, so nothing can be deployed by mistake), sets health settings that
//! differ, and adds missing domains. It never deploys, never deletes, never touches a value, and
//! never changes the image, port or server of an app that exists: those differences are listed
//! as notes. Errors are i18n keys.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::app_env;
use crate::apps;
use crate::auth::crypto::SecretBox;
use crate::deploy::{
    AppName, Expect, ImageRepo, parse_health_path, parse_health_timeout, parse_port,
};
use crate::health_store::{self, HealthSettings};
use crate::import::UNPINNED_DIGEST;
use crate::limits::within_size;
use crate::proxy_config::Hostname;
use crate::proxy_store;
use crate::store;

/// Every i18n key this module's parsing can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "workspace.err.json",
    "workspace.err.too_big",
    "workspace.err.version",
    "workspace.err.too_many",
    "workspace.err.duplicate_app",
    "workspace.err.duplicate_domain",
    "workspace.err.image",
    "workspace.err.server",
    "workspace.err.too_many_names",
    "workspace.err.duplicate_env",
];

/// The environment a new app lands in (the column default of migration 0047).
const DEFAULT_ENVIRONMENT: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0002);

pub const VERSION: u32 = 1;
pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_APPS: usize = 200;
pub const MAX_DOMAINS: usize = 20;
pub const MAX_ENV_NAMES: usize = 100;
/// Problems reported at once. Reading stops collecting after this many.
const MAX_ISSUES: usize = 50;

struct RawFile {
    version: u32,
    apps: Vec<RawApp>,
}

struct RawApp {
    name: String,
    server: String,
    image: String,
    port: u32,
    health: Option<RawHealth>,
    env: Vec<String>,
    domains: Vec<String>,
}

struct RawHealth {
    enabled: bool,
    path: String,
    expect: String,
    timeout_secs: u32,
}

// The file is parsed to a generic value and each field is read by hand with a type check, so
// nothing is deserialized into a type chosen by the text. A key outside the allow-list, a
// missing required field or a field of the wrong type makes the whole file invalid.

fn object<'a>(v: &'a Value, allowed: &[&str]) -> Option<&'a Map<String, Value>> {
    let m = v.as_object()?;
    m.keys().all(|k| allowed.contains(&k.as_str())).then_some(m)
}

fn str_of(m: &Map<String, Value>, key: &str) -> Option<String> {
    m.get(key)?.as_str().map(str::to_owned)
}

fn number(m: &Map<String, Value>, key: &str) -> Option<u32> {
    u32::try_from(m.get(key)?.as_u64()?).ok()
}

/// A list of strings. Absent gives an empty list, any other type is rejected.
fn strings(m: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    match m.get(key) {
        None => Some(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(|v| v.as_str().map(str::to_owned)).collect(),
        Some(_) => None,
    }
}

fn raw_health(v: &Value) -> Option<RawHealth> {
    let m = object(v, &["enabled", "path", "expect", "timeout_secs"])?;
    Some(RawHealth {
        enabled: m.get("enabled")?.as_bool()?,
        path: str_of(m, "path")?,
        expect: str_of(m, "expect")?,
        timeout_secs: number(m, "timeout_secs")?,
    })
}

fn raw_app(v: &Value) -> Option<RawApp> {
    let m = object(
        v,
        &[
            "name", "server", "image", "port", "health", "env", "domains",
        ],
    )?;
    let health = match m.get("health") {
        None | Some(Value::Null) => None,
        Some(h) => Some(raw_health(h)?),
    };
    Some(RawApp {
        name: str_of(m, "name")?,
        server: str_of(m, "server")?,
        image: str_of(m, "image")?,
        port: number(m, "port")?,
        health,
        env: strings(m, "env")?,
        domains: strings(m, "domains")?,
    })
}

fn raw_file(input: &[u8]) -> Option<RawFile> {
    let value = serde_json::from_slice::<Value>(input).ok()?;
    let m = object(&value, &["version", "apps"])?;
    let apps = m
        .get("apps")?
        .as_array()?
        .iter()
        .map(raw_app)
        .collect::<Option<Vec<_>>>()?;
    Some(RawFile {
        version: number(m, "version")?,
        apps,
    })
}

/// One problem found in the file: where, and the i18n key that says what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub at: String,
    pub key: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredApp {
    pub name: String,
    pub server: String,
    pub image: String,
    pub port: u16,
    pub health: Option<HealthSettings>,
    pub env: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub apps: Vec<DesiredApp>,
}

fn issue(at: impl Into<String>, key: &'static str) -> Issue {
    Issue { at: at.into(), key }
}

fn read_app(i: usize, raw: RawApp, issues: &mut Vec<Issue>) -> Option<DesiredApp> {
    let at = |field: &str| format!("apps[{i}].{field}");
    let before = issues.len();
    if let Err(k) = AppName::parse(&raw.name) {
        issues.push(issue(at("name"), k));
    }
    // The same rule as registering a server: 1 to 100 characters, no control characters.
    let server = raw.server.trim();
    if server.is_empty() || server.chars().count() > 100 || server.chars().any(char::is_control) {
        issues.push(issue(at("server"), "workspace.err.server"));
    }
    if raw.image.contains('@') || ImageRepo::parse(&raw.image).is_err() {
        issues.push(issue(at("image"), "workspace.err.image"));
    }
    let port = parse_port(&raw.port.to_string()).unwrap_or_else(|k| {
        issues.push(issue(at("port"), k));
        0
    });
    let health = raw.health.and_then(|h| {
        let path = parse_health_path(&h.path);
        let expect = Expect::parse(&h.expect);
        let timeout = parse_health_timeout(&h.timeout_secs.to_string());
        for (field, err) in [
            ("health.path", path.as_ref().err().copied()),
            ("health.expect", expect.as_ref().err().copied()),
            ("health.timeout_secs", timeout.as_ref().err().copied()),
        ] {
            if let Some(k) = err {
                issues.push(issue(at(field), k));
            }
        }
        Some(HealthSettings {
            enabled: h.enabled,
            path: path.ok()?,
            expect: expect.ok()?,
            timeout_secs: timeout.ok()?,
        })
    });
    if raw.env.len() > MAX_ENV_NAMES {
        issues.push(issue(at("env"), "workspace.err.too_many_names"));
    }
    let mut seen = BTreeSet::new();
    for (j, name) in raw.env.iter().enumerate() {
        if let Err(k) = app_env::validate_name(name) {
            issues.push(issue(format!("apps[{i}].env[{j}]"), k));
        } else if !seen.insert(name.as_str()) {
            issues.push(issue(
                format!("apps[{i}].env[{j}]"),
                "workspace.err.duplicate_env",
            ));
        }
    }
    if raw.domains.len() > MAX_DOMAINS {
        issues.push(issue(at("domains"), "workspace.err.too_many_names"));
    }
    let mut domains = Vec::new();
    for (j, d) in raw.domains.iter().enumerate() {
        match Hostname::parse(d.trim()) {
            Ok(h) => domains.push(h.as_str().to_owned()),
            Err(k) => issues.push(issue(format!("apps[{i}].domains[{j}]"), k)),
        }
    }
    (issues.len() == before).then_some(DesiredApp {
        name: raw.name,
        server: raw.server.trim().to_owned(),
        image: raw.image,
        port,
        health,
        env: raw.env,
        domains,
    })
}

/// Reads and checks the file. Every problem found is returned (up to a limit), not only the
/// first, so one pass over the file is enough to fix it.
pub fn parse(text: &str) -> Result<Workspace, Vec<Issue>> {
    let Some(data) = within_size(text.as_bytes(), MAX_BYTES) else {
        return Err(vec![issue("file", "workspace.err.too_big")]);
    };
    let Some(raw) = raw_file(data) else {
        return Err(vec![issue("file", "workspace.err.json")]);
    };
    if raw.version != VERSION {
        return Err(vec![issue("version", "workspace.err.version")]);
    }
    if raw.apps.len() > MAX_APPS {
        return Err(vec![issue("apps", "workspace.err.too_many")]);
    }
    let mut issues = Vec::new();
    let mut apps = Vec::new();
    let mut names = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    for (i, a) in raw.apps.into_iter().enumerate() {
        if !names.insert(a.name.clone()) {
            issues.push(issue(
                format!("apps[{i}].name"),
                "workspace.err.duplicate_app",
            ));
        }
        if let Some(app) = read_app(i, a, &mut issues) {
            for d in &app.domains {
                if !hosts.insert(d.clone()) {
                    issues.push(issue(
                        format!("apps[{i}].domains"),
                        "workspace.err.duplicate_domain",
                    ));
                }
            }
            apps.push(app);
        }
        issues.truncate(MAX_ISSUES);
    }
    if issues.is_empty() {
        Ok(Workspace { apps })
    } else {
        Err(issues)
    }
}

// ---- the plan ---------------------------------------------------------------------------

/// What the panel holds for one app now.
#[derive(Debug, Clone)]
pub struct PanelApp {
    pub id: Uuid,
    pub name: String,
    /// The component name this app holds in the default environment (the one a new app goes
    /// to), `None` when it sits in another environment.
    pub slot: Option<String>,
    pub server: String,
    pub image: String,
    pub port: u16,
    pub health: HealthSettings,
    pub domains: Vec<String>,
    pub env_names: Vec<String>,
}

/// A server of the panel: the plan binds a new app to its id, not to a name that could be
/// reused by another server before the plan is applied.
#[derive(Debug, Clone)]
pub struct PanelServer {
    pub id: Uuid,
    pub name: String,
}

/// One change that applying would make. Each carries the ids it was planned against, so an app
/// or a server replaced in between changes the fingerprint and the plan is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    CreateApp {
        app: DesiredApp,
        server_id: Uuid,
    },
    /// `from` is what the panel holds now: the apply step writes only if it still does.
    SetHealth {
        app: String,
        app_id: Uuid,
        from: HealthSettings,
        health: HealthSettings,
    },
    AddDomain {
        app: String,
        app_id: Uuid,
        host: String,
    },
}

/// A difference that applying will not touch, shown so nothing is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    UnknownServer,
    ServerDiffers,
    ImageDiffers,
    PortDiffers,
    EnvMissing,
    EnvExtra,
    DomainExtra,
    DomainTaken,
    /// A new app would take a component name that another app already holds in the default
    /// environment, so it is not planned. The detail is that app's name.
    ComponentTaken,
    NotInFile,
}

impl NoteKind {
    pub fn label_key(self) -> &'static str {
        match self {
            Self::UnknownServer => "workspace.note.unknown_server",
            Self::ServerDiffers => "workspace.note.server_differs",
            Self::ImageDiffers => "workspace.note.image_differs",
            Self::PortDiffers => "workspace.note.port_differs",
            Self::EnvMissing => "workspace.note.env_missing",
            Self::EnvExtra => "workspace.note.env_extra",
            Self::DomainExtra => "workspace.note.domain_extra",
            Self::DomainTaken => "workspace.note.domain_taken",
            Self::ComponentTaken => "workspace.note.component_taken",
            Self::NotInFile => "workspace.note.not_in_file",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub app: String,
    pub kind: NoteKind,
    /// The value that differs (a server name, an image, a variable name, a host). Never a secret.
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub changes: Vec<Change>,
    pub notes: Vec<Note>,
}

fn note(app: &str, kind: NoteKind, detail: impl Into<String>) -> Note {
    Note {
        app: app.to_owned(),
        kind,
        detail: detail.into(),
    }
}

/// Compares the file with the panel. `servers` are the servers that exist.
pub fn plan(file: &Workspace, servers: &[PanelServer], panel: &[PanelApp]) -> Plan {
    let by_name: BTreeMap<&str, &PanelApp> = panel.iter().map(|a| (a.name.as_str(), a)).collect();
    let owners: BTreeMap<&str, &str> = panel
        .iter()
        .flat_map(|a| a.domains.iter().map(move |d| (d.as_str(), a.name.as_str())))
        .collect();
    let mut out = Plan::default();
    for want in &file.apps {
        // A hostname that belongs to another app is reported, never planned.
        let taken = |d: &String| owners.get(d.as_str()).is_some_and(|o| *o != want.name);
        for d in want.domains.iter().filter(|d| taken(d)) {
            out.notes.push(note(&want.name, NoteKind::DomainTaken, d));
        }
        let Some(have) = by_name.get(want.name.as_str()) else {
            let holder = panel
                .iter()
                .find(|a| a.slot.as_deref() == Some(want.name.as_str()));
            if let Some(holder) = holder {
                out.notes
                    .push(note(&want.name, NoteKind::ComponentTaken, &holder.name));
            } else if let Some(server) = servers.iter().find(|s| s.name == want.server) {
                let mut create = want.clone();
                create.domains.retain(|d| !taken(d));
                out.changes.push(Change::CreateApp {
                    app: create,
                    server_id: server.id,
                });
            } else {
                out.notes
                    .push(note(&want.name, NoteKind::UnknownServer, &want.server));
            }
            for n in &want.env {
                out.notes.push(note(&want.name, NoteKind::EnvMissing, n));
            }
            continue;
        };
        if have.server != want.server {
            out.notes
                .push(note(&want.name, NoteKind::ServerDiffers, &have.server));
        }
        if have.image != want.image {
            out.notes
                .push(note(&want.name, NoteKind::ImageDiffers, &have.image));
        }
        if have.port != want.port {
            out.notes.push(note(
                &want.name,
                NoteKind::PortDiffers,
                have.port.to_string(),
            ));
        }
        if let Some(h) = &want.health
            && *h != have.health
        {
            out.changes.push(Change::SetHealth {
                app: want.name.clone(),
                app_id: have.id,
                from: have.health.clone(),
                health: h.clone(),
            });
        }
        for host in want
            .domains
            .iter()
            .filter(|d| !have.domains.contains(d) && !taken(d))
        {
            out.changes.push(Change::AddDomain {
                app: want.name.clone(),
                app_id: have.id,
                host: host.clone(),
            });
        }
        for host in have.domains.iter().filter(|d| !want.domains.contains(d)) {
            out.notes
                .push(note(&want.name, NoteKind::DomainExtra, host));
        }
        for n in want.env.iter().filter(|n| !have.env_names.contains(n)) {
            out.notes.push(note(&want.name, NoteKind::EnvMissing, n));
        }
        for n in have.env_names.iter().filter(|n| !want.env.contains(n)) {
            out.notes.push(note(&want.name, NoteKind::EnvExtra, n));
        }
    }
    let listed: BTreeSet<&str> = file.apps.iter().map(|a| a.name.as_str()).collect();
    for have in panel.iter().filter(|a| !listed.contains(a.name.as_str())) {
        out.notes.push(note(&have.name, NoteKind::NotInFile, ""));
    }
    out
}

/// The health settings as one line, for the fingerprint and the preview.
pub fn health_text(h: &HealthSettings) -> String {
    format!(
        "{} {} {} {}",
        h.enabled,
        h.path,
        h.expect.as_str(),
        h.timeout_secs
    )
}

impl Plan {
    /// A fingerprint of the changes. The apply step compares it with the plan the person saw,
    /// so a state that moved in between is refused, not applied blind.
    pub fn digest(&self) -> String {
        let mut text = String::new();
        for c in &self.changes {
            match c {
                Change::CreateApp { app: a, server_id } => text.push_str(&format!(
                    "create|{}|{}|{server_id}|{}|{}|{}|{}\n",
                    a.name,
                    a.server,
                    a.image,
                    a.port,
                    a.domains.join(","),
                    a.health
                        .as_ref()
                        .map_or_else(|| "-".to_owned(), health_text)
                )),
                Change::SetHealth {
                    app,
                    app_id,
                    from,
                    health,
                } => text.push_str(&format!(
                    "health|{app}|{app_id}|{}|{}\n",
                    health_text(from),
                    health_text(health)
                )),
                Change::AddDomain { app, app_id, host } => {
                    text.push_str(&format!("domain|{app}|{app_id}|{host}\n"));
                }
            }
        }
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

// ---- reading the panel and applying ------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("an app's stored values could not be read")]
    Stored,
}

/// The panel's apps as the plan compares them, and the names of its servers.
/// `wanted` are the names of the apps in the file: only their env names are read (opened), so an
/// unrelated app that cannot be opened never blocks a plan.
pub async fn current(
    pool: &sqlx::PgPool,
    vault: &SecretBox,
    wanted: &[String],
) -> Result<(Vec<PanelApp>, Vec<PanelServer>), WorkspaceError> {
    let servers = store::list_server_records(pool)
        .await?
        .into_iter()
        .map(|s| PanelServer {
            id: s.id,
            name: s.name,
        })
        .collect();
    let slots: BTreeMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, COALESCE(component, name) FROM apps WHERE environment_id = $1",
    )
    .bind(DEFAULT_ENVIRONMENT)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let mut out = Vec::new();
    for a in apps::list_apps(pool).await? {
        let Some(health) = health_store::get(pool, a.id).await? else {
            continue;
        };
        let env_names = if wanted.contains(&a.name) {
            apps::open_env(vault, a.id, &a.env_enc)
                .map_err(|_| WorkspaceError::Stored)?
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        } else {
            Vec::new()
        };
        let domains = proxy_store::list_domains(pool, a.id)
            .await?
            .into_iter()
            .map(|d| d.hostname)
            .collect();
        out.push(PanelApp {
            id: a.id,
            slot: slots.get(&a.id).cloned(),
            name: a.name,
            server: a.server_name,
            image: a.image_repo,
            port: a.internal_port,
            health,
            domains,
            env_names,
        });
    }
    Ok((out, servers))
}

/// Writes the new health settings only while the stored ones are still `from`, in one statement,
/// so a change made after the plan was shown is never overwritten.
async fn set_health_if_unchanged(
    tx: &mut sqlx::PgConnection,
    app: Uuid,
    from: &HealthSettings,
    to: &HealthSettings,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE apps SET health_enabled = $6, health_path = $7, health_expect = $8, \
         health_timeout_secs = $9 \
         WHERE id = $1 AND health_enabled = $2 AND health_path = $3 AND health_expect = $4 \
         AND health_timeout_secs = $5",
    )
    .bind(app)
    .bind(from.enabled)
    .bind(&from.path)
    .bind(from.expect.as_str())
    .bind(i32::try_from(from.timeout_secs).unwrap_or(60))
    .bind(to.enabled)
    .bind(&to.path)
    .bind(to.expect.as_str())
    .bind(i32::try_from(to.timeout_secs).unwrap_or(60))
    .execute(tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Inserts the app unless its name is taken. `false` means it was not created.
async fn insert_app(
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    server_id: Uuid,
    a: &DesiredApp,
    env_enc: &[u8],
) -> Result<bool, sqlx::Error> {
    let health_path = a.health.as_ref().map_or("/", |h| h.path.as_str());
    let done = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, \
         health_path, env_enc) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(&a.name)
    .bind(server_id)
    .bind(&a.image)
    .bind(UNPINNED_DIGEST)
    .bind(i32::from(a.port))
    .bind(health_path)
    .bind(env_enc)
    .execute(tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

async fn save_health(
    tx: &mut sqlx::PgConnection,
    app: Uuid,
    s: &HealthSettings,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE apps SET health_enabled = $2, health_path = $3, health_expect = $4, \
         health_timeout_secs = $5 WHERE id = $1",
    )
    .bind(app)
    .bind(s.enabled)
    .bind(&s.path)
    .bind(s.expect.as_str())
    .bind(i32::try_from(s.timeout_secs).unwrap_or(60))
    .execute(tx)
    .await?;
    Ok(())
}

/// Adds the hostname unless it is taken. `false` means it was not added.
async fn insert_domain(
    tx: &mut sqlx::PgConnection,
    app: Uuid,
    host: &str,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO domains (id, app_id, hostname) VALUES ($1, $2, $3) \
         ON CONFLICT (hostname) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(app)
    .bind(host)
    .execute(tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub created: Vec<String>,
    pub health_set: u32,
    pub domains_added: u32,
    /// Changes that found their target gone or taken by someone else meanwhile.
    pub skipped: u32,
}

/// Applies the changes of a plan in one transaction, with the same statements the app pages
/// use. A second run finds nothing left to do: names and hostnames are unique in the database, so two
/// runs at once cannot both create the same thing.
pub async fn apply(
    pool: &sqlx::PgPool,
    vault: &SecretBox,
    changes: &[Change],
) -> Result<Applied, WorkspaceError> {
    let mut out = Applied::default();
    // One transaction: if any write fails, nothing of the plan stays.
    let mut tx = pool.begin().await?;
    for c in changes {
        apply_one(&mut tx, vault, c, &mut out).await?;
    }
    tx.commit().await?;
    Ok(out)
}

async fn apply_one(
    tx: &mut sqlx::PgConnection,
    vault: &SecretBox,
    change: &Change,
    out: &mut Applied,
) -> Result<(), WorkspaceError> {
    match change {
        Change::CreateApp { app: a, server_id } => {
            let id = Uuid::new_v4();
            let sealed = apps::seal_env(vault, id, &[]).map_err(|_| WorkspaceError::Stored)?;
            if !insert_app(tx, id, *server_id, a, &sealed).await? {
                out.skipped += 1;
                return Ok(());
            }
            out.created.push(a.name.clone());
            if let Some(h) = &a.health {
                save_health(tx, id, h).await?;
            }
            for host in &a.domains {
                if insert_domain(tx, id, host).await? {
                    out.domains_added += 1;
                } else {
                    out.skipped += 1;
                }
            }
        }
        Change::SetHealth {
            app_id,
            from,
            health,
            ..
        } => {
            if set_health_if_unchanged(tx, *app_id, from, health).await? {
                out.health_set += 1;
            } else {
                out.skipped += 1;
            }
        }
        Change::AddDomain { app_id, host, .. } => {
            if insert_domain(tx, *app_id, host).await? {
                out.domains_added += 1;
            } else {
                out.skipped += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse as parse_catalog};

    const GOOD: &str = r#"{
      "version": 1,
      "apps": [{
        "name": "web", "server": "prod", "image": "ghcr.io/acme/web", "port": 8080,
        "health": {"enabled": true, "path": "/healthz", "expect": "2xx", "timeout_secs": 60},
        "env": ["DATABASE_URL", "SESSION_KEY"],
        "domains": ["app.example.com"]
      }]
    }"#;

    fn first(text: &str) -> DesiredApp {
        let Ok(w) = parse(text) else {
            panic!("the file must read");
        };
        w.apps[0].clone()
    }

    fn keys(text: &str) -> Vec<&'static str> {
        match parse(text) {
            Ok(_) => Vec::new(),
            Err(v) => v.into_iter().map(|i| i.key).collect(),
        }
    }

    fn srv(names: &[&str]) -> Vec<PanelServer> {
        (1u128..)
            .zip(names)
            .map(|(i, n)| PanelServer {
                id: Uuid::from_u128(i),
                name: (*n).to_owned(),
            })
            .collect()
    }

    fn panel_of(a: &DesiredApp) -> PanelApp {
        PanelApp {
            id: Uuid::from_u128(100),
            slot: Some(a.name.clone()),
            name: a.name.clone(),
            server: a.server.clone(),
            image: a.image.clone(),
            port: a.port,
            health: a.health.clone().unwrap_or(HealthSettings {
                enabled: true,
                path: "/".into(),
                expect: Expect::Ok2xx3xx,
                timeout_secs: 60,
            }),
            domains: a.domains.clone(),
            env_names: a.env.clone(),
        }
    }

    #[test]
    fn a_good_file_reads_into_checked_values() {
        let a = first(GOOD);
        assert_eq!((a.name.as_str(), a.port), ("web", 8080));
        assert_eq!(a.domains, ["app.example.com"]);
        assert_eq!(a.health.map(|h| h.expect), Some(Expect::Ok2xx));
    }

    #[test]
    fn a_secret_value_cannot_enter_through_a_name_or_a_field() {
        let with_value = GOOD.replace("\"DATABASE_URL\"", "\"DATABASE_URL=postgres://u:p@h/db\"");
        assert_eq!(keys(&with_value), ["secrets.invalid.name"]);
        let with_field = GOOD.replace(
            "\"port\": 8080,",
            "\"port\": 8080, \"env_values\": {\"A\": \"b\"},",
        );
        assert_eq!(keys(&with_field), ["workspace.err.json"]);
        let digest = GOOD.replace("ghcr.io/acme/web\"", "ghcr.io/acme/web@sha256:aa\"");
        assert_eq!(keys(&digest), ["workspace.err.image"]);
    }

    #[test]
    fn every_problem_is_reported_with_its_place() {
        let bad = r#"{"version":1,"apps":[
          {"name":"Web","server":"","image":"x","port":0,"env":["a"],"domains":["not a host"]},
          {"name":"web","server":"s","image":"ghcr.io/a/b","port":80,
           "health":{"enabled":true,"path":"x","expect":"5xx","timeout_secs":0}}]}"#;
        let Err(v) = parse(bad) else {
            panic!("must be refused");
        };
        let at: Vec<&str> = v.iter().map(|i| i.at.as_str()).collect();
        for want in [
            "apps[0].name",
            "apps[0].server",
            "apps[0].port",
            "apps[0].env[0]",
            "apps[0].domains[0]",
            "apps[1].health.path",
            "apps[1].health.expect",
            "apps[1].health.timeout_secs",
        ] {
            assert!(at.contains(&want), "{want} in {at:?}");
        }
    }

    #[test]
    fn an_unknown_key_at_the_top_or_inside_an_app_or_its_health_is_rejected() {
        let top = GOOD.replacen("\"version\": 1,", "\"version\": 1, \"extra\": 1,", 1);
        let app = GOOD.replacen("\"port\": 8080,", "\"port\": 8080, \"extra\": 1,", 1);
        let health = GOOD.replacen("\"enabled\": true,", "\"enabled\": true, \"extra\": 1,", 1);
        for bad in [top, app, health] {
            assert_eq!(keys(&bad), ["workspace.err.json"], "{bad}");
        }
        assert!(parse(GOOD).is_ok());
    }

    #[test]
    fn the_shape_of_the_whole_file_is_checked_first() {
        assert_eq!(keys("not json"), ["workspace.err.json"]);
        assert_eq!(
            keys(r#"{"version":2,"apps":[]}"#),
            ["workspace.err.version"]
        );
        assert_eq!(
            keys(r#"{"version":1,"apps":[],"extra":1}"#),
            ["workspace.err.json"]
        );
        assert_eq!(keys(&" ".repeat(MAX_BYTES + 1)), ["workspace.err.too_big"]);
        let twice = GOOD.replace(
            "\"apps\": [{",
            "\"apps\": [{\"name\":\"web\",\"server\":\"p\",\"image\":\"ghcr.io/a/b\",\"port\":1},{",
        );
        assert_eq!(keys(&twice), ["workspace.err.duplicate_app"]);
    }

    #[test]
    fn a_missing_app_is_created_only_on_a_server_that_exists() {
        let file = Workspace {
            apps: vec![first(GOOD)],
        };
        let p = plan(&file, &srv(&["prod"]), &[]);
        assert!(
            matches!(p.changes.as_slice(), [Change::CreateApp { app: a, .. }] if a.name == "web")
        );
        let p = plan(&file, &srv(&["other"]), &[]);
        assert!(p.changes.is_empty());
        assert!(
            p.notes
                .iter()
                .any(|n| n.kind == NoteKind::UnknownServer && n.detail == "prod")
        );
    }

    #[test]
    fn a_plan_over_matching_state_has_no_changes_and_notes_what_it_will_not_touch() {
        let want = first(GOOD);
        let file = Workspace {
            apps: vec![want.clone()],
        };
        let mut have = panel_of(&want);
        assert_eq!(
            plan(&file, &srv(&["prod"]), &[have.clone()]),
            Plan::default()
        );

        have.image = "ghcr.io/acme/other".into();
        have.port = 9090;
        have.server = "elsewhere".into();
        have.env_names = vec!["SESSION_KEY".into(), "EXTRA".into()];
        have.domains = vec!["old.example.com".into()];
        let p = plan(&file, &srv(&["prod"]), &[have, panel_stray()]);
        let kinds: Vec<NoteKind> = p.notes.iter().map(|n| n.kind).collect();
        for k in [
            NoteKind::ImageDiffers,
            NoteKind::PortDiffers,
            NoteKind::ServerDiffers,
            NoteKind::EnvMissing,
            NoteKind::EnvExtra,
            NoteKind::DomainExtra,
            NoteKind::NotInFile,
        ] {
            assert!(kinds.contains(&k), "{k:?}");
        }
        // Only the missing domain is a change: nothing else is applied to an existing app.
        assert_eq!(
            p.changes,
            [Change::AddDomain {
                app: "web".into(),
                app_id: Uuid::from_u128(100),
                host: "app.example.com".into()
            }]
        );
    }

    fn panel_of_name(name: &str) -> PanelApp {
        let mut a = panel_of(&first(GOOD));
        a.name = name.into();
        a.slot = Some(name.into());
        a.domains = Vec::new();
        a
    }

    fn panel_stray() -> PanelApp {
        panel_of_name("stray")
    }

    #[test]
    fn different_health_settings_are_a_change_and_omitted_ones_are_left_alone() {
        let want = first(GOOD);
        let file = Workspace {
            apps: vec![want.clone()],
        };
        let mut have = panel_of(&want);
        have.health.timeout_secs = 5;
        let p = plan(&file, &srv(&["prod"]), &[have.clone()]);
        assert!(matches!(p.changes.as_slice(), [Change::SetHealth { app, .. }] if app == "web"));
        let mut no_health = want;
        no_health.health = None;
        let file = Workspace {
            apps: vec![no_health],
        };
        assert!(plan(&file, &srv(&["prod"]), &[have]).changes.is_empty());
    }

    #[test]
    fn the_digest_follows_the_changes_and_nothing_else() {
        let file = Workspace {
            apps: vec![first(GOOD)],
        };
        let a = plan(&file, &srv(&["prod"]), &[]);
        let b = plan(&file, &srv(&["prod", "x"]), &[]);
        assert_eq!(a.digest(), b.digest());
        assert_eq!(a.digest().len(), 64);
        assert_ne!(a.digest(), Plan::default().digest());
        let mut c = file.clone();
        c.apps[0].port = 9000;
        assert_ne!(plan(&c, &srv(&["prod"]), &[]).digest(), a.digest());
    }

    #[test]
    fn a_hostname_owned_by_another_app_is_reported_and_not_planned() {
        let want = first(GOOD);
        let file = Workspace {
            apps: vec![want.clone()],
        };
        let mut owner = panel_of_name("other");
        owner.domains = want.domains.clone();
        // The app exists: no domain change, one note.
        let have = PanelApp {
            domains: Vec::new(),
            ..panel_of(&want)
        };
        let p = plan(&file, &srv(&["prod"]), &[have, owner.clone()]);
        assert!(p.changes.is_empty(), "{:?}", p.changes);
        assert!(p.notes.iter().any(|n| n.kind == NoteKind::DomainTaken));
        // The app is new: it is created without that domain.
        let p = plan(&file, &srv(&["prod"]), &[owner]);
        assert!(
            matches!(p.changes.as_slice(), [Change::CreateApp { app: a, .. }] if a.domains.is_empty())
        );
        assert!(p.notes.iter().any(|n| n.kind == NoteKind::DomainTaken));
    }

    #[test]
    fn the_digest_covers_the_health_of_a_new_app_and_the_stored_health_it_replaces() {
        let file = Workspace {
            apps: vec![first(GOOD)],
        };
        let before = plan(&file, &srv(&["prod"]), &[]).digest();
        let mut off = file.clone();
        if let Some(h) = off.apps[0].health.as_mut() {
            h.enabled = false;
        }
        assert_ne!(plan(&off, &srv(&["prod"]), &[]).digest(), before);

        let want = first(GOOD);
        let mut have = panel_of(&want);
        have.health.timeout_secs = 5;
        let one = plan(&file, &srv(&["prod"]), &[have.clone()]).digest();
        have.health.timeout_secs = 6;
        assert_ne!(plan(&file, &srv(&["prod"]), &[have]).digest(), one);
    }

    #[test]
    fn a_component_held_by_another_app_is_reported_and_not_planned() {
        let file = Workspace {
            apps: vec![first(GOOD)],
        };
        let mut holder = panel_of_name("web-prod");
        holder.slot = Some("web".into());
        let p = plan(&file, &srv(&["prod"]), &[holder]);
        assert!(p.changes.is_empty(), "{:?}", p.changes);
        assert!(
            p.notes
                .iter()
                .any(|n| n.kind == NoteKind::ComponentTaken && n.detail == "web-prod")
        );
        // An app in another environment holds no slot of the default one.
        let mut other = panel_of_name("web-staging");
        other.slot = None;
        assert_eq!(plan(&file, &srv(&["prod"]), &[other]).changes.len(), 1);
    }

    #[test]
    fn a_replaced_app_or_server_changes_the_fingerprint() {
        let file = Workspace {
            apps: vec![first(GOOD)],
        };
        let one = plan(&file, &srv(&["prod"]), &[]).digest();
        let mut moved = srv(&["prod"]);
        moved[0].id = Uuid::from_u128(77);
        assert_ne!(plan(&file, &moved, &[]).digest(), one);

        let mut have = panel_of(&first(GOOD));
        have.domains = Vec::new();
        let one = plan(&file, &srv(&["prod"]), &[have.clone()]).digest();
        have.id = Uuid::from_u128(101);
        assert_ne!(plan(&file, &srv(&["prod"]), &[have]).digest(), one);
    }

    #[test]
    fn a_server_name_follows_the_registration_rule_in_characters() {
        let named = |n: &str| GOOD.replace("\"prod\"", &format!("{n:?}"));
        assert!(parse(&named(&"é".repeat(100))).is_ok());
        assert_eq!(keys(&named(&"é".repeat(101))), ["workspace.err.server"]);
        assert_eq!(keys(&named("   ")), ["workspace.err.server"]);
        assert_eq!(keys(&named("a\tb")), ["workspace.err.server"]);
    }

    #[test]
    fn parsing_never_panics_on_odd_input() {
        for text in [
            "",
            "{",
            "[]",
            "null",
            "\u{0}",
            &"[".repeat(5000),
            "{\"version\":1,\"apps\":[{}]}",
        ] {
            let _ = parse(text);
        }
    }

    #[test]
    fn every_workspace_key_is_translated() {
        let (ar, en) = (
            parse_catalog(AR_JSON).unwrap(),
            parse_catalog(EN_JSON).unwrap(),
        );
        let notes = [
            NoteKind::UnknownServer,
            NoteKind::ServerDiffers,
            NoteKind::ImageDiffers,
            NoteKind::PortDiffers,
            NoteKind::EnvMissing,
            NoteKind::EnvExtra,
            NoteKind::DomainExtra,
            NoteKind::DomainTaken,
            NoteKind::ComponentTaken,
            NoteKind::NotInFile,
        ]
        .map(NoteKind::label_key);
        for k in ERROR_KEYS.iter().copied().chain(notes) {
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
    }
}
