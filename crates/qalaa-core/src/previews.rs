//! Preview deployments for pull requests. Everything a webhook body says is untrusted, so
//! the payload is read into plain values here (a positive number, a 40-hex commit, a
//! checked branch) before anything else looks at it. The rules that decide whether a
//! preview may exist (off, fork, limit) and which secrets it gets are plain functions with
//! tests. The preview itself is an ordinary app row of its own; see `docs/previews.md`.

use serde::Deserialize;
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::apps::env::validate_name;
use crate::build::{Branch, CommitSha};
use crate::deploy::AppName;
use crate::hook::GitHost;
use crate::limits::{MAX_HOOK_BODY, within_size};
use crate::proxy::config::Hostname;

/// Every i18n key a validator in this module can return. A test elsewhere checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "previews.invalid.base",
    "previews.invalid.max",
    "previews.invalid.secrets",
];

pub const DEFAULT_MAX: u32 = 3;
/// The most previews one app may be set to keep at once.
pub const HARD_CAP: u32 = 10;
/// Pull request numbers above this are refused: the number is part of an app name (40
/// characters at most) and of a host name.
pub const MAX_PR: u32 = 999_999;
const MAX_SECRET_NAMES: usize = 50;

// ---- settings --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewConfig {
    pub enabled: bool,
    pub base_domain: String,
    pub max_previews: u32,
    pub allow_forks: bool,
    /// The names of the app's secrets a preview receives. Empty: none.
    pub secret_names: Vec<String>,
}

impl Default for PreviewConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_domain: String::new(),
            max_previews: DEFAULT_MAX,
            allow_forks: false,
            secret_names: Vec::new(),
        }
    }
}

/// `pr-<n>.<base>` as a host name the proxy may serve.
pub fn preview_host(base: &str, number: u32) -> Result<Hostname, &'static str> {
    Hostname::parse(&format!("pr-{number}.{base}")).map_err(|_| "previews.invalid.base")
}

/// The app name of a preview, `<app>-pr-<n>`. `None` when it would pass 40 characters.
pub fn preview_name(app: &str, number: u32) -> Option<AppName> {
    AppName::parse(&format!("{app}-pr-{number}")).ok()
}

/// Reads the settings form. `secrets` is names separated by spaces, commas or lines.
pub fn parse_settings(
    enabled: bool,
    base: &str,
    max: &str,
    allow_forks: bool,
    secrets: &str,
) -> Result<PreviewConfig, &'static str> {
    let base = base.trim().to_ascii_lowercase();
    if enabled || !base.is_empty() {
        preview_host(&base, 1)?;
    }
    let max = match max.trim() {
        "" => DEFAULT_MAX,
        m => m
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=HARD_CAP).contains(n))
            .ok_or("previews.invalid.max")?,
    };
    let mut names: Vec<String> = Vec::new();
    for n in secrets.split(|c: char| c.is_whitespace() || c == ',') {
        if n.is_empty() {
            continue;
        }
        validate_name(n)?;
        if !names.iter().any(|x| x == n) {
            names.push(n.to_owned());
        }
    }
    if names.len() > MAX_SECRET_NAMES {
        return Err("previews.invalid.secrets");
    }
    Ok(PreviewConfig {
        enabled,
        base_domain: base,
        max_previews: max,
        allow_forks,
        secret_names: names,
    })
}

/// The env a preview gets: only the parent's secrets whose names are on the allow-list, in
/// the parent's order. A name the parent does not have is simply absent. Nothing else is
/// ever copied, so production secrets stay out unless a person named them.
pub fn select_secrets(env: &[(String, String)], allow: &[String]) -> Vec<(String, String)> {
    env.iter()
        .filter(|(k, _)| allow.iter().any(|a| a == k))
        .cloned()
        .collect()
}

// ---- rules -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Disabled,
    Fork,
    Limit,
}

impl Refusal {
    /// The word the audit row carries.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Disabled => "disabled",
            Refusal::Fork => "fork",
            Refusal::Limit => "limit",
        }
    }
}

/// Whether a preview may be created or redeployed. `existing` is a preview that already
/// runs for this pull request (it is not counted twice); `running` is how many the app has.
/// Nothing is ever evicted to make room.
pub fn decide(
    cfg: &PreviewConfig,
    fork: bool,
    existing: bool,
    running: i64,
) -> Result<(), Refusal> {
    if !cfg.enabled {
        return Err(Refusal::Disabled);
    }
    if fork && !cfg.allow_forks {
        return Err(Refusal::Fork);
    }
    if !existing && running >= i64::from(cfg.max_previews) {
        return Err(Refusal::Limit);
    }
    Ok(())
}

// ---- webhook payloads ------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrAction {
    /// Opened or reopened.
    Open,
    /// New commits were pushed.
    Update,
    /// Closed or merged.
    Close,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PrHead {
    pub sha: CommitSha,
    pub branch: Branch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PrEvent {
    pub number: u32,
    pub action: PrAction,
    /// The commit and branch to build. Read only for `Open` and `Update`.
    pub head: Option<PrHead>,
    /// The head lives in another repository than the target (or this cannot be told).
    pub fork: bool,
}

/// The body is not a pull request event this panel can read.
#[derive(Debug, PartialEq, Eq)]
pub struct BadPayload;

fn number_of(n: Option<u64>) -> Result<u32, BadPayload> {
    n.and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_PR).contains(n))
        .ok_or(BadPayload)
}

fn head_of(sha: Option<&str>, branch: Option<&str>) -> Result<PrHead, BadPayload> {
    let sha = sha
        .filter(|s| s.len() == 40)
        .and_then(CommitSha::parse)
        .ok_or(BadPayload)?;
    let branch = branch
        .and_then(|b| Branch::parse(b).ok())
        .ok_or(BadPayload)?;
    Ok(PrHead { sha, branch })
}

/// `Ok(None)`: a valid event whose action needs no preview change (labels, reviews, ...).
pub fn parse_event(host: GitHost, body: &[u8]) -> Result<Option<PrEvent>, BadPayload> {
    let body = within_size(body, MAX_HOOK_BODY).ok_or(BadPayload)?;
    match host {
        GitHost::GitHub | GitHost::Gitea => from_github(body),
        GitHost::GitLab => from_gitlab(body),
    }
}

#[derive(Deserialize)]
struct Repo {
    full_name: Option<String>,
}

#[derive(Deserialize)]
struct Side {
    sha: Option<String>,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    repo: Option<Repo>,
}

#[derive(Deserialize)]
struct Pull {
    head: Option<Side>,
    base: Option<Side>,
}

#[derive(Deserialize)]
struct GithubBody {
    action: Option<String>,
    number: Option<u64>,
    pull_request: Option<Pull>,
}

/// GitHub, Gitea and Forgejo share this shape (Gitea says `synchronized`).
fn from_github(body: &[u8]) -> Result<Option<PrEvent>, BadPayload> {
    let b: GithubBody = serde_json::from_slice(body).map_err(|_| BadPayload)?;
    let action = match b.action.as_deref() {
        Some("opened" | "reopened") => PrAction::Open,
        Some("synchronize" | "synchronized") => PrAction::Update,
        Some("closed") => PrAction::Close,
        _ => return Ok(None),
    };
    let number = number_of(b.number)?;
    let pull = b.pull_request.ok_or(BadPayload)?;
    let (head, base) = (pull.head.ok_or(BadPayload)?, pull.base.ok_or(BadPayload)?);
    let name = |s: &Side| s.repo.as_ref().and_then(|r| r.full_name.clone());
    let fork = match (name(&head), name(&base)) {
        (Some(h), Some(t)) => !h.eq_ignore_ascii_case(&t),
        _ => true,
    };
    let head = match action {
        PrAction::Close => None,
        _ => Some(head_of(head.sha.as_deref(), head.git_ref.as_deref())?),
    };
    Ok(Some(PrEvent {
        number,
        action,
        head,
        fork,
    }))
}

#[derive(Deserialize)]
struct GitlabCommit {
    id: Option<String>,
}

#[derive(Deserialize)]
struct GitlabAttrs {
    iid: Option<u64>,
    action: Option<String>,
    source_branch: Option<String>,
    last_commit: Option<GitlabCommit>,
    source_project_id: Option<u64>,
    target_project_id: Option<u64>,
    /// Present only when commits were pushed to the merge request.
    oldrev: Option<String>,
}

#[derive(Deserialize)]
struct GitlabBody {
    object_kind: Option<String>,
    object_attributes: Option<GitlabAttrs>,
}

fn from_gitlab(body: &[u8]) -> Result<Option<PrEvent>, BadPayload> {
    let b: GitlabBody = serde_json::from_slice(body).map_err(|_| BadPayload)?;
    if b.object_kind.as_deref() != Some("merge_request") {
        return Ok(None);
    }
    let a = b.object_attributes.ok_or(BadPayload)?;
    let action = match (a.action.as_deref(), a.oldrev.is_some()) {
        (Some("open" | "reopen"), _) => PrAction::Open,
        (Some("update"), true) => PrAction::Update,
        (Some("close" | "merge"), _) => PrAction::Close,
        _ => return Ok(None),
    };
    let number = number_of(a.iid)?;
    let fork = match (a.source_project_id, a.target_project_id) {
        (Some(s), Some(t)) => s != t,
        _ => true,
    };
    let head = match action {
        PrAction::Close => None,
        _ => Some(head_of(
            a.last_commit.as_ref().and_then(|c| c.id.as_deref()),
            a.source_branch.as_deref(),
        )?),
    };
    Ok(Some(PrEvent {
        number,
        action,
        head,
        fork,
    }))
}

/// The ref the git host keeps for the head of pull request `number` in the target
/// repository. A fork's commits are fetched from there, never from the fork itself.
pub fn pull_ref(host: GitHost, number: u32) -> String {
    match host {
        GitHost::GitHub | GitHost::Gitea => format!("refs/pull/{number}/head"),
        GitHost::GitLab => format!("refs/merge-requests/{number}/head"),
    }
}

// ---- storage ---------------------------------------------------------------

fn config_of(r: &PgRow) -> Result<PreviewConfig, sqlx::Error> {
    let max: i32 = r.try_get("max_previews")?;
    let names: serde_json::Value = r.try_get("secret_names")?;
    Ok(PreviewConfig {
        enabled: r.try_get("enabled")?,
        base_domain: r.try_get("base_domain")?,
        max_previews: u32::try_from(max).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        allow_forks: r.try_get("allow_forks")?,
        secret_names: serde_json::from_value(names)
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
    })
}

const CONFIG_COLS: &str = "enabled, base_domain, max_previews, allow_forks, secret_names";

/// The settings of an app. `None` when it was never saved (previews are off).
pub async fn get_config(pool: &PgPool, app: Uuid) -> Result<Option<PreviewConfig>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CONFIG_COLS} FROM app_preview_config WHERE app_id = $1"
    )))
    .bind(app)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(config_of)
    .transpose()
}

/// False when the app does not exist.
pub async fn save_config(pool: &PgPool, app: Uuid, c: &PreviewConfig) -> Result<bool, sqlx::Error> {
    let names =
        serde_json::to_value(&c.secret_names).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let done = sqlx::query(
        "INSERT INTO app_preview_config (app_id, enabled, base_domain, max_previews, allow_forks, secret_names)
         SELECT a.id, $2, $3, $4, $5, $6 FROM apps a WHERE a.id = $1
         ON CONFLICT (app_id) DO UPDATE SET
             enabled = EXCLUDED.enabled, base_domain = EXCLUDED.base_domain,
             max_previews = EXCLUDED.max_previews, allow_forks = EXCLUDED.allow_forks,
             secret_names = EXCLUDED.secret_names, updated_at = now()",
    )
    .bind(app)
    .bind(c.enabled)
    .bind(&c.base_domain)
    .bind(i32::try_from(c.max_previews).unwrap_or(1))
    .bind(c.allow_forks)
    .bind(names)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

#[derive(Debug, Clone)]
pub struct PreviewRow {
    pub preview_app_id: Uuid,
    pub pr_number: u32,
    pub head_sha: String,
    pub head_branch: String,
    pub host: String,
    pub updated: String,
    /// The pull request closed and the removal is not finished.
    pub closing: bool,
}

fn row_of(r: &PgRow) -> Result<PreviewRow, sqlx::Error> {
    let n: i32 = r.try_get("pr_number")?;
    Ok(PreviewRow {
        preview_app_id: r.try_get("preview_app_id")?,
        pr_number: u32::try_from(n).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        head_sha: r.try_get("head_sha")?,
        head_branch: r.try_get("head_branch")?,
        host: r.try_get("host")?,
        updated: r.try_get("updated")?,
        closing: r.try_get("closing")?,
    })
}

const ROW_COLS: &str = "preview_app_id, pr_number, head_sha, head_branch, host, closing, \
     to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS updated";

pub async fn list(pool: &PgPool, parent: Uuid) -> Result<Vec<PreviewRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ROW_COLS} FROM app_previews WHERE parent_app_id = $1 ORDER BY pr_number"
    )))
    .bind(parent)
    .fetch_all(pool)
    .await?
    .iter()
    .map(row_of)
    .collect()
}

pub async fn get_by_pr(
    pool: &PgPool,
    parent: Uuid,
    number: u32,
) -> Result<Option<PreviewRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ROW_COLS} FROM app_previews WHERE parent_app_id = $1 AND pr_number = $2"
    )))
    .bind(parent)
    .bind(i32::try_from(number).unwrap_or(0))
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(row_of)
    .transpose()
}

/// True when the app is a preview of another app (it has no webhook of its own).
/// Records that the preview must go, so a removal that cannot finish now is retried.
pub async fn mark_closing(pool: &PgPool, preview_app: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_previews SET closing = true WHERE preview_app_id = $1")
        .bind(preview_app)
        .execute(pool)
        .await?;
    Ok(())
}

/// The previews still to be removed, each with its parent app.
pub async fn list_closing(pool: &PgPool) -> Result<Vec<(Uuid, PreviewRow)>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT parent_app_id, {ROW_COLS} FROM app_previews WHERE closing ORDER BY created_at"
    )))
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| Ok((r.try_get("parent_app_id")?, row_of(r)?)))
    .collect()
}

pub async fn is_preview(pool: &PgPool, app: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_previews WHERE preview_app_id = $1)")
        .bind(app)
        .fetch_one(pool)
        .await
}

pub struct NewPreview<'a> {
    /// The id of the preview's own app row.
    pub app_id: Uuid,
    pub domain_id: Uuid,
    pub parent: Uuid,
    pub name: &'a str,
    pub number: u32,
    pub host: &'a str,
    pub sha: &'a str,
    pub branch: &'a str,
    /// What the build fetches (`pull_ref`), stored as the preview's branch.
    pub fetch_ref: &'a str,
    pub fork: bool,
    /// The preview's env, sealed with the new app id.
    pub env_enc: &'a [u8],
    /// The parent's deploy key, sealed again with the new app id.
    pub deploy_key_enc: Option<&'a [u8]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Created {
    Done,
    Refused(Refusal),
    /// The app name or the host already belongs to something else.
    Taken,
    /// The parent has no build settings.
    NoBuildSettings,
    /// The parent is being deleted.
    Deleting,
}

/// Creates the preview app, its build settings (a copy of the parent's, fetching the pull
/// request head, deploying when built), its domain and the link row. The settings row is
/// locked first, so two pull requests opened together cannot both take the last slot.
pub async fn create(pool: &PgPool, n: &NewPreview<'_>) -> Result<Created, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Never waits: a parent being deleted holds the other side (volumes_store).
    let free: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1::text, 0))",
    )
    .bind(n.parent)
    .fetch_one(&mut *tx)
    .await?;
    if !free {
        return Ok(Created::Deleting);
    }
    let Some(row) = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {CONFIG_COLS} FROM app_preview_config WHERE app_id = $1 FOR UPDATE"
    )))
    .bind(n.parent)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(Created::Refused(Refusal::Disabled));
    };
    let cfg = config_of(&row)?;
    let running: i64 =
        sqlx::query_scalar("SELECT count(*) FROM app_previews WHERE parent_app_id = $1")
            .bind(n.parent)
            .fetch_one(&mut *tx)
            .await?;
    if let Err(r) = decide(&cfg, n.fork, false, running) {
        return Ok(Created::Refused(r));
    }
    let taken = |e: &sqlx::Error| {
        e.as_database_error()
            .is_some_and(|d| d.is_unique_violation())
    };
    // The health check and the limits are the parent's; the digest is a placeholder until
    // the first build deploys the real one.
    let app = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, health_path,
             env_enc, health_enabled, health_expect, health_timeout_secs, memory_limit, cpu_limit)
         SELECT $1, $2, server_id, image_repo, pinned_digest, internal_port, health_path,
             $3, health_enabled, health_expect, health_timeout_secs, memory_limit, cpu_limit
         FROM apps WHERE id = $4",
    )
    .bind(n.app_id)
    .bind(n.name)
    .bind(n.env_enc)
    .bind(n.parent)
    .execute(&mut *tx)
    .await;
    match app {
        Ok(d) if d.rows_affected() == 1 => {}
        Ok(_) => return Ok(Created::NoBuildSettings),
        Err(e) if taken(&e) => return Ok(Created::Taken),
        Err(e) => return Err(e),
    }
    let build = sqlx::query(
        "INSERT INTO app_build_config (app_id, repo_url, branch, builder_server_id, hook_secret_enc,
             deploy_key_enc, checks, check_timeout_secs, migration_cmd, migration_db_image,
             auto_deploy, context_dir, dockerfile_path, fetch_submodules, plan_install,
             plan_build, plan_start)
         SELECT $1, repo_url, $2, builder_server_id, ''::bytea, $3, checks, check_timeout_secs,
             migration_cmd, migration_db_image, true, context_dir, dockerfile_path,
             fetch_submodules, plan_install, plan_build, plan_start
         FROM app_build_config WHERE app_id = $4",
    )
    .bind(n.app_id)
    .bind(n.fetch_ref)
    .bind(n.deploy_key_enc)
    .bind(n.parent)
    .execute(&mut *tx)
    .await?;
    if build.rows_affected() != 1 {
        return Ok(Created::NoBuildSettings);
    }
    let domain = sqlx::query(
        "INSERT INTO domains (id, app_id, hostname) VALUES ($1, $2, $3)
         ON CONFLICT (hostname) DO NOTHING",
    )
    .bind(n.domain_id)
    .bind(n.app_id)
    .bind(n.host)
    .execute(&mut *tx)
    .await?;
    if domain.rows_affected() != 1 {
        return Ok(Created::Taken);
    }
    sqlx::query(
        "INSERT INTO app_previews (preview_app_id, parent_app_id, pr_number, head_sha, head_branch, host)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(n.app_id)
    .bind(n.parent)
    .bind(i32::try_from(n.number).unwrap_or(0))
    .bind(n.sha)
    .bind(n.branch)
    .bind(n.host)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Created::Done)
}

/// A new commit on an existing preview: records it and refreshes the env from the
/// allow-list as it is now. False when the preview is gone.
pub async fn refresh(
    pool: &PgPool,
    preview_app: Uuid,
    sha: &str,
    branch: &str,
    env_enc: &[u8],
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let done = sqlx::query(
        "UPDATE app_previews SET head_sha = $2, head_branch = $3, updated_at = now(),
             closing = false
         WHERE preview_app_id = $1",
    )
    .bind(preview_app)
    .bind(sha)
    .bind(branch)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Ok(false);
    }
    sqlx::query("UPDATE apps SET env_enc = $2 WHERE id = $1")
        .bind(preview_app)
        .bind(env_enc)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_key_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn github(action: &str, head_repo: &str, extra: &str) -> Vec<u8> {
        format!(
            r#"{{"action":"{action}","number":12,"pull_request":{{"number":12,
            "head":{{"sha":"{SHA}","ref":"feature/login","repo":{{"full_name":"{head_repo}"}}}},
            "base":{{"sha":"{SHA}","ref":"main","repo":{{"full_name":"acme/web"}}}}}}{extra}}}"#
        )
        .into_bytes()
    }

    fn ev(host: GitHost, body: &[u8]) -> PrEvent {
        parse_event(host, body).unwrap().unwrap()
    }

    #[test]
    fn a_body_over_the_size_limit_is_refused() {
        let mut body = github("opened", "acme/web", "");
        body.resize(MAX_HOOK_BODY, b' ');
        assert!(matches!(parse_event(GitHost::GitHub, &body), Ok(Some(_))));
        body.push(b' ');
        for host in [GitHost::GitHub, GitHost::Gitea, GitHost::GitLab] {
            assert_eq!(parse_event(host, &body), Err(BadPayload));
        }
    }

    #[test]
    fn github_and_gitea_open_update_close() {
        let e = ev(GitHost::GitHub, &github("opened", "acme/web", ""));
        assert_eq!((e.number, e.action, e.fork), (12, PrAction::Open, false));
        let h = e.head.unwrap();
        assert_eq!(h.sha.as_str(), SHA);
        assert_eq!(h.branch.as_str(), "feature/login");
        assert_eq!(
            ev(GitHost::GitHub, &github("reopened", "acme/web", "")).action,
            PrAction::Open
        );
        assert_eq!(
            ev(GitHost::GitHub, &github("synchronize", "acme/web", "")).action,
            PrAction::Update
        );
        assert_eq!(
            ev(GitHost::Gitea, &github("synchronized", "acme/web", "")).action,
            PrAction::Update
        );
        let c = ev(GitHost::Gitea, &github("closed", "acme/web", ""));
        assert_eq!(c.action, PrAction::Close);
        assert!(c.head.is_none());
        for other in ["labeled", "edited", "assigned", "review_requested"] {
            assert_eq!(
                parse_event(GitHost::GitHub, &github(other, "acme/web", "")),
                Ok(None)
            );
        }
    }

    #[test]
    fn a_head_in_another_repository_is_a_fork() {
        assert!(ev(GitHost::GitHub, &github("opened", "mallory/web", "")).fork);
        // The comparison ignores case; a missing head repository counts as a fork.
        assert!(!ev(GitHost::GitHub, &github("opened", "ACME/Web", "")).fork);
        let gone = String::from_utf8(github("opened", "x/y", ""))
            .unwrap()
            .replace(r#""repo":{"full_name":"x/y"}"#, r#""repo":null"#);
        assert!(ev(GitHost::GitHub, gone.as_bytes()).fork);
    }

    #[test]
    fn the_payload_is_checked_not_trusted() {
        let bad = |body: String| parse_event(GitHost::GitHub, body.as_bytes());
        let ok = String::from_utf8(github("opened", "acme/web", "")).unwrap();
        for n in ["0", "-3", "1000000", "1.5", "\"12\"", "99999999999"] {
            assert_eq!(
                bad(ok.replacen(r#""number":12,"pull"#, &format!(r#""number":{n},"pull"#), 1)),
                Err(BadPayload),
                "{n}"
            );
        }
        for sha in ["abc", &"A".repeat(40), &"g".repeat(40), &"a".repeat(41)] {
            assert_eq!(bad(ok.replace(SHA, sha)), Err(BadPayload), "{sha}");
        }
        for branch in ["-x", "a b", "a;b", "a..b", "$(id)", ""] {
            assert_eq!(
                bad(ok.replace("feature/login", branch)),
                Err(BadPayload),
                "{branch:?}"
            );
        }
        assert_eq!(parse_event(GitHost::GitHub, b"[]"), Err(BadPayload));
        assert_eq!(parse_event(GitHost::GitHub, b"nope"), Err(BadPayload));
        // A close never reads the head, so a hostile one cannot stop a removal.
        let close = ok.replace("opened", "closed").replace(SHA, "zz");
        assert_eq!(bad(close).unwrap().unwrap().action, PrAction::Close);
    }

    fn gitlab(action: &str, extra: &str, target: u64) -> Vec<u8> {
        format!(
            r#"{{"object_kind":"merge_request","object_attributes":{{"iid":7,"action":"{action}",
            "source_branch":"fix-1","source_project_id":5,"target_project_id":{target},
            "last_commit":{{"id":"{SHA}"}}{extra}}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn gitlab_merge_requests() {
        let o = ev(GitHost::GitLab, &gitlab("open", "", 5));
        assert_eq!((o.number, o.action, o.fork), (7, PrAction::Open, false));
        assert!(ev(GitHost::GitLab, &gitlab("open", "", 9)).fork);
        let u = gitlab("update", r#","oldrev":"abc""#, 5);
        assert_eq!(ev(GitHost::GitLab, &u).action, PrAction::Update);
        // An update without new commits (a title edit) changes nothing.
        assert_eq!(
            parse_event(GitHost::GitLab, &gitlab("update", "", 5)),
            Ok(None)
        );
        assert_eq!(
            ev(GitHost::GitLab, &gitlab("merge", "", 5)).action,
            PrAction::Close
        );
        assert_eq!(
            ev(GitHost::GitLab, &gitlab("close", "", 5)).action,
            PrAction::Close
        );
        assert_eq!(
            parse_event(GitHost::GitLab, &gitlab("approved", "", 5)),
            Ok(None)
        );
        let issue = br#"{"object_kind":"issue"}"#;
        assert_eq!(parse_event(GitHost::GitLab, issue), Ok(None));
    }

    #[test]
    fn fetch_refs_per_host() {
        assert_eq!(pull_ref(GitHost::GitHub, 12), "refs/pull/12/head");
        assert_eq!(pull_ref(GitHost::Gitea, 12), "refs/pull/12/head");
        assert_eq!(pull_ref(GitHost::GitLab, 7), "refs/merge-requests/7/head");
        assert!(Branch::parse(&pull_ref(GitHost::GitLab, 7)).is_ok());
    }

    fn on() -> PreviewConfig {
        PreviewConfig {
            enabled: true,
            base_domain: "app.example.com".into(),
            ..PreviewConfig::default()
        }
    }

    #[test]
    fn off_forks_and_the_limit_refuse_and_nothing_is_evicted() {
        assert_eq!(
            decide(&PreviewConfig::default(), false, false, 0),
            Err(Refusal::Disabled)
        );
        assert_eq!(decide(&on(), true, false, 0), Err(Refusal::Fork));
        let forks = PreviewConfig {
            allow_forks: true,
            ..on()
        };
        assert_eq!(decide(&forks, true, false, 0), Ok(()));
        assert_eq!(decide(&on(), false, false, 2), Ok(()));
        assert_eq!(decide(&on(), false, false, 3), Err(Refusal::Limit));
        // A pull request that already has its preview may redeploy at the limit.
        assert_eq!(decide(&on(), false, true, 3), Ok(()));
        assert_eq!(Refusal::Limit.code(), "limit");
    }

    #[test]
    fn a_preview_gets_only_the_secrets_named() {
        let env: Vec<(String, String)> = [("DB_URL", "prod"), ("API_KEY", "k"), ("DEBUG", "1")]
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        assert!(select_secrets(&env, &[]).is_empty());
        let allow = vec![
            "DEBUG".to_owned(),
            "MISSING".to_owned(),
            "API_KEY".to_owned(),
        ];
        let got = select_secrets(&env, &allow);
        let names: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["API_KEY", "DEBUG"]);
    }

    #[test]
    fn settings_are_validated() {
        let c =
            parse_settings(true, " App.Example.com ", "", false, "A_KEY, B_KEY\nA_KEY").unwrap();
        assert_eq!(c.base_domain, "app.example.com");
        assert_eq!(c.max_previews, 3);
        assert_eq!(c.secret_names, ["A_KEY", "B_KEY"]);
        assert!(!c.allow_forks);
        assert!(parse_settings(false, "", "", false, "").is_ok());
        for base in ["", "a b.com", "1.2.3.4", "-x.com"] {
            assert_eq!(
                parse_settings(true, base, "", false, ""),
                Err("previews.invalid.base"),
                "{base}"
            );
        }
        for max in ["0", "11", "x", "-1"] {
            assert_eq!(
                parse_settings(false, "", max, false, ""),
                Err("previews.invalid.max"),
                "{max}"
            );
        }
        assert!(parse_settings(false, "", "10", false, "").is_ok());
        assert_eq!(
            parse_settings(false, "", "", false, "lower"),
            Err("secrets.invalid.name")
        );
        let many: String = (0..51).map(|i| format!("K{i} ")).collect();
        assert_eq!(
            parse_settings(false, "", "", false, &many),
            Err("previews.invalid.secrets")
        );
    }

    #[test]
    fn names_and_hosts_follow_the_pull_request() {
        assert_eq!(preview_name("web", 12).unwrap().as_str(), "web-pr-12");
        assert!(preview_name(&"a".repeat(36), 12).is_none());
        assert_eq!(
            preview_host("app.example.com", 12).unwrap().as_str(),
            "pr-12.app.example.com"
        );
    }
}
