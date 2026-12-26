//! Decisions of the page that need no request, database or server.

use super::*;

/// One command of the build plan: empty keeps the detected one, otherwise one printable line.
pub(super) fn plan_command(c: &str) -> Result<String, &'static str> {
    match c.trim() {
        "" => Ok(String::new()),
        c => validate_command(c, "builds.invalid.plan"),
    }
}

/// Validated settings. `has_config` says whether a first save, which needs a secret.
pub(super) fn validate(
    f: &SettingsForm,
    has_config: bool,
    builders: &[Uuid],
) -> Result<Valid, &'static str> {
    let builder = Uuid::parse_str(f.builder.trim())
        .ok()
        .filter(|b| builders.contains(b))
        .ok_or("builds.invalid.builder")?;
    let secret = f.hook_secret.trim();
    let hook_secret = if secret.is_empty() {
        if has_config {
            None
        } else {
            return Err("builds.invalid.secret");
        }
    } else {
        validate_hook_secret(secret)?;
        Some(secret.to_owned())
    };
    let key = if f.deploy_key.trim().is_empty() {
        if f.clear_key.is_some() {
            Key::Clear
        } else {
            Key::Keep
        }
    } else {
        Key::Set(normalize_deploy_key(&f.deploy_key)?)
    };
    let migration = match f.migration.trim() {
        "" => None,
        m => Some(validate_command(m, "builds.invalid.migration")?),
    };
    let db_image = match f.db_image.trim() {
        "" => DEFAULT_DB_IMAGE.to_owned(),
        i => parse_db_image(i)?,
    };
    Ok(Valid {
        repo: RepoUrl::parse(f.repo.trim())?,
        branch: Branch::parse(f.branch.trim())?,
        builder,
        hook_secret,
        key,
        checks: parse_checks(&f.checks)?,
        timeout: parse_timeout(&f.timeout)?,
        migration,
        db_image,
        auto_deploy: f.auto_deploy.is_some(),
        context_dir: parse_repo_path(&f.context_dir)?,
        dockerfile: parse_repo_path(&f.dockerfile)?,
        submodules: f.submodules.is_some(),
        plan_install: plan_command(&f.plan_install)?,
        plan_build: plan_command(&f.plan_build)?,
        plan_start: plan_command(&f.plan_start)?,
    })
}

/// The plan stored for the app, when the last look found one to build from source.
pub(super) fn source_plan_of(c: &BuildConfig) -> Option<SourcePlan> {
    serde_json::from_value(c.detected_plan.clone()?).ok()
}
