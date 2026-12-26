//! Decisions of the page that need no request, database or server.

use super::*;

/// What a failed `docker version` says about the server. A `Command` error means the login
/// worked and the command did not.
pub(super) fn failure_status(e: &RuntimeError) -> Status {
    match e {
        RuntimeError::HostKey(_) => Status::HostKeyRefused,
        RuntimeError::Connection(m) if m.starts_with(qalaa_ssh::KEY_NEEDS_PASSPHRASE) => {
            Status::KeyNeedsPassphrase
        }
        RuntimeError::Connection(m) if m.starts_with(qalaa_ssh::KEY_WRONG_PASSPHRASE) => {
            Status::KeyWrongPassphrase
        }
        RuntimeError::Connection(m) if m == qalaa_ssh::AUTH_REJECTED => Status::KeyRejected,
        RuntimeError::Command(m) if m == "timed out" => Status::Unreachable,
        RuntimeError::Command(m) if m.starts_with("exit status 127:") => Status::DockerMissing,
        RuntimeError::Command(m) if m.contains("permission denied") => Status::DockerDenied,
        RuntimeError::Command(_) => Status::DockerFailed,
        _ => Status::Unreachable,
    }
}

/// Validated input. The error is the i18n key to show.
pub fn validate(f: &NewServer) -> Result<ServerRecord, &'static str> {
    let name = f.name.trim();
    let host = f.host.trim();
    let user = f.user.trim();
    let key_path = f.key_path.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err("servers.invalid.name");
    }
    let host_ok = (1..=255).contains(&host.len())
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !host_ok {
        return Err("servers.invalid.host");
    }
    let port: u16 = f
        .port
        .trim()
        .parse()
        .ok()
        .filter(|p| *p >= 1)
        .ok_or("servers.invalid.port")?;
    let user_ok = (1..=64).contains(&user.len())
        && user
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && user
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if !user_ok {
        return Err("servers.invalid.user");
    }
    if key_path.is_empty() || key_path.len() > 512 || key_path.chars().any(char::is_control) {
        return Err("servers.invalid.key");
    }
    Ok(ServerRecord {
        id: Uuid::nil(),
        name: name.to_owned(),
        host: host.to_owned(),
        port,
        ssh_user: user.to_owned(),
        ssh_key_path: key_path.to_owned(),
        host_key_fingerprint: f.fingerprint.trim().to_owned(),
    })
}

/// The validated new target of an existing server. Name and key path stay as they are,
/// and the rules are the ones the add form uses.
pub(super) fn edit_record(
    old: &ServerRecord,
    f: &EditServer,
) -> Result<ServerRecord, &'static str> {
    let rec = validate(&NewServer {
        name: old.name.clone(),
        host: f.host.clone(),
        port: f.port.clone(),
        user: f.user.clone(),
        key_path: old.ssh_key_path.clone(),
        fingerprint: f.fingerprint.clone(),
        save_anyway: String::new(),
    })?;
    Ok(ServerRecord { id: old.id, ..rec })
}

/// A key may be pinned only if it is the very one the operator confirmed.
pub(super) fn pin_holds(now: Option<&str>, confirmed: &str) -> bool {
    confirmed.starts_with("SHA256:") && now == Some(confirmed)
}
