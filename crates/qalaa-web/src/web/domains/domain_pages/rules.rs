//! Decisions of the page that need no request, database or server.

use super::*;

/// Chooses which proxy serves the server's apps and applies the routes for it. Errors are
/// i18n keys.
pub(super) fn validate_mode(f: &ModeForm) -> Result<(ReverseProxy, String), &'static str> {
    let mode = ReverseProxy::parse(f.mode.trim()).ok_or("proxy.mode.invalid")?;
    let entry = f.entrypoint.trim();
    let entry = if entry.is_empty() {
        DEFAULT_ENTRYPOINT
    } else {
        entry
    };
    if !valid_entrypoint(entry) {
        return Err("proxy.mode.invalid_entrypoint");
    }
    Ok((mode, entry.to_owned()))
}

/// What to store, from the form. The password is hashed by the caller; here it is only
/// checked for presence, so this stays cheap and testable. Errors are i18n keys.
pub(super) fn validate_access(
    f: &AccessForm,
    current: Option<&str>,
) -> Result<(String, AccessAuth), &'static str> {
    let allow = cidr_list_text(&parse_cidr_list(&f.ip_allow)?);
    let user = f.user.trim();
    let auth = if !f.remove_auth.is_empty() {
        AccessAuth::Remove
    } else if f.password.is_empty() {
        // Saying "saved" to a new name that was dropped would mislead.
        if user != current.unwrap_or_default() {
            return Err("access.invalid.rename");
        }
        AccessAuth::Keep
    } else if !valid_auth_user(user) {
        return Err("access.invalid.user");
    } else {
        AccessAuth::Set(user.to_owned())
    };
    Ok((allow, auth))
}

/// What to store, from the form. Any bad field refuses the whole form, so a typo can
/// never silently widen or narrow who is blocked. Errors are i18n keys.
pub(super) fn validate_limits(f: &LimitsForm) -> Result<(Option<RateLimit>, String), &'static str> {
    let rate = parse_rate_limit(&f.rate_rps, &f.rate_burst)?;
    let block = cidr_list_text(&parse_cidr_list(&f.ip_block)?);
    Ok((rate, block))
}

/// What to store, from the form. Errors are i18n keys.
pub(super) fn validate_edge(f: &EdgeForm) -> Result<(Option<u32>, Option<Uuid>), &'static str> {
    let hsts = parse_hsts(&f.hsts)?;
    let to = f.redirect_to.trim();
    let target = if to.is_empty() {
        None
    } else {
        Some(Uuid::parse_str(to).map_err(|_| "redirect.invalid.target")?)
    };
    Ok((hsts, target))
}

/// `file` is `Err` when the server could not be read.
pub(super) fn proxy_state(applied_sha: Option<&str>, file: Result<Option<&str>, ()>) -> ProxyState {
    let Some(sha) = applied_sha else {
        return ProxyState::NotApplied;
    };
    match file {
        Err(()) => ProxyState::Unreachable,
        Ok(f) => match drift(sha, f) {
            Drift::InSync => ProxyState::InSync,
            Drift::Drifted => ProxyState::Drifted,
            Drift::Missing => ProxyState::Missing,
        },
    }
}

pub(super) fn state_key(s: ProxyState) -> &'static str {
    match s {
        ProxyState::NotApplied => "proxy.state.none",
        ProxyState::InSync => "proxy.state.in_sync",
        ProxyState::Drifted => "proxy.state.drifted",
        ProxyState::Missing => "proxy.state.missing",
        ProxyState::Unreachable => "proxy.state.unreachable",
    }
}

pub(super) fn cert_key(s: Option<CertState>) -> &'static str {
    match s {
        Some(CertState::Valid) => "domains.cert.valid",
        Some(CertState::Pending) => "domains.cert.pending",
        Some(CertState::Failed) => "domains.cert.failed",
        None => "domains.cert.none",
    }
}

/// What guards the domain, and for managers the form to change it. The stored hash is
/// never shown; the password field is always empty.
pub(super) fn hsts_age_key(n: u32) -> &'static str {
    match n {
        300 => "hsts.age.300",
        86_400 => "hsts.age.86400",
        2_592_000 => "hsts.age.2592000",
        _ => "hsts.age.31536000",
    }
}
