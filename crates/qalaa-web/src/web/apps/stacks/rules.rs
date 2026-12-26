//! Decisions of the page that need no request, database or server.

use super::*;

/// The service names of a stored file, or the alert to show when it no longer passes.
pub(super) fn services_of(l: Locale, row: &StackRow) -> Result<Vec<String>, String> {
    stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .map_err(|r| refusal_alert(l, &r))
}

/// The service and port a new domain of the stack goes to. Errors are i18n keys.
pub(in crate::web) fn parse_route(
    row: &StackRow,
    service: &str,
    port: &str,
) -> Result<(String, u16), &'static str> {
    let known = stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .unwrap_or_default();
    let service = service.trim();
    if !known.iter().any(|s| s == service) {
        return Err("stacks.route.service");
    }
    match port.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok((service.to_owned(), p)),
        _ => Err("stacks.route.port"),
    }
}
