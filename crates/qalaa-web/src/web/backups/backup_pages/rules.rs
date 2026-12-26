//! Decisions of the page that need no request, database or server.

use super::*;

/// The kind named in the address, or the first one when it is missing or unknown.
pub(super) fn known_kind(s: &str) -> &'static str {
    KINDS.iter().copied().find(|k| *k == s).unwrap_or(KINDS[0])
}

pub(super) fn drill_image_of(kind: &str) -> &'static str {
    Kind::parse(kind).unwrap_or(Kind::Postgres).drill_image()
}

pub(super) fn valid_host_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// `https://host[:port]`, nothing else.
pub(super) fn valid_endpoint(e: &str) -> bool {
    let Some(rest) = e.strip_prefix("https://") else {
        return false;
    };
    match rest.split_once(':') {
        Some((h, p)) => valid_host_part(h) && p.parse::<u16>().is_ok_and(|n| n > 0),
        None => valid_host_part(rest),
    }
}

pub(super) fn valid_region(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub(super) fn valid_bucket(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

pub(super) fn valid_key(s: &str) -> bool {
    s.is_empty() || ((8..=256).contains(&s.len()) && s.chars().all(|c| c.is_ascii_graphic()))
}
