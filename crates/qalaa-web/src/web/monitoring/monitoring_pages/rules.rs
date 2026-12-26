//! Decisions of the page that need no request, database or server.

use super::*;

pub(super) fn at<'a>(m: &'a LatestMap, target: &str, metric: &str) -> Option<&'a Latest> {
    m.get(&(target.to_owned(), metric.to_owned()))
}

/// The names that follow `prefix` in the targets of `m`, in order.
pub(super) fn names_after(m: &LatestMap, prefix: &str) -> Vec<String> {
    let set: std::collections::BTreeSet<String> = m
        .keys()
        .filter_map(|(target, _)| target.strip_prefix(prefix).map(str::to_owned))
        .collect();
    set.into_iter().collect()
}

/// Like `names_after`, but only the names seen in the newest round of samples. One round
/// is written in one statement, so its rows share a time. A container removed by a deploy
/// or rollback keeps its older rows for minutes and must not be listed as present.
pub(super) fn names_in_latest_round(m: &LatestMap, prefix: &str) -> Vec<String> {
    let mut age: HashMap<&str, f64> = HashMap::new();
    for ((target, _), l) in m {
        if let Some(name) = target.strip_prefix(prefix) {
            let e = age.entry(name).or_insert(l.age_secs);
            *e = e.min(l.age_secs);
        }
    }
    let newest = age.values().copied().fold(f64::INFINITY, f64::min);
    let mut names: Vec<String> = age
        .into_iter()
        .filter(|(_, a)| *a <= newest + 1.0)
        .map(|(n, _)| n.to_owned())
        .collect();
    names.sort();
    names
}
