//! Checks unverified domains again, so a domain added before its DNS record spread is
//! routed without a click. Each domain is retried with a growing gap for two days; the
//! "Check DNS" button works at any time.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use qalaa_core::audit::Outcome;
use qalaa_core::proxy::apply as proxy_apply;
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::store;
use tokio::time::Instant;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::audit;
use crate::web::domains::domain_pages::dns_points_to;
use crate::web::state::AppState;

const TICK: Duration = Duration::from_secs(60);
const FIRST_GAP: Duration = Duration::from_secs(60);
const MAX_GAP: Duration = Duration::from_secs(60 * 60);
const GIVE_UP_AFTER_SECS: i64 = 48 * 60 * 60;
const APPLY_TIMEOUT: Duration = Duration::from_secs(60);

/// When each domain is due again, and servers whose routes still need writing. In memory:
/// after a panel restart every recent domain is simply checked at once.
#[derive(Default)]
pub struct Recheck {
    due: HashMap<Uuid, (Instant, Duration)>,
    unapplied: HashSet<Uuid>,
}

impl Recheck {
    /// True when `domain` should be looked up now; schedules the next look, twice as far.
    fn take_turn(&mut self, domain: Uuid, now: Instant) -> bool {
        let (at, gap) = *self.due.entry(domain).or_insert((now, FIRST_GAP));
        if now < at {
            return false;
        }
        self.due.insert(domain, (now + gap, (gap * 2).min(MAX_GAP)));
        true
    }

    /// One pass over the unverified domains.
    #[expect(
        clippy::cognitive_complexity,
        reason = "a linear flow; the logging macros make up much of the score"
    )]
    pub async fn pass(&mut self, st: &AppState) {
        let rows = match proxy_store::list_unverified(&st.pool, GIVE_UP_AFTER_SECS).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("unverified domains not read: {e}");
                return;
            }
        };
        self.due.retain(|id, _| rows.iter().any(|d| d.id == *id));
        let mut verified = HashSet::new();
        for d in &rows {
            if !self.take_turn(d.id, Instant::now()) {
                continue;
            }
            let server = match store::get_server(&st.pool, d.server_id).await {
                Ok(Some(s)) => s,
                Ok(None) => continue,
                Err(e) => {
                    tracing::error!("domain recheck: server not read: {e}");
                    continue;
                }
            };
            if !dns_points_to(&d.hostname, &server.host).await {
                continue;
            }
            match proxy_store::set_verified(&st.pool, d.app_id, d.id).await {
                Ok(true) => {
                    verified.insert(server.id);
                    let resource = format!("app:{}", d.app_id);
                    let detail = serde_json::json!({ "domain": d.id });
                    let ok = Outcome::Success;
                    audit(st, None, actions::DOMAIN_VERIFY, &resource, ok, detail).await;
                }
                Ok(false) => {}
                Err(e) => tracing::error!("domain recheck: set verified failed: {e}"),
            }
        }
        let todo: HashSet<Uuid> = self.unapplied.union(&verified).copied().collect();
        for server in todo {
            if apply(st, server, verified.contains(&server)).await {
                self.unapplied.remove(&server);
            } else {
                self.unapplied.insert(server);
            }
        }
    }
}

/// Writes the server's routes. A failure is audited once, when the domain was verified;
/// the retries only audit the success, to keep the log small. True when nothing is left.
async fn apply(st: &AppState, id: Uuid, first: bool) -> bool {
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return true,
        Err(e) => {
            tracing::error!("domain recheck: server not read: {e}");
            return false;
        }
    };
    let done = {
        let _one_at_a_time = st.proxy_locks.lock(server.id).await;
        tokio::time::timeout(
            APPLY_TIMEOUT,
            proxy_apply::apply(&st.pool, &st.docker(&server), server.id, &HashMap::new()),
        )
        .await
    };
    let ok = matches!(done, Ok(Ok(_)));
    if !ok {
        tracing::error!(
            "domain recheck: routes of {} not written: {done:?}",
            server.name
        );
    }
    if ok || first {
        let outcome = if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        };
        let detail = serde_json::json!({ "server": server.id });
        let resource = format!("server:{}", server.id);
        audit(st, None, actions::PROXY_APPLY, &resource, outcome, detail).await;
    }
    ok
}

pub(in crate::web) async fn run(st: AppState) {
    let mut recheck = Recheck::default();
    loop {
        tokio::time::sleep(TICK).await;
        recheck.pass(&st).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gap_between_checks_doubles_up_to_an_hour() {
        let (mut r, d, start) = (Recheck::default(), Uuid::new_v4(), Instant::now());
        let mut now = start;
        for gap in [60, 120, 240, 480, 960, 1920, 3600, 3600] {
            assert!(r.take_turn(d, now));
            assert!(!r.take_turn(d, now + Duration::from_secs(gap - 1)));
            now += Duration::from_secs(gap);
        }
    }
}
