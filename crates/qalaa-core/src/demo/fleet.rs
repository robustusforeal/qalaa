//! The samples of every demo server and app at one moment. Pure: it only needs the ids of
//! the rows, so the seed (history) and the live generator (each minute) share it.

use uuid::Uuid;

use super::content::{self, AppState};
use super::wave::{self, Profile};
use crate::monitor::{Entity, Sample};

/// History may hold an outage in the first 90 minutes of a UTC day. Seeding inside that window
/// made the newest sample "down", so the last two hours before `now` stay clear of outages.
const OUTAGE_FREE_TAIL_SECS: i64 = 2 * 3600;

/// One server with what runs on it.
pub struct FleetServer {
    pub id: Uuid,
    seed: u64,
    cpu: Profile,
    mem: Profile,
    disk_base: f64,
    apps: Vec<(Uuid, u64, AppState)>,
    hosts: Vec<(String, u64)>,
}

pub struct Fleet {
    pub servers: Vec<FleetServer>,
}

/// A stable number from a name, so a profile does not change between seeds.
fn seed_of(name: &str) -> u64 {
    name.bytes().fold(0xCBF2_9CE4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    })
}

impl Fleet {
    /// `servers` and `apps` are the rows as stored: `(id, name)` and `(id, name, server)`.
    /// A row whose name is not in the content is left out.
    pub fn new(servers: &[(Uuid, String)], apps: &[(Uuid, String, Uuid)]) -> Self {
        let servers = servers
            .iter()
            .filter_map(|(id, name)| {
                let spec = content::SERVERS.iter().find(|s| s.name == name)?;
                let seed = seed_of(name);
                let l = spec.load;
                let high = l.high;
                let mut mine = Vec::new();
                let mut hosts = Vec::new();
                for (aid, aname, sid) in apps {
                    let Some(a) = content::APPS.iter().find(|a| a.name == aname) else {
                        continue;
                    };
                    if sid != id {
                        continue;
                    }
                    mine.push((*aid, seed_of(aname), a.state));
                    if a.domain {
                        hosts.push((
                            format!("{aname}.{}", content::DOMAIN),
                            seed_of(aname) ^ 0x71,
                        ));
                    }
                }
                Some(FleetServer {
                    id: *id,
                    seed,
                    cpu: Profile {
                        seed,
                        base: l.cpu,
                        daily: if high { 6.0 } else { 9.0 },
                        noise: if high { 7.0 } else { 6.0 },
                        spike_chance: if high { 0.12 } else { 0.03 },
                        spike: if high { 22.0 } else { 28.0 },
                    },
                    mem: Profile {
                        seed: seed ^ 0x33,
                        base: l.mem,
                        daily: 4.0,
                        noise: 3.0,
                        spike_chance: 0.01,
                        spike: 8.0,
                    },
                    disk_base: l.disk,
                    apps: mine,
                    hosts,
                })
            })
            .collect();
        Self { servers }
    }
}

impl FleetServer {
    /// The samples at unix time `t`. With `history` the past is allowed to hold outages and
    /// failed probes (`now` marks where it ends); the live feed (`history` false) never does.
    pub fn samples(&self, t: i64, history: bool, now: i64) -> Vec<Sample> {
        let mut out = Vec::new();
        // The newest hours are never an outage, whatever the time of day the seed runs at.
        let up = !(history && t < now - OUTAGE_FREE_TAIL_SECS && wave::was_down(self.seed, t));
        out.push(Sample {
            entity: Entity::Server,
            metric: "server_up",
            value: f64::from(u8::from(up)),
        });
        if !up {
            return out;
        }
        let mut push = |entity, metric, value| {
            out.push(Sample {
                entity,
                metric,
                value,
            });
        };
        push(Entity::Server, "cpu_pct", wave::value(&self.cpu, t));
        push(Entity::Server, "mem_pct", wave::value(&self.mem, t));
        push(
            Entity::Disk("/".into()),
            "disk_pct",
            wave::disk(self.seed, self.disk_base, t),
        );
        for (id, seed, state) in &self.apps {
            // The failed app broke three days before the seed and stays broken.
            let broken = *state == AppState::Failed && (!history || t >= now - 3 * 86_400);
            let blip = history && wave::probe_blip(*seed, t);
            push(
                Entity::App(*id),
                "app_health_ok",
                f64::from(u8::from(!broken && !blip)),
            );
        }
        for (host, seed) in &self.hosts {
            push(
                Entity::Tls(host.clone()),
                "tls_days_left",
                wave::tls_days_left(*seed, t),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fleet() -> (Fleet, Vec<(Uuid, String, Uuid)>) {
        let servers: Vec<(Uuid, String)> = content::SERVERS
            .iter()
            .map(|s| (Uuid::new_v4(), s.name.to_owned()))
            .collect();
        let apps: Vec<(Uuid, String, Uuid)> = content::APPS
            .iter()
            .map(|a| (Uuid::new_v4(), a.name.to_owned(), servers[a.server].0))
            .collect();
        (Fleet::new(&servers, &apps), apps)
    }

    #[test]
    fn every_server_and_app_gets_samples_in_range() {
        let (f, apps) = fleet();
        assert_eq!(f.servers.len(), 12);
        let now = 1_800_000_000;
        let mut seen_apps = 0;
        for s in &f.servers {
            for sm in s.samples(now, false, now) {
                if matches!(sm.entity, Entity::App(_)) {
                    seen_apps += 1;
                }
                if sm.metric.ends_with("_pct") {
                    assert!((0.0..=100.0).contains(&sm.value));
                }
            }
        }
        assert_eq!(seen_apps, apps.len());
    }

    #[test]
    fn live_samples_never_report_an_outage_and_the_failed_app_stays_down() {
        let (f, apps) = fleet();
        let failed = apps
            .iter()
            .find(|a| a.1 == content::failing_app())
            .unwrap()
            .0;
        let now = 1_800_000_000;
        for s in &f.servers {
            for k in 0..2_000 {
                for sm in s.samples(now + k * 60, false, now) {
                    if sm.metric == "server_up" {
                        assert_eq!(sm.value, 1.0);
                    }
                    if sm.entity == Entity::App(failed) {
                        assert_eq!(sm.value, 0.0);
                    }
                }
            }
        }
    }

    #[test]
    fn the_newest_history_sample_is_up_at_any_time_of_day() {
        let (f, _) = fleet();
        let day0 = 1_800_000_000 - 1_800_000_000 % 86_400;
        for s in &f.servers {
            for day in 0..400 {
                for quarter in 0..96 {
                    let now = day0 + day * 86_400 + quarter * 900;
                    let up = s
                        .samples(now, true, now)
                        .into_iter()
                        .find(|x| x.metric == "server_up")
                        .map(|x| x.value);
                    assert_eq!(up, Some(1.0), "day {day} quarter {quarter}");
                }
            }
        }
    }

    #[test]
    fn exactly_one_server_runs_hot() {
        let (f, _) = fleet();
        let now = 1_800_000_000;
        let mean = |s: &FleetServer| {
            let v: Vec<f64> = (0..1440)
                .filter_map(|k| {
                    s.samples(now + k * 60, false, now)
                        .into_iter()
                        .find(|x| x.metric == "cpu_pct")
                        .map(|x| x.value)
                })
                .collect();
            v.iter().sum::<f64>() / v.len() as f64
        };
        let hot = f.servers.iter().filter(|s| mean(s) > 60.0).count();
        assert_eq!(hot, 1);
    }
}
