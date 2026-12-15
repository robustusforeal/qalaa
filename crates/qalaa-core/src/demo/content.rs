//! What the demo shows: names, regions and states, in one place. Edit this file to change
//! the demo. Everything is invented: hosts end in the reserved `.invalid` domain, and no
//! key, token or password appears here (those are random at seed time).

/// Every host name the demo uses ends with this. RFC 2606 reserves `.invalid`, so no
/// lookup of it can ever reach a real machine.
pub const DOMAIN: &str = "demo.invalid";

pub const STATUS_SLUG: &str = "demo-status";
pub const STATUS_TITLE: &str = "Demo status";

/// How a server's numbers behave: base level, size of the daily swing, and how often a
/// spike hits. The one with `high` sits near its limit all the time.
#[derive(Debug, Clone, Copy)]
pub struct Load {
    pub cpu: f64,
    pub mem: f64,
    pub disk: f64,
    pub high: bool,
}

pub struct ServerSpec {
    pub name: &'static str,
    pub region: &'static str,
    pub load: Load,
}

const fn load(cpu: f64, mem: f64, disk: f64) -> Load {
    Load {
        cpu,
        mem,
        disk,
        high: false,
    }
}

/// 12 servers in 3 regions.
pub const SERVERS: [ServerSpec; 12] = [
    ServerSpec {
        name: "fra-web-1",
        region: "eu-central",
        load: load(32.0, 48.0, 41.0),
    },
    ServerSpec {
        name: "fra-web-2",
        region: "eu-central",
        load: load(29.0, 52.0, 38.0),
    },
    ServerSpec {
        name: "fra-db-1",
        region: "eu-central",
        load: load(24.0, 66.0, 58.0),
    },
    ServerSpec {
        name: "fra-worker-1",
        region: "eu-central",
        load: load(45.0, 57.0, 35.0),
    },
    ServerSpec {
        name: "nyc-web-1",
        region: "us-east",
        load: load(36.0, 50.0, 44.0),
    },
    ServerSpec {
        name: "nyc-web-2",
        region: "us-east",
        load: load(27.0, 46.0, 40.0),
    },
    ServerSpec {
        name: "nyc-db-1",
        region: "us-east",
        load: load(22.0, 70.0, 63.0),
    },
    ServerSpec {
        name: "nyc-worker-1",
        region: "us-east",
        load: Load {
            cpu: 68.0,
            mem: 74.0,
            disk: 52.0,
            high: true,
        },
    },
    ServerSpec {
        name: "sgp-web-1",
        region: "ap-southeast",
        load: load(31.0, 49.0, 37.0),
    },
    ServerSpec {
        name: "sgp-db-1",
        region: "ap-southeast",
        load: load(20.0, 62.0, 55.0),
    },
    ServerSpec {
        name: "sgp-edge-1",
        region: "ap-southeast",
        load: load(18.0, 35.0, 28.0),
    },
    ServerSpec {
        name: "sgp-worker-1",
        region: "ap-southeast",
        load: load(41.0, 55.0, 46.0),
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppState {
    Running,
    /// The newest deployment failed its health check and the app is unhealthy.
    Failed,
    /// A deployment is in progress right now.
    Deploying,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mysql,
    Redis,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mysql => "mysql",
            Engine::Redis => "redis",
        }
    }
}

pub struct AppSpec {
    pub name: &'static str,
    /// Index into `SERVERS`.
    pub server: usize,
    pub port: u16,
    pub state: AppState,
    /// Gets a public host name `<name>.demo.invalid` with a certificate.
    pub domain: bool,
    pub database: Option<Engine>,
}

const fn app(name: &'static str, server: usize, port: u16, domain: bool) -> AppSpec {
    AppSpec {
        name,
        server,
        port,
        state: AppState::Running,
        domain,
        database: None,
    }
}

const fn db(name: &'static str, server: usize, engine: Engine) -> AppSpec {
    AppSpec {
        name,
        server,
        port: 5432,
        state: AppState::Running,
        domain: false,
        database: Some(engine),
    }
}

/// 15 apps: 12 services and 3 managed databases.
pub const APPS: [AppSpec; 15] = [
    app("storefront", 0, 3000, true),
    app("checkout-api", 1, 8080, true),
    app("search", 3, 9200, false),
    app("notifier", 3, 8081, false),
    app("admin-portal", 4, 3000, true),
    app("blog", 5, 2368, true),
    app("docs", 5, 8000, true),
    app("image-resizer", 7, 8082, false),
    app("mobile-api", 8, 8080, true),
    AppSpec {
        state: AppState::Failed,
        ..app("analytics", 11, 8090, true)
    },
    app("billing-worker", 11, 8083, false),
    AppSpec {
        state: AppState::Deploying,
        ..app("webhooks-relay", 10, 8084, true)
    },
    db("orders-db", 2, Engine::Postgres),
    db("accounts-db", 6, Engine::Mysql),
    db("sessions-cache", 9, Engine::Redis),
];

/// The apps shown on the public status page.
pub const STATUS_APPS: [&str; 5] = ["storefront", "checkout-api", "mobile-api", "blog", "docs"];

pub struct TargetSpec {
    pub app: &'static str,
    pub name: &'static str,
    /// "postgres", "mysql" or "volume".
    pub kind: &'static str,
    pub hourly: bool,
    /// The newest backups failed: this feeds "Needs attention".
    pub failing: bool,
}

/// A daily volume backup of the data an app keeps on its server.
const fn volume(app: &'static str, name: &'static str) -> TargetSpec {
    TargetSpec {
        app,
        name,
        kind: "volume",
        hourly: false,
        failing: false,
    }
}

/// Every server has at least one target, so no row of the servers table says "Never".
pub const TARGETS: [TargetSpec; 12] = [
    TargetSpec {
        app: "orders-db",
        name: "nightly",
        kind: "postgres",
        hourly: false,
        failing: false,
    },
    TargetSpec {
        app: "accounts-db",
        name: "nightly",
        kind: "mysql",
        hourly: false,
        failing: true,
    },
    TargetSpec {
        app: "checkout-api",
        name: "ledger",
        kind: "postgres",
        hourly: true,
        failing: false,
    },
    TargetSpec {
        app: "storefront",
        name: "uploads",
        kind: "volume",
        hourly: false,
        failing: false,
    },
    volume("search", "index"),
    volume("admin-portal", "files"),
    volume("blog", "content"),
    volume("image-resizer", "originals"),
    volume("mobile-api", "media"),
    volume("sessions-cache", "snapshot"),
    volume("webhooks-relay", "queue"),
    volume("billing-worker", "spool"),
];

/// The app whose health rule is firing.
pub fn failing_app() -> &'static str {
    APPS.iter()
        .find(|a| a.state == AppState::Failed)
        .map_or("analytics", |a| a.name)
}

/// Actions the activity feed shows.
pub const ACTIVITY: [&str; 10] = [
    "deploy.start",
    "deploy.finish",
    "backup.run",
    "backup.finish",
    "app.health_set",
    "domain.verify",
    "monitoring.rule_toggle",
    "proxy.apply",
    "login.success",
    "backup.drill_finish",
];

pub const ACTORS: [&str; 3] = ["maya", "omar", "lena"];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn all_strings() -> Vec<&'static str> {
        let mut v: Vec<&str> = vec![DOMAIN, STATUS_SLUG, STATUS_TITLE];
        v.extend(SERVERS.iter().flat_map(|s| [s.name, s.region]));
        v.extend(APPS.iter().map(|a| a.name));
        v.extend(TARGETS.iter().flat_map(|t| [t.app, t.name, t.kind]));
        v.extend(ACTIVITY);
        v.extend(ACTORS);
        v
    }

    #[test]
    fn names_are_unique_and_valid() {
        let servers: HashSet<_> = SERVERS.iter().map(|s| s.name).collect();
        assert_eq!(servers.len(), SERVERS.len());
        let apps: HashSet<_> = APPS.iter().map(|a| a.name).collect();
        assert_eq!(apps.len(), APPS.len());
        for a in &APPS {
            let ok = a.name.len() <= 40
                && a.name.starts_with(|c: char| c.is_ascii_lowercase())
                && a.name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            assert!(ok, "{}", a.name);
            assert!(a.server < SERVERS.len());
        }
        let targets: HashSet<_> = TARGETS.iter().map(|t| (t.app, t.name)).collect();
        assert_eq!(targets.len(), TARGETS.len());
        for t in &TARGETS {
            assert!(APPS.iter().any(|a| a.name == t.app), "{}", t.app);
        }
        for n in STATUS_APPS {
            assert!(APPS.iter().any(|a| a.name == n), "{n}");
        }
    }

    #[test]
    fn the_shape_matches_the_brief() {
        let regions: HashSet<_> = SERVERS.iter().map(|s| s.region).collect();
        assert_eq!(regions.len(), 3);
        assert_eq!(SERVERS.len(), 12);
        assert_eq!(APPS.len(), 15);
        assert_eq!(
            APPS.iter().filter(|a| a.state == AppState::Failed).count(),
            1
        );
        assert_eq!(
            APPS.iter()
                .filter(|a| a.state == AppState::Deploying)
                .count(),
            1
        );
        assert_eq!(APPS.iter().filter(|a| a.database.is_some()).count(), 3);
        assert_eq!(SERVERS.iter().filter(|s| s.load.high).count(), 1);
        assert_eq!(TARGETS.iter().filter(|t| t.failing).count(), 1);
    }

    #[test]
    fn every_host_sits_under_the_reserved_domain_and_nothing_looks_like_a_secret() {
        assert!(DOMAIN.ends_with(".invalid"));
        for s in &SERVERS {
            let host = format!("{}.{DOMAIN}", s.name);
            assert!(host.ends_with(".demo.invalid"));
        }
        for s in all_strings() {
            assert!(s.len() < 32, "{s} is long enough to be a key");
            assert!(!s.contains("BEGIN") && !s.contains("://"), "{s}");
        }
    }
}
