//! Environment:
//! - `QALAA_PROXY_DIR`    volume directory with routes.json, certs and the ACME account
//!   (default /var/lib/qalaa-proxy)
//! - `QALAA_PROXY_HTTP`   HTTP listener (default 0.0.0.0:80)
//! - `QALAA_PROXY_HTTPS`  HTTPS listener (default 0.0.0.0:443)
//! - `QALAA_PROXY_UPGRADE=1` take over the listening sockets from the running proxy (sent on
//!   `<dir>/upgrade.sock` when it gets SIGQUIT) instead of binding them: zero-downtime update.
//!   One-shot: only honored when `<dir>/upgrade.pending` exists, and that file is removed at
//!   start, so a later restart of the same container binds normally. `scripts/proxy-update.sh`
//!   sets both.
//! - `QALAA_LOG_FORMAT`   `text` (default) or `json`, one object per line
//! - `QALAA_ACME_EMAIL`, `QALAA_ACME_DIRECTORY`, `QALAA_ACME_TOS_AGREED=1`
//! - `QALAA_ACME_CA_ROOT` PEM file of the one root to trust for the CA directory (test CA only)

#[cfg(unix)]
fn main() {
    use std::sync::Arc;
    use std::time::Duration;

    use qalaa_core::logging::{self, LogFormat};
    use qalaa_proxy::acme::{self, AcmeConfig, Challenges};
    use qalaa_proxy::certs::CertDir;
    use qalaa_proxy::routes::{Reload, RouteStore};
    use qalaa_proxy::service::{Settings, run};
    use qalaa_proxy::tls::SniCerts;

    let format = match LogFormat::from_env() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("fatal: {e}");
            std::process::exit(1);
        }
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(logging::stdout);
    match format {
        LogFormat::Text => builder
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
            .init(),
        LogFormat::Json => builder.json().init(),
    }

    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_owned());
    let dir = CertDir::new(env("QALAA_PROXY_DIR", "/var/lib/qalaa-proxy"));
    let https = env("QALAA_PROXY_HTTPS", "0.0.0.0:443");
    let https_port = https
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(443);
    let settings = Settings {
        http: env("QALAA_PROXY_HTTP", "0.0.0.0:80"),
        https,
        https_port,
        upgrade_sock: dir
            .root()
            .join("upgrade.sock")
            .to_string_lossy()
            .into_owned(),
        // Consuming the marker makes the flag one-shot: a restart after the switch must bind
        // normally, because bootstrap exits when no old process answers.
        upgrade: env("QALAA_PROXY_UPGRADE", "") == "1"
            && std::fs::remove_file(dir.root().join("upgrade.pending")).is_ok(),
    };

    let store = Arc::new(RouteStore::new());
    let challenges = Arc::new(Challenges::default());
    let certs = SniCerts::new(dir.clone(), store.clone());

    let first = store.reload(&dir.config_file());
    tracing::info!(?first, "route file loaded at start");
    certs.reload_all();
    store.acknowledge(&dir.loaded_file());

    // Hot reload: poll the file, validate, swap. An invalid file is logged and ignored.
    {
        let (store, dir, certs) = (store.clone(), dir.clone(), certs.clone());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(2));
                match store.reload(&dir.config_file()) {
                    Reload::Swapped { version } => {
                        tracing::info!(version, "route config swapped");
                        certs.reload_all();
                        store.acknowledge(&dir.loaded_file());
                    }
                    Reload::Rejected(why) => {
                        tracing::error!(%why, "route file rejected, keeping the active config");
                    }
                    Reload::Unchanged | Reload::Missing => {}
                }
            }
        });
    }

    // ACME on its own runtime, so a slow CA never stalls request handling.
    {
        let (store, challenges, dir, certs) = (
            store.clone(),
            challenges.clone(),
            dir.clone(),
            certs.clone(),
        );
        std::thread::spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(acme::run(
                    store,
                    challenges,
                    dir,
                    AcmeConfig::from_env(),
                    move |host| certs.reload(host),
                )),
                Err(e) => tracing::error!("acme runtime not started: {e}"),
            }
        });
    }

    if let Err(e) = run(&settings, store, challenges, certs) {
        tracing::error!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("qalaa-proxy runs on Unix only");
    std::process::exit(2);
}
