#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

#[cfg(feature = "ssr")]
mod server {
    use std::net::SocketAddr;

    use leptos::prelude::*;
    use qalaa_core::auth::crypto::SecretBox;
    use qalaa_core::demo;
    use qalaa_core::secret::Secret;
    use qalaa_web::shell;
    use qalaa_web::web::{self, AppState, Config};

    /// `qalaa-web demo-seed`: wipes the demo data and writes it again. Only when `QALAA_DEMO=1`
    /// and the database holds no user but the demo viewer, because it deletes what is there.
    async fn demo_seed(
        pool: &sqlx::PgPool,
        vault: &SecretBox,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !Config::from_env().demo {
            return Err("demo-seed needs QALAA_DEMO=1".into());
        }
        if !demo::seed::is_demo_database(pool).await? {
            return Err("this database has real users: demo-seed refuses to wipe it".into());
        }
        let r = demo::seed::seed(pool, vault, demo::tasks::unix_now())
            .await
            .map_err(|e| e.to_string())?;
        println!("demo seeded: {r:?}");
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Cli {
        Run,
        PrintVersion,
        PrintHelp,
        Unknown(String),
    }

    /// Reads the first argument only. Pure, so it needs no environment and no database.
    pub(super) fn parse_args(args: &[String]) -> Cli {
        match args.first().map(String::as_str) {
            None | Some("demo-seed") => Cli::Run,
            Some("--version" | "-V") => Cli::PrintVersion,
            Some("--help" | "-h") => Cli::PrintHelp,
            Some(other) => Cli::Unknown(other.to_owned()),
        }
    }

    const HELP: &str = "\
Qalaa panel: a self-hosted web panel for deploying and watching apps on your own servers.

Usage: qalaa-web [--version | --help]
       qalaa-web demo-seed

Listens on QALAA_BIND (default 127.0.0.1:3000).

Required variables:
  QALAA_DATABASE_URL or QALAA_DATABASE_URL_FILE
  QALAA_SECRET_KEY or QALAA_SECRET_KEY_FILE

See docs/configuration.md for everything else.";

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match parse_args(&args) {
            Cli::Run => {}
            Cli::PrintVersion => {
                println!("qalaa-web {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Cli::PrintHelp => {
                println!("{HELP}");
                return Ok(());
            }
            Cli::Unknown(a) => return Err(format!("unknown argument '{a}' (try --help)").into()),
        }
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
            .init();

        let url = Secret::load("QALAA_DATABASE_URL")?;
        // 32 random bytes, base64. From the environment or QALAA_SECRET_KEY_FILE, never argv.
        let vault = SecretBox::from_secret(&Secret::load("QALAA_SECRET_KEY")?)?;
        let pool = qalaa_core::db::connect(&url).await?;
        qalaa_core::db::migrate(&pool).await?;
        web::load_appearance(&pool).await?;

        if std::env::args().nth(1).as_deref() == Some("demo-seed") {
            return demo_seed(&pool, &vault).await;
        }

        // Loopback by default: put a TLS proxy in front before exposing the panel.
        let bind = std::env::var("QALAA_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
        let addr: SocketAddr = bind.parse()?;
        let cfg = Config::from_env();
        cfg.validate(addr)?;

        if cfg.demo {
            // Before anything else can dial out. The one way back is a restart without the flag.
            qalaa_core::egress::disable();
            qalaa_core::store::ensure_demo_user(&pool).await?;
            tracing::warn!("DEMO MODE: read only, outgoing connections and workers are off");
            // A first start of an empty demo fills itself; a panel that has real users never does.
            if demo::seed::is_empty(&pool).await? && demo::seed::is_demo_database(&pool).await? {
                let r = demo::seed::seed(&pool, &vault, demo::tasks::unix_now())
                    .await
                    .map_err(|e| e.to_string())?;
                tracing::info!("demo seeded: {} servers, {} apps", r.servers, r.apps);
            }
        }

        // The sample deployment of the demo stays "deploying"; a real panel closes it.
        let stale = if cfg.demo {
            0
        } else {
            qalaa_core::apps::fail_interrupted(&pool).await?
        };
        if stale > 0 {
            tracing::warn!(
                "{stale} deploy(s) were interrupted by the last stop and are marked failed"
            );
        }

        web::announce_setup_token(&pool, &bind).await?;

        // file_and_error_handler renders Leptos without leptos_axum's route-list step,
        // which is what normally sets the executor. Without it every 404 render panics.
        any_spawner::Executor::init_tokio()
            .map_err(|e| format!("cannot set the Leptos executor: {e:?}"))?;

        let leptos = LeptosOptions::builder()
            .output_name("qalaa-web")
            .site_addr(addr)
            .build();
        let not_found = axum::Router::new()
            .fallback(leptos_axum::file_and_error_handler::<LeptosOptions, _>(
                shell,
            ))
            .with_state(leptos);
        let demo = cfg.demo;
        let alerts = if demo {
            web::Alerts::disabled()
        } else {
            web::Alerts::from_env()
        };
        let state = AppState::new(pool, vault, cfg).with_alerts(alerts);
        // The workers reach servers, S3 and webhooks: none of them starts in the demo.
        if !demo {
            web::start_build_worker(state.clone()).await?;
            web::start_backup_worker(state.clone()).await?;
            web::start_monitor_worker(state.clone()).await?;
            web::start_ops_worker(state.clone()).await?;
            web::start_recovery_worker(state.clone()).await?;
        }
        if demo {
            tokio::spawn(demo::tasks::run(state.pool.clone(), state.vault.clone()));
        }
        let app = web::app(state).fallback_service(not_found);

        tracing::info!("listening on {addr}");
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    }
}

#[cfg(all(test, feature = "ssr"))]
mod tests {
    use super::server::{Cli, parse_args};

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flags_are_told_apart_before_anything_is_read() {
        assert_eq!(parse_args(&args(&[])), Cli::Run);
        assert_eq!(parse_args(&args(&["demo-seed"])), Cli::Run);
        assert_eq!(parse_args(&args(&["--version"])), Cli::PrintVersion);
        assert_eq!(parse_args(&args(&["-V"])), Cli::PrintVersion);
        assert_eq!(parse_args(&args(&["--help"])), Cli::PrintHelp);
        assert_eq!(parse_args(&args(&["-h"])), Cli::PrintHelp);
        assert_eq!(
            parse_args(&args(&["--nope"])),
            Cli::Unknown("--nope".into())
        );
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    if let Err(e) = server::run().await {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "ssr"))]
fn main() {}
