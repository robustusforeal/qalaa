#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

#[cfg(feature = "ssr")]
mod server {
    use std::net::SocketAddr;
    use std::time::Duration;

    use qalaa_core::auth::crypto::SecretBox;
    use qalaa_core::demo;
    use qalaa_core::logging::{self, LogFormat};
    use qalaa_core::rotate;
    use qalaa_core::secret::{Secret, SecretError};
    use qalaa_web::web::{self, AppState, Config};

    /// Logs to stdout through the redaction filter, as text or as one JSON object per line.
    fn init_logging(format: LogFormat) {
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
    }

    /// `qalaa-web demo-seed`: wipes the demo data and writes it again. Only when `QALAA_DEMO=1`
    /// and the database holds no user but the demo viewer, because it deletes what is there.
    async fn demo_seed(
        pool: &sqlx::PgPool,
        vault: &SecretBox,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !Config::from_env()?.demo {
            return Err("demo-seed needs QALAA_DEMO=1".into());
        }
        if !demo::seed::is_demo_database(pool).await? {
            return Err("this database has real users: demo-seed refuses to wipe it".into());
        }
        let r = demo::seed::seed(pool, vault, qalaa_core::clock::now_secs())
            .await
            .map_err(|e| e.to_string())?;
        println!("demo seeded: {r:?}");
        Ok(())
    }

    /// `qalaa-web reset-2fa --user NAME`: the way back in for an account that lost its phone
    /// and its recovery codes. Run on the panel host, which holds the database. Clears that
    /// user's second factor, recovery codes and sessions, writes an audit row, and prints a
    /// one-time token for `/recover`.
    async fn reset_2fa(user: &str) -> Result<(), Box<dyn std::error::Error>> {
        let url = Secret::load("QALAA_DATABASE_URL")?;
        let pool = qalaa_core::db::connect(&url).await?;
        qalaa_core::db::migrate_at_start(&pool).await?;
        let token = web::reset_second_factor(&pool, user).await?;
        println!(
            "Two-factor sign-in of '{user}' was cleared. Its recovery codes and sessions were deleted.\n\
             Recovery token (works once, valid for one hour):\n\n  {token}\n\n\
             Give it to the user. They open /recover on the panel, enter it, and set up the authenticator app again."
        );
        Ok(())
    }

    /// `qalaa-web reset-password --user NAME`: the way back in for a forgotten password. Run
    /// on the panel host. Writes an audit row and prints a one-time token for
    /// `/reset-password`; nothing else changes until the token is used.
    async fn forgot_sign_in(account: &str) -> Result<(), Box<dyn std::error::Error>> {
        let url = Secret::load("QALAA_DATABASE_URL")?;
        let pool = qalaa_core::db::connect(&url).await?;
        qalaa_core::db::migrate_at_start(&pool).await?;
        let token = web::issue_reset_token(&pool, account).await?;
        println!(
            "Password reset token (works once, valid for one hour):\n\n  {token}\n\n\
             Give it to the user. They open /reset-password on the panel, enter it and choose a new password."
        );
        Ok(())
    }

    /// The current key from the environment, with the keys of earlier rotations
    /// (`QALAA_SECRET_KEY_OLD`) added so that backups sealed before a rotation still open.
    fn load_vault() -> Result<SecretBox, Box<dyn std::error::Error>> {
        // 32 random bytes, base64. From the environment or QALAA_SECRET_KEY_FILE, never argv.
        let vault = SecretBox::from_secret(&Secret::load("QALAA_SECRET_KEY")?)?;
        match Secret::load("QALAA_SECRET_KEY_OLD") {
            Ok(old) => Ok(vault.with_retired(&old)?),
            Err(SecretError::Missing(_)) => Ok(vault),
            Err(e) => Err(e.into()),
        }
    }

    /// One key from a file named on the command line: base64 of 32 bytes, newline trimmed.
    fn key_from_file(path: &str) -> Result<(Secret, SecretBox), Box<dyn std::error::Error>> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read the key file '{path}': {e}"))?;
        let key = Secret::new(raw.trim());
        let boxed = SecretBox::from_secret(&key)
            .map_err(|_| format!("'{path}' does not hold a key (base64 of 32 bytes)"))?;
        Ok((key, boxed))
    }

    /// `qalaa-web rotate-key --old-file PATH --new-file PATH [--check]`: re-seals every
    /// stored secret under the new key. With `--check` it only opens and counts. Prints counts,
    /// never a value. Stop the panel first (docs/configuration.md).
    async fn rotate_key(
        old_file: &str,
        new_file: &str,
        check: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (old_key, old) = key_from_file(old_file)?;
        let (new_key, new) = key_from_file(new_file)?;
        if old_key.expose() == new_key.expose() {
            return Err("the old and the new key file hold the same key".into());
        }
        let url = Secret::load("QALAA_DATABASE_URL")?;
        let pool = qalaa_core::db::connect(&url).await?;
        // A check must write nothing, so only a real rotation brings the schema up to date
        // (and needs the panel stopped).
        let mut lock = None;
        if !check {
            lock = Some(only_instance(&url).await?);
            qalaa_core::db::migrate_at_start(&pool).await?;
        }
        let mode = if check {
            rotate::Mode::Check
        } else {
            rotate::Mode::Rotate
        };
        let counts = rotate::rotate(&pool, &old, &new, mode, rotate::Scope::All)
            .await
            .map_err(|e| e.to_string())?;
        drop(lock);
        for c in &counts {
            println!(
                "{:<40} old key: {:<6} new key already: {}",
                c.name, c.rotated, c.current
            );
        }
        let total: u64 = counts.iter().map(|c| c.rotated).sum();
        if check {
            println!(
                "Check only, nothing was written. {total} value(s) are sealed with the old key."
            );
        } else {
            println!(
                "Done: {total} value(s) are sealed with the new key now, and the audit row key.rotate was written.\n\
                 Start the panel with the new key as QALAA_SECRET_KEY and the old one in QALAA_SECRET_KEY_OLD\n\
                 until the last backup made before today has expired."
            );
        }
        Ok(())
    }

    /// How long open requests may finish after a stop signal. Log streams and terminals never
    /// end by themselves; Docker kills after 10 seconds.
    const DRAIN: Duration = Duration::from_secs(5);

    /// How long running jobs may finish after the requests did. With `DRAIN` and the pool
    /// close this stays under the 10 seconds Docker allows.
    const JOB_DRAIN: Duration = Duration::from_secs(2);

    /// Resolves on SIGTERM (systemd, Docker) or Ctrl-C.
    async fn stop_signal() {
        let interrupt = async {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        #[cfg(unix)]
        let terminate = async {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(e) => {
                    tracing::warn!("cannot listen for SIGTERM: {e}");
                    std::future::pending::<()>().await;
                }
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();
        tokio::select! {
            () = interrupt => {}
            () = terminate => {}
        }
    }

    /// Fails unless this process is now the only one that may change the database.
    async fn only_instance(url: &Secret) -> Result<sqlx::PgConnection, Box<dyn std::error::Error>> {
        qalaa_core::db::lock_instance(url).await?.ok_or_else(|| {
            "another Qalaa panel (or rotate-key) is using this database; stop it first".into()
        })
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Cli {
        Run,
        PrintVersion,
        PrintHelp,
        Reset2fa(String),
        ForgotSignIn(String),
        RotateKey {
            old_file: String,
            new_file: String,
            check: bool,
        },
        Healthcheck,
        Unknown(String),
    }

    const ROTATE_USAGE: &str =
        "rotate-key (usage: rotate-key --old-file PATH --new-file PATH [--check])";

    /// The flags of `rotate-key`, in any order. Each may appear once.
    fn parse_rotate(rest: &[String]) -> Cli {
        let (mut old, mut new, mut check) = (None, None, false);
        let mut it = rest.iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--old-file" if old.is_none() => old = it.next().cloned(),
                "--new-file" if new.is_none() => new = it.next().cloned(),
                "--check" if !check => check = true,
                _ => return Cli::Unknown(ROTATE_USAGE.into()),
            }
        }
        match (old, new) {
            (Some(old_file), Some(new_file)) => Cli::RotateKey {
                old_file,
                new_file,
                check,
            },
            _ => Cli::Unknown(ROTATE_USAGE.into()),
        }
    }

    /// Reads the arguments. Pure, so it needs no environment and no database.
    pub(super) fn parse_args(args: &[String]) -> Cli {
        match args.first().map(String::as_str) {
            Some("rotate-key") => parse_rotate(&args[1..]),
            Some("reset-2fa") => match args {
                [_, flag, user] if flag.as_str() == "--user" => Cli::Reset2fa(user.clone()),
                _ => Cli::Unknown("reset-2fa (usage: reset-2fa --user NAME)".into()),
            },
            Some("reset-password") => match args {
                [_, flag, user] if flag.as_str() == "--user" => Cli::ForgotSignIn(user.clone()),
                _ => Cli::Unknown("reset-password (usage: reset-password --user NAME)".into()),
            },
            None | Some("demo-seed") => Cli::Run,
            Some("--healthcheck") if args.len() == 1 => Cli::Healthcheck,
            Some("--version" | "-V") => Cli::PrintVersion,
            Some("--help" | "-h") => Cli::PrintHelp,
            Some(other) => Cli::Unknown(other.to_owned()),
        }
    }

    const HELP: &str = "\
Qalaa panel: a self-hosted web panel for deploying and watching apps on your own servers.

Usage: qalaa-web [--version | --help]
       qalaa-web --healthcheck
       qalaa-web demo-seed
       qalaa-web reset-2fa --user NAME
       qalaa-web reset-password --user NAME
       qalaa-web rotate-key --old-file PATH --new-file PATH [--check]

--healthcheck asks the running panel on QALAA_BIND for GET /healthz and exits 0 if it answers
200, 1 otherwise. It needs no database or key. Use it as the container HEALTHCHECK.

reset-2fa clears the second factor of a locked-out user and prints a one-time token for
/recover. Run it on the panel host. See docs/install.md.

reset-password prints a one-time token for /reset-password, where the user chooses a new
password. Run it on the panel host. See docs/install.md.

rotate-key re-seals every stored secret under a new key. Stop the panel first. With --check it
only opens every value and prints counts. See docs/configuration.md.

Listens on QALAA_BIND (default 127.0.0.1:3000).

Required variables:
  QALAA_DATABASE_URL or QALAA_DATABASE_URL_FILE
  QALAA_SECRET_KEY or QALAA_SECRET_KEY_FILE

Optional: QALAA_MIGRATE_DATABASE_URL or _FILE, a second credential for migrations only,
so the panel itself can run as a restricted role. See docs/hardening.md.

See docs/configuration.md for everything else.";

    #[expect(
        clippy::too_many_lines,
        clippy::cognitive_complexity,
        reason = "the steps of one operation, each failure handled where it happens"
    )]
    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut reset_user = None;
        let mut rotation = None;
        let mut forgot_account = None;
        match parse_args(&args) {
            Cli::Run => {}
            Cli::Reset2fa(user) => reset_user = Some(user),
            Cli::ForgotSignIn(user) => forgot_account = Some(user),
            Cli::RotateKey {
                old_file,
                new_file,
                check,
            } => rotation = Some((old_file, new_file, check)),
            Cli::PrintVersion => {
                println!("qalaa-web {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Cli::PrintHelp => {
                println!("{HELP}");
                return Ok(());
            }
            Cli::Healthcheck => {
                let bind = std::env::var("QALAA_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
                let addr: SocketAddr = bind.parse()?;
                if web::healthcheck(addr).await {
                    return Ok(());
                }
                eprintln!("unhealthy: no 200 answer from /healthz on {addr}");
                std::process::exit(1);
            }
            Cli::Unknown(a) => return Err(format!("unknown argument '{a}' (try --help)").into()),
        }
        init_logging(LogFormat::from_env()?);

        if let Some(user) = reset_user {
            return reset_2fa(&user).await;
        }

        if let Some(user) = forgot_account {
            return forgot_sign_in(&user).await;
        }

        if let Some((old_file, new_file, check)) = rotation {
            return rotate_key(&old_file, &new_file, check).await;
        }

        let url = Secret::load("QALAA_DATABASE_URL")?;
        let vault = load_vault()?;
        let pool = qalaa_core::db::connect(&url).await?;
        // Before any write. demo-seed is meant to run beside the demo panel. The connection
        // holds the lock for as long as this function runs.
        let seeding = std::env::args().nth(1).as_deref() == Some("demo-seed");
        let lock = if seeding {
            None
        } else {
            Some(only_instance(&url).await?)
        };
        qalaa_core::db::migrate_at_start(&pool).await?;

        if seeding {
            return demo_seed(&pool, &vault).await;
        }

        // Loopback by default: put a TLS proxy in front before exposing the panel.
        let bind = std::env::var("QALAA_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
        let addr: SocketAddr = bind.parse()?;
        let cfg = Config::from_env()?;
        cfg.validate(addr)?;
        // Bound before the work of the last run is closed and the workers start: a taken
        // port must not leave anything changed. Requests wait until serve() below.
        let listener = tokio::net::TcpListener::bind(addr).await?;

        if cfg.demo {
            // Before anything else can dial out. The one way back is a restart without the flag.
            qalaa_core::egress::disable();
            qalaa_core::store::ensure_demo_user(&pool).await?;
            tracing::warn!("DEMO MODE: read only, outgoing connections and workers are off");
            // A first start of an empty demo fills itself; a panel that has real users never does.
            if demo::seed::is_empty(&pool).await? && demo::seed::is_demo_database(&pool).await? {
                let r = demo::seed::seed(&pool, &vault, qalaa_core::clock::now_secs())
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
                + qalaa_core::stack::store::fail_interrupted(&pool).await?
        };
        if stale > 0 {
            tracing::warn!(
                "{stale} deploy(s) were interrupted by the last stop and are marked failed"
            );
        }

        web::announce_setup_token(&pool, &bind).await?;

        let demo = cfg.demo;
        let alerts = if demo {
            web::Alerts::disabled()
        } else {
            web::Alerts::from_env()
        };
        let state = AppState::new(pool.clone(), vault, cfg).with_alerts(alerts);
        state.load_appearance().await?;
        // The workers reach servers, S3 and webhooks: none of them starts in the demo.
        if !demo {
            state
                .tasks
                .job("reconcile", web::reconcile_interrupted(state.clone()));
            web::resume_deliveries(state.clone()).await?;
            web::start_build_worker(state.clone()).await?;
            web::start_backup_worker(state.clone()).await?;
            web::start_monitor_worker(state.clone()).await?;
            web::start_ops_worker(state.clone()).await?;
            web::start_recovery_worker(state.clone()).await?;
        }
        if demo {
            let st = state.clone();
            state.tasks.worker("demo refresh", move || {
                demo::tasks::run(st.pool.clone(), st.vault.clone())
            });
        }
        let tasks = state.tasks.clone();
        let stopper = tasks.clone();
        let app = web::app(state);

        tracing::info!("listening on {addr}");
        let (stopping, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop_signal().await;
            stopper.stop();
            tracing::info!("stopping: no new requests or jobs are accepted");
            // The receiver is gone only when serving has already ended.
            let _ = stopping.send(());
        });
        // Resolves only when another process took the database while this one was cut off.
        // Leaving this function ends the workers with the runtime.
        let lock_lost = async {
            match lock {
                Some(conn) => {
                    qalaa_core::db::hold_instance_lock(&url, conn, qalaa_core::db::LOCK_CHECK).await
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            served = serve => served?,
            () = lock_lost => return Err(
                "stopping: another Qalaa panel (or rotate-key) took this database while the \
                 connection to it was lost"
                    .into(),
            ),
            () = async {
                if stopped.await.is_err() {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(DRAIN).await;
            } => tracing::warn!("requests were still open after {DRAIN:?}: closing them"),
        }
        // A job that outlasts this is marked interrupted at the next start.
        if !tasks.drain(JOB_DRAIN).await {
            tracing::warn!("jobs were still running after {JOB_DRAIN:?}: stopping anyway");
        }
        if tokio::time::timeout(Duration::from_secs(2), pool.close())
            .await
            .is_err()
        {
            tracing::warn!("database connections were still in use at exit");
        }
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
        assert_eq!(
            parse_args(&args(&["reset-2fa", "--user", "boss"])),
            Cli::Reset2fa("boss".into())
        );
        for bad in [
            &["reset-2fa"][..],
            &["reset-2fa", "boss"],
            &["reset-2fa", "--user"],
            &["reset-2fa", "--user", "a", "b"],
        ] {
            assert!(matches!(parse_args(&args(bad)), Cli::Unknown(_)), "{bad:?}");
        }
        assert_eq!(
            parse_args(&args(&["reset-password", "--user", "boss"])),
            Cli::ForgotSignIn("boss".into())
        );
        assert!(matches!(
            parse_args(&args(&["reset-password", "boss"])),
            Cli::Unknown(_)
        ));
        let rotate = |check| Cli::RotateKey {
            old_file: "o".into(),
            new_file: "n".into(),
            check,
        };
        assert_eq!(
            parse_args(&args(&["rotate-key", "--old-file", "o", "--new-file", "n"])),
            rotate(false)
        );
        assert_eq!(
            parse_args(&args(&[
                "rotate-key",
                "--check",
                "--new-file",
                "n",
                "--old-file",
                "o"
            ])),
            rotate(true)
        );
        for bad in [
            &["rotate-key"][..],
            &["rotate-key", "--old-file", "o"],
            &["rotate-key", "--old-file", "o", "--new-file"],
            &[
                "rotate-key",
                "--old-file",
                "o",
                "--new-file",
                "n",
                "--check",
                "--check",
            ],
            &[
                "rotate-key",
                "--old-file",
                "o",
                "--old-file",
                "p",
                "--new-file",
                "n",
            ],
            &["rotate-key", "--old-file", "o", "--new-file", "n", "extra"],
        ] {
            assert!(matches!(parse_args(&args(bad)), Cli::Unknown(_)), "{bad:?}");
        }
        assert_eq!(parse_args(&args(&["--healthcheck"])), Cli::Healthcheck);
        assert!(matches!(
            parse_args(&args(&["--healthcheck", "x"])),
            Cli::Unknown(_)
        ));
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
    // Dropping the runtime would wait for blocking tasks of a half-done job.
    std::process::exit(0);
}

#[cfg(not(feature = "ssr"))]
fn main() {}
