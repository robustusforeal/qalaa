#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The panel binary on a real database: a second one on the same database changes nothing and
//! says why, and SIGTERM stops the first one cleanly.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use sqlx::{Connection, PgConnection};

const KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

fn panel(url: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_qalaa-web"));
    c.env("QALAA_DATABASE_URL", url)
        .env("QALAA_SECRET_KEY", KEY)
        .env("QALAA_BIND", "127.0.0.1:0")
        .env("QALAA_LOG_FORMAT", "text")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn wait_until_listening(child: &mut Child) {
    let out = child.stdout.take().unwrap();
    let mut lines = BufReader::new(out).lines();
    let found = lines.any(|l| l.unwrap().contains("listening on"));
    assert!(found, "the panel stopped before it listened");
    // Keep the pipe drained so that logging never blocks.
    std::thread::spawn(move || lines.for_each(drop));
}

#[tokio::test]
#[ignore = "needs Postgres: set QALAA_TEST_DATABASE_URL"]
async fn a_second_panel_and_a_rotation_are_refused_while_one_runs() {
    let base = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
    let name = format!("qalaa_instance_{}", std::process::id());
    let mut admin = PgConnection::connect(&base).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let url = format!("{}/{name}", base.rsplit_once('/').unwrap().0);

    let mut first = panel(&url).spawn().unwrap();
    wait_until_listening(&mut first);

    let second = panel(&url).output().unwrap();
    let keys = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("old"), KEY).unwrap();
    std::fs::write(
        keys.join("new"),
        "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=",
    )
    .unwrap();
    let rotation = panel(&url)
        .args(["rotate-key", "--old-file"])
        .arg(keys.join("old"))
        .arg("--new-file")
        .arg(keys.join("new"))
        .output()
        .unwrap();

    // SIGTERM ends it cleanly and well within Docker's 10 seconds.
    let asked = std::time::Instant::now();
    let kill = Command::new("kill").arg(first.id().to_string()).status();
    assert!(kill.unwrap().success());
    let exit = loop {
        if let Some(status) = first.try_wait().unwrap() {
            break Some(status);
        }
        if asked.elapsed().as_secs() >= 9 {
            first.kill().unwrap();
            first.wait().unwrap();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    std::fs::remove_dir_all(keys).unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {name} WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .unwrap();

    assert!(exit.is_some_and(|s| s.success()), "SIGTERM: {exit:?}");
    for out in [second, rotation] {
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("is using this database"), "{err}");
    }
}
