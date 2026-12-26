//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::time::Duration;

use common::{new_app, pool};
use qalaa_core::cleanup::Every;
use qalaa_core::cleanup::store as cleanup_store;
use qalaa_core::jobs::store::{self as jobs_store, AddOutcome};
use qalaa_core::jobs::{JobInput, validate};
use qalaa_core::secchecks::store as security_store;
use qalaa_core::secchecks::{Check, Status};
use uuid::Uuid;

/// The tests share one job queue, so they run one at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const T0: i64 = 1_767_225_600;

fn spec(name: &str) -> qalaa_core::jobs::JobSpec {
    validate(
        &JobInput {
            name: name.into(),
            cron: "* * * * *".into(),
            timezone: "UTC".into(),
            command: "true".into(),
        },
        T0,
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_job_never_has_two_runs_at_once_and_a_failed_run_is_recorded() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM app_jobs")
        .execute(&pool)
        .await
        .unwrap();
    let (app, _server) = new_app(&pool, &[]).await;

    let AddOutcome::Added(job) = jobs_store::add_job(&pool, app, &spec("nightly"))
        .await
        .unwrap()
    else {
        panic!("not added");
    };
    assert_eq!(
        jobs_store::add_job(&pool, app, &spec("nightly"))
            .await
            .unwrap(),
        AddOutcome::Duplicate
    );

    // Due now: the schedule queues one run and moves the job to its next slot.
    sqlx::query("UPDATE app_jobs SET next_run_at = now() - interval '1 minute' WHERE id = $1")
        .bind(job)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        jobs_store::enqueue_due(&pool, T0 + 10 * 365 * 86_400)
            .await
            .unwrap(),
        1
    );
    // The button, while that run waits, is refused.
    assert!(
        !jobs_store::enqueue_now(&pool, app, job, Uuid::new_v4())
            .await
            .unwrap()
    );

    let claimed = jobs_store::claim_next(&pool).await.unwrap().unwrap();
    assert_eq!(claimed.job_id, job);
    assert!(jobs_store::claim_next(&pool).await.unwrap().is_none());
    // Still running: another slot is skipped, not piled up.
    sqlx::query("UPDATE app_jobs SET next_run_at = now() - interval '1 minute' WHERE id = $1")
        .bind(job)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        jobs_store::enqueue_due(&pool, T0 + 10 * 365 * 86_400)
            .await
            .unwrap(),
        0
    );

    assert!(
        jobs_store::finish_run(&pool, claimed.run_id, Some(3), "boom", None)
            .await
            .unwrap()
    );
    let runs = jobs_store::list_runs(&pool, job, 5).await.unwrap();
    assert_eq!(runs[0].status, "failed");
    assert_eq!(runs[0].exit_code, Some(3));
    assert_eq!(runs[0].output, "boom");
    // A run that already finished cannot be finished again.
    assert!(
        !jobs_store::finish_run(&pool, claimed.run_id, Some(0), "", None)
            .await
            .unwrap()
    );
    // Now the button works again.
    assert!(
        jobs_store::enqueue_now(&pool, app, job, Uuid::new_v4())
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn one_cleanup_runs_at_a_time_and_the_schedule_is_handed_out_once() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let (_app, server) = new_app(&pool, &[]).await;

    let first = cleanup_store::begin_run(&pool, server, "manual", None)
        .await
        .unwrap();
    assert!(first.is_some());
    assert!(
        cleanup_store::begin_run(&pool, server, "schedule", None)
            .await
            .unwrap()
            .is_none()
    );
    let done = cleanup_store::Outcome {
        freed_bytes: 1234,
        images_removed: 2,
        containers_removed: 1,
        cache_pruned: true,
    };
    assert!(
        cleanup_store::finish_run(&pool, first.unwrap(), &done, None)
            .await
            .unwrap()
    );
    let runs = cleanup_store::list_runs(&pool, server, 5).await.unwrap();
    assert_eq!(runs[0].freed_bytes, Some(1234));
    assert!(
        cleanup_store::begin_run(&pool, server, "manual", None)
            .await
            .unwrap()
            .is_some()
    );

    assert!(
        cleanup_store::set_settings(&pool, server, Some((Every::Daily, 3)), T0)
            .await
            .unwrap()
    );
    let s = cleanup_store::get_settings(&pool, server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((s.every, s.at_hour), (Every::Daily, 3));
    let due = cleanup_store::take_due(&pool, s.next_run_at + 1)
        .await
        .unwrap();
    assert!(due.contains(&server));
    assert!(
        !cleanup_store::take_due(&pool, s.next_run_at + 1)
            .await
            .unwrap()
            .contains(&server)
    );
    assert!(
        cleanup_store::set_settings(&pool, server, None, T0)
            .await
            .unwrap()
    );
    assert!(
        cleanup_store::get_settings(&pool, server)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn security_results_report_only_a_pass_to_warn_turn() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let (_app, server) = new_app(&pool, &[]).await;
    let check = |id: &'static str, status| Check {
        id,
        status,
        detail: String::new(),
    };

    // The first run has nothing to compare with.
    let turned = security_store::save(
        &pool,
        server,
        &[
            check("updates", Status::Pass),
            check("docker", Status::Warn),
        ],
    )
    .await
    .unwrap();
    assert!(turned.is_empty());
    let turned = security_store::save(
        &pool,
        server,
        &[
            check("updates", Status::Warn),
            check("docker", Status::Warn),
        ],
    )
    .await
    .unwrap();
    assert_eq!(turned, ["updates"]);
    let stored = security_store::load(&pool, server).await.unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        security_store::due_servers(&pool, T0 + 20 * 365 * 86_400)
            .await
            .unwrap()
            .contains(&server)
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_deploy_waits_for_a_running_job_and_marks_one_it_has_to_stop() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM app_jobs")
        .execute(&pool)
        .await
        .unwrap();
    let (app, _server) = new_app(&pool, &[]).await;
    let AddOutcome::Added(job) = jobs_store::add_job(&pool, app, &spec("import"))
        .await
        .unwrap()
    else {
        panic!("not added");
    };
    let start = || async {
        assert!(
            jobs_store::enqueue_now(&pool, app, job, Uuid::new_v4())
                .await
                .unwrap()
        );
        jobs_store::claim_next(&pool).await.unwrap().unwrap().run_id
    };
    let wait = |ms| {
        jobs_store::wait_before_stop(
            &pool,
            app,
            Duration::from_millis(ms),
            Duration::from_millis(20),
        )
    };
    let code = |run| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT error_code FROM app_job_runs WHERE id = $1",
            )
            .bind(run)
            .fetch_one(pool)
            .await
            .unwrap()
        }
    };

    // It ends in time: nothing is marked.
    let run = start().await;
    let finish = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        jobs_store::finish_run(&pool, run, Some(0), "", None)
            .await
            .unwrap();
    };
    let (marked, ()) = tokio::join!(wait(5_000), finish);
    assert_eq!(marked.unwrap(), 0);
    assert_eq!(code(run).await, None);

    // It does not: the run keeps the reason when its own end arrives.
    let run = start().await;
    assert_eq!(wait(50).await.unwrap(), 1);
    jobs_store::finish_run(&pool, run, Some(137), "cut", None)
        .await
        .unwrap();
    assert_eq!(code(run).await.as_deref(), Some("stopped_by_deploy"));
}
