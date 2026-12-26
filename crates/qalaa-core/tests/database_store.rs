//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. No server or SSH is involved. Other tests share
//! the tables, so every check is about the rows this test made, and they are removed at the
//! end.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{drop_server, new_server, pool};
use qalaa_core::database::Engine;
use qalaa_core::database::store::{self as database_store, CreateOutcome, NewDatabase, Status};
use sqlx::PgPool;
use uuid::Uuid;

async fn create(
    pool: &PgPool,
    id: Uuid,
    name: &str,
    server_id: Uuid,
    engine: Engine,
) -> CreateOutcome {
    database_store::create(
        pool,
        &NewDatabase {
            id,
            name,
            engine,
            server_id,
            env_enc: b"sealed",
            container: name,
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_database_record_is_created_listed_marked_and_deleted() {
    let pool = pool().await;
    let server = new_server(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let (name_a, name_b) = (
        format!("dbt-{}-a", &tag[..12]),
        format!("dbt-{}-b", &tag[..12]),
    );
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());

    assert_eq!(
        create(&pool, a, &name_a, server, Engine::Postgres).await,
        CreateOutcome::Created
    );
    // The same name again is said to be a duplicate, and the first record is untouched.
    assert_eq!(
        create(&pool, Uuid::new_v4(), &name_a, server, Engine::Redis).await,
        CreateOutcome::DuplicateName
    );
    assert_eq!(
        create(
            &pool,
            Uuid::new_v4(),
            &format!("dbt-{}-c", &tag[..12]),
            Uuid::new_v4(),
            Engine::Mysql
        )
        .await,
        CreateOutcome::NoServer
    );
    assert_eq!(
        create(&pool, b, &name_b, server, Engine::Mysql).await,
        CreateOutcome::Created
    );

    let row = database_store::get(&pool, a).await.unwrap().unwrap();
    assert_eq!(row.name, name_a);
    assert_eq!(row.engine, Engine::Postgres);
    assert_eq!(row.server_id, server);
    assert_eq!(row.status, Status::Creating);
    assert!(!row.has_backup && row.error.is_none() && row.error_code.is_none());
    assert!(
        database_store::get(&pool, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );

    // Only this test's rows are looked at; the table is shared.
    let mine: Vec<_> = database_store::list(&pool)
        .await
        .unwrap()
        .into_iter()
        .filter(|d| d.server_id == server)
        .map(|d| (d.id, d.engine))
        .collect();
    assert_eq!(mine, vec![(a, Engine::Postgres), (b, Engine::Mysql)]);
    let ids = database_store::ids(&pool).await.unwrap();
    assert!(ids.contains(&a) && ids.contains(&b));
    assert!(database_store::is_database(&pool, a).await.unwrap());
    assert!(
        !database_store::is_database(&pool, Uuid::new_v4())
            .await
            .unwrap()
    );

    database_store::set_status(&pool, a, Status::Failed, Some("pull"), Some("no image"))
        .await
        .unwrap();
    let failed = database_store::get(&pool, a).await.unwrap().unwrap();
    assert_eq!(failed.status, Status::Failed);
    assert_eq!(failed.error_code.as_deref(), Some("pull"));
    assert_eq!(failed.error.as_deref(), Some("no image"));
    database_store::set_status(&pool, a, Status::Running, None, None)
        .await
        .unwrap();
    let running = database_store::get(&pool, a).await.unwrap().unwrap();
    assert_eq!(running.status, Status::Running);
    assert!(running.error_code.is_none() && running.error.is_none());
    // The other record kept its own status.
    assert_eq!(
        database_store::get(&pool, b).await.unwrap().unwrap().status,
        Status::Creating
    );
    // A missing id changes nothing and is not an error.
    database_store::set_status(&pool, Uuid::new_v4(), Status::Failed, None, None)
        .await
        .unwrap();

    // Deleting one leaves the other; a second delete and a missing id say false.
    assert!(database_store::delete(&pool, a).await.unwrap());
    assert!(!database_store::delete(&pool, a).await.unwrap());
    assert!(!database_store::delete(&pool, Uuid::new_v4()).await.unwrap());
    assert!(database_store::get(&pool, a).await.unwrap().is_none());
    assert!(!database_store::is_database(&pool, a).await.unwrap());
    assert!(database_store::is_database(&pool, b).await.unwrap());
    assert_eq!(
        database_store::get(&pool, b).await.unwrap().unwrap().name,
        name_b
    );

    drop_server(&pool, server).await;
}
