//! Every migration applies to an empty database, applying twice changes nothing, and the
//! file numbers are consistent. The database part runs against a real Postgres: set
//! QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-core -- --ignored`. It works in a
//! schema of its own that it drops at the end, so the shared tables are never touched.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;

use qalaa_core::db;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

fn migration_files() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .expect("migrations dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "sql"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&p).expect("read migration"))
        })
        .collect();
    files.sort();
    files
}

/// The tables the migrations create, read from their `CREATE TABLE` and `DROP TABLE` lines.
fn expected_tables(files: &[(String, String)]) -> BTreeSet<String> {
    let name_of = |rest: &str| {
        let rest = rest.trim_start();
        let rest = rest.strip_prefix("IF NOT EXISTS ").unwrap_or(rest);
        let rest = rest.strip_prefix("IF EXISTS ").unwrap_or(rest);
        rest.split(|c: char| c.is_whitespace() || c == '(' || c == ';')
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let mut tables = BTreeSet::new();
    for (_, sql) in files {
        for line in sql.lines().map(str::trim_start) {
            if let Some(rest) = line.strip_prefix("CREATE TABLE ") {
                tables.insert(name_of(rest));
            } else if let Some(rest) = line.strip_prefix("DROP TABLE ") {
                tables.remove(&name_of(rest));
            }
        }
    }
    tables
}

#[test]
fn migration_numbers_are_unique_and_strictly_increasing() {
    let files = migration_files();
    assert!(files.len() > 30, "found {} migration files", files.len());
    let mut last = 0u32;
    for (name, _) in &files {
        let (number, rest) = name.split_once('_').expect("NNNN_name.sql");
        assert!(
            number.len() == 4 && number.bytes().all(|b| b.is_ascii_digit()),
            "{name}: the number is four digits"
        );
        assert!(
            rest.ends_with(".sql") && rest.len() > 4,
            "{name}: needs a name after the number"
        );
        let n: u32 = number.parse().unwrap();
        assert!(n > last, "{name}: number {n} is not above {last}");
        last = n;
    }
}

async fn tables_in(pool: &PgPool, schema: &str) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = $1 AND tablename <> '_sqlx_migrations'",
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .collect()
}

async fn applied(pool: &PgPool) -> Vec<(i64, Vec<u8>)> {
    sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Foreign keys that no whole index (not a partial one) starts with.
const UNINDEXED_FOREIGN_KEYS: &str = "
    SELECT c.conname::text FROM pg_constraint c
     WHERE c.contype = 'f' AND c.connamespace = $1::regnamespace
       AND NOT EXISTS (
           SELECT 1 FROM pg_index i
            WHERE i.indrelid = c.conrelid AND i.indpred IS NULL
              AND (i.indkey::int2[])[0:cardinality(c.conkey) - 1] @> c.conkey)
     ORDER BY 1";

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn every_migration_applies_to_an_empty_schema_and_twice_changes_nothing() {
    let admin = common::pool().await;
    let schema = format!("qalaa_mig_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();

    let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
    let opts = PgConnectOptions::from_str(&url)
        .unwrap()
        .options([("search_path", schema.as_str())]);
    let fresh = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .unwrap();

    let first = db::migrate(&fresh).await;
    let after_first = (tables_in(&admin, &schema).await, applied(&fresh).await);
    let unindexed: Vec<String> = sqlx::query_scalar(UNINDEXED_FOREIGN_KEYS)
        .bind(&schema)
        .fetch_all(&admin)
        .await
        .unwrap();
    let second = db::migrate(&fresh).await;
    let after_second = (tables_in(&admin, &schema).await, applied(&fresh).await);

    fresh.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();

    first.expect("the migrations apply to an empty schema");
    second.expect("the migrations apply a second time");
    let files = migration_files();
    assert_eq!(
        after_first.1.len(),
        files.len(),
        "one row per migration file"
    );
    assert_eq!(after_first.0, expected_tables(&files));
    assert_eq!(after_second, after_first, "a second run changes nothing");
    assert_eq!(
        unindexed,
        Vec::<String>::new(),
        "foreign keys without an index: add one, or name the exception here"
    );
}
