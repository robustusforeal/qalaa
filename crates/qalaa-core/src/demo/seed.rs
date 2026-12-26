//! Wipes the demo data and writes it again: servers, apps, backups, monitors, 30 days of
//! samples and activity. Every secret is random and sealed with the panel's vault at seed
//! time; none is written in the source. Refuses nothing by itself: callers check
//! `is_demo_database` first, because this deletes what the panel holds.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::canned;
use super::content::{self, AppState};
use super::fleet::Fleet;
use super::wave::unit;
use crate::apps;
use crate::auth::crypto::SecretBox;
use crate::auth::token::random_bytes;
use crate::digest::{hex, sha256_hex};
use crate::monitor::hour_start;
use crate::store;

pub type SeedError = Box<dyn std::error::Error + Send + Sync>;
type Tx<'a> = Transaction<'a, Postgres>;

const DAY: i64 = 86_400;
const STEP: i64 = 300;
/// Same text as `backup/records.rs` uses for the storage keys (kept private there).
const STORAGE_AAD_ACCESS: &[u8] = b"backup-storage:access";
const STORAGE_AAD_SECRET: &[u8] = b"backup-storage:secret";
const WEBHOOK_AAD: &[u8] = b"alert-webhook";

/// What a seed wrote, for the tests and the log line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub servers: usize,
    pub apps: usize,
    pub domains: usize,
    pub targets: usize,
    pub backups: usize,
    pub deployments: usize,
    pub activity: usize,
    pub metric_rows: usize,
}

/// A random placeholder: 32 bytes, base64, different on every seed.
fn random_text() -> Result<String, SeedError> {
    Ok(STANDARD_NO_PAD.encode(random_bytes::<32>()?))
}

/// True when the database holds nothing a demo would destroy: no user but the demo viewer.
pub async fn is_demo_database(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let others: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE username <> $1")
        .bind(store::DEMO_USERNAME)
        .fetch_one(pool)
        .await?;
    Ok(others == 0)
}

/// True when no server exists yet, so a first start should seed.
pub async fn is_empty(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM servers")
        .fetch_one(pool)
        .await?;
    Ok(n == 0)
}

async fn wipe(tx: &mut Tx<'_>) -> Result<(), sqlx::Error> {
    // The audit log is append-only; its own prune switch lets this one transaction clear it.
    sqlx::query("SELECT set_config('qalaa.audit_prune', 'on', true)")
        .execute(&mut **tx)
        .await?;
    // One static statement per table, in an order the foreign keys allow.
    for sql in [
        "DELETE FROM audit_log",
        "DELETE FROM audit_exports",
        "DELETE FROM terminal_sessions",
        "DELETE FROM alert_state",
        "DELETE FROM alert_history",
        "DELETE FROM alert_webhook",
        "DELETE FROM alert_channels",
        "DELETE FROM backup_storage",
        "DELETE FROM status_page",
        "DELETE FROM registries",
        "DELETE FROM metrics",
        "DELETE FROM metrics_hourly",
        "DELETE FROM apps",
        "DELETE FROM servers",
    ] {
        sqlx::query(sql).execute(&mut **tx).await?;
    }
    Ok(())
}

struct AppRow {
    id: Uuid,
    name: &'static str,
    server: Uuid,
}

async fn seed_servers(tx: &mut Tx<'_>, now: i64) -> Result<Vec<(Uuid, String)>, SeedError> {
    let mut servers: Vec<(Uuid, String)> = Vec::new();
    for s in &content::SERVERS {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO servers (id, name, host, port, ssh_user, host_key_fingerprint, ssh_key_path, created_at)
             VALUES ($1, $2, $3, 22, 'deploy', $4, 'none', to_timestamp($5::float8))",
        )
        .bind(id)
        .bind(s.name)
        .bind(format!("{}.{}", s.name, content::DOMAIN))
        .bind(format!("SHA256:{}", STANDARD_NO_PAD.encode(random_bytes::<32>()?)))
        .bind((now - 40 * DAY) as f64)
        .execute(&mut **tx)
        .await?;
        servers.push((id, s.name.to_owned()));
    }
    Ok(servers)
}

/// Apps with their deployments, domains and databases.
#[expect(
    clippy::too_many_lines,
    reason = "the steps of one operation, each failure handled where it happens"
)]
async fn seed_apps(
    tx: &mut Tx<'_>,
    vault: &SecretBox,
    now: i64,
    servers: &[(Uuid, String)],
    rep: &mut Report,
) -> Result<Vec<AppRow>, SeedError> {
    let mut app_rows: Vec<AppRow> = Vec::new();
    for a in &content::APPS {
        let id = Uuid::new_v4();
        let server = servers[a.server].0;
        let n = 2 + (sha256_hex(a.name).as_bytes()[0] % 3) as usize;
        let digests: Vec<String> = (0..n)
            .map(|i| format!("sha256:{}", sha256_hex(format!("{}:{i}", a.name))))
            .collect();
        let last_ok = if a.state == AppState::Running {
            n - 1
        } else {
            n - 2
        };
        let container = format!("{}-{}", a.name, &digests[last_ok][7..15]);
        let env = vec![
            ("APP_ENV".to_owned(), "demo".to_owned()),
            ("SESSION_KEY".to_owned(), random_text()?),
            (
                "DATABASE_URL".to_owned(),
                format!(
                    "postgres://app:{}@db.{}:5432/app",
                    random_text()?,
                    content::DOMAIN
                ),
            ),
        ];
        let env_enc = apps::seal_env(vault, id, &env)?;
        sqlx::query(
            "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, health_path,
                               env_enc, current_container, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, '/health', $7, $8, to_timestamp($9::float8))",
        )
        .bind(id)
        .bind(a.name)
        .bind(server)
        .bind(format!("registry.{}/demo/{}", content::DOMAIN, a.name))
        .bind(&digests[last_ok])
        .bind(i32::from(a.port))
        .bind(env_enc)
        .bind(&container)
        .bind((now - 35 * DAY) as f64)
        .execute(&mut **tx)
        .await?;
        for (name, _) in &env {
            sqlx::query(
                "INSERT INTO app_env_meta (app_id, name, changed_at) VALUES ($1, $2, to_timestamp($3::float8))",
            )
            .bind(id)
            .bind(name)
            .bind((now - 20 * DAY) as f64)
            .execute(&mut **tx)
            .await?;
        }
        for (i, digest) in digests.iter().enumerate() {
            let newest = i == n - 1;
            let status = match (newest, a.state) {
                (true, AppState::Failed) => "failed",
                (true, AppState::Deploying) => "running",
                _ => "succeeded",
            };
            let at = if newest && a.state == AppState::Deploying {
                now - 45
            } else {
                now - (28 - 9 * i as i64) * DAY / 2 - 3 * 3600
            };
            let ok = status == "succeeded";
            let done = status != "running";
            sqlx::query(
                "INSERT INTO deployments (id, app_id, digest, status, idempotency_key, container, error_code,
                                          error, logs, created_at, started_at, finished_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10::float8),
                         to_timestamp($10::float8), CASE WHEN $11::bool THEN to_timestamp($10::float8 + 40) END)",
            )
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(digest)
            .bind(status)
            .bind(format!("seed-{}-{i}", a.name))
            .bind(ok.then(|| format!("{}-{}", a.name, &digest[7..15])))
            .bind((status == "failed").then_some("health_timeout"))
            .bind((status == "failed").then_some("the new container did not pass its health check"))
            .bind(done.then(|| canned::deploy_log(a.name, digest, ok)))
            .bind(at as f64)
            .bind(done)
            .execute(&mut **tx)
            .await?;
            rep.deployments += 1;
        }
        if a.domain {
            sqlx::query(
                "INSERT INTO domains (id, app_id, hostname, verified, verified_at, created_at)
                 VALUES ($1, $2, $3, true, to_timestamp($4::float8), to_timestamp($4::float8))",
            )
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(format!("{}.{}", a.name, content::DOMAIN))
            .bind((now - 30 * DAY) as f64)
            .execute(&mut **tx)
            .await?;
            rep.domains += 1;
        }
        if let Some(engine) = a.database {
            sqlx::query(
                "INSERT INTO managed_databases (app_id, engine, container, status) VALUES ($1, $2, $3, 'running')",
            )
            .bind(id)
            .bind(engine.as_str())
            .bind(format!("{}-db", a.name))
            .execute(&mut **tx)
            .await?;
        }
        app_rows.push(AppRow {
            id,
            name: a.name,
            server,
        });
    }
    Ok(app_rows)
}

fn app_of<'a>(rows: &'a [AppRow], name: &str) -> Option<&'a AppRow> {
    rows.iter().find(|a| a.name == name)
}

async fn seed_backups(
    tx: &mut Tx<'_>,
    vault: &SecretBox,
    now: i64,
    app_rows: &[AppRow],
    rep: &mut Report,
) -> Result<(), SeedError> {
    sqlx::query(
        "INSERT INTO backup_storage (endpoint, region, bucket, path_style, access_key_enc, secret_key_enc, object_lock_days)
         VALUES ($1, 'demo-1', 'demo-backups', true, $2, $3, 30)",
    )
    .bind(format!("https://s3.{}", content::DOMAIN))
    .bind(vault.seal(random_text()?.as_bytes(), STORAGE_AAD_ACCESS)?)
    .bind(vault.seal(random_text()?.as_bytes(), STORAGE_AAD_SECRET)?)
    .execute(&mut **tx)
    .await?;
    for t in &content::TARGETS {
        let Some(app) = app_of(app_rows, t.app) else {
            continue;
        };
        let target = Uuid::new_v4();
        let is_volume = t.kind == "volume";
        sqlx::query(
            "INSERT INTO backup_targets (id, app_id, server_id, name, kind, container, db_name, db_user,
                                         password_env, volume, frequency, at_hour, retention, next_run_at,
                                         drill_enabled, next_drill_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 2, 30, to_timestamp($12::float8),
                     $13, to_timestamp($14::float8), to_timestamp($15::float8))",
        )
        .bind(target)
        .bind(app.id)
        .bind(app.server)
        .bind(t.name)
        .bind(t.kind)
        .bind((!is_volume).then(|| format!("{}-db", t.app)))
        .bind((!is_volume).then_some("app"))
        .bind((!is_volume).then_some("app"))
        .bind((!is_volume).then_some("DB_PASSWORD"))
        .bind(is_volume.then(|| format!("{}_data", t.app)))
        .bind(if t.hourly { "hourly" } else { "daily" })
        .bind((now + 3 * 3600) as f64)
        .bind(!is_volume)
        .bind((now + 3 * DAY) as f64)
        .bind((now - 30 * DAY) as f64)
        .execute(&mut **tx)
        .await?;
        rep.targets += 1;
        let (count, every) = if t.hourly { (48, 3600) } else { (30, DAY) };
        let anchor = if t.hourly {
            hour_start(now) + 600
        } else {
            now - now.rem_euclid(DAY) + 2 * 3600
        };
        for k in 0..count {
            let at = anchor - k * every;
            if at > now {
                continue;
            }
            let failed = t.failing && k < 2;
            let size = 80_000_000 + (unit(7, at) * 9_000_000.0) as i64 + (count - k) * 120_000;
            sqlx::query(
                "INSERT INTO backups (id, target_id, status, trigger, object_key, size_bytes, sha256, error_code,
                                      error_detail, created_at, started_at, finished_at)
                 VALUES ($1, $2, $3, 'schedule', $4, $5, $6, $7, $8, to_timestamp($9::float8),
                         to_timestamp($9::float8), to_timestamp($9::float8 + 90))",
            )
            .bind(Uuid::new_v4())
            .bind(target)
            .bind(if failed { "failed" } else { "succeeded" })
            .bind((!failed).then(|| format!("demo/{}/{}/{at}.dump", t.app, t.name)))
            .bind((!failed).then_some(size))
            .bind((!failed).then(|| sha256_hex(format!("{}{}{at}", t.app, t.name))))
            .bind(failed.then_some("dump_failed"))
            .bind(failed.then_some("the dump command exited with status 1"))
            .bind(at as f64)
            .execute(&mut **tx)
            .await?;
            rep.backups += 1;
        }
        if !is_volume {
            for w in 0..4 {
                let at = now - (w * 7 + 1) * DAY;
                sqlx::query(
                    "INSERT INTO backup_drills (id, target_id, status, trigger, rows_checked, created_at,
                                                started_at, finished_at)
                     VALUES ($1, $2, 'passed', 'schedule', $3, to_timestamp($4::float8),
                             to_timestamp($4::float8), to_timestamp($4::float8 + 120))",
                )
                .bind(Uuid::new_v4())
                .bind(target)
                .bind(12_000 + w * 340)
                .bind(at as f64)
                .execute(&mut **tx)
                .await?;
            }
        }
    }
    Ok(())
}

/// The alert rule, its history, the channels and the webhook.
async fn seed_alerts(
    tx: &mut Tx<'_>,
    vault: &SecretBox,
    now: i64,
    servers: &[(Uuid, String)],
    app_rows: &[AppRow],
) -> Result<(), SeedError> {
    let rule_id = health_rule(tx).await?;
    let failing = app_of(app_rows, content::failing_app()).map(|a| (a.id, a.name));
    if let Some((id, name)) = failing {
        let since = now - 3 * DAY;
        sqlx::query(
            "INSERT INTO alert_state (rule_id, target, breach_since, firing, last_fired_at)
             VALUES ($1, $2, $3, true, $3)",
        )
        .bind(rule_id)
        .bind(format!("app:{id}"))
        .bind(since)
        .execute(&mut **tx)
        .await?;
        history(
            tx,
            rule_id,
            "firing",
            "app_health_ok",
            "critical",
            &format!("app:{id}"),
            name,
            0.0,
            1.0,
            since,
        )
        .await?;
    }
    for k in 0..7 {
        let s = &servers[(k * 5 + 1) % servers.len()];
        let at = now - (3 + k as i64 * 4) * DAY;
        let metric = ["cpu_pct", "mem_pct", "disk_pct"][k % 3];
        let value = 91.0 + unit(3, at) * 6.0;
        let target = format!("server:{}", s.0);
        history(
            tx, rule_id, "firing", metric, "warning", &target, &s.1, value, 90.0, at,
        )
        .await?;
        history(
            tx,
            rule_id,
            "resolved",
            metric,
            "warning",
            &target,
            &s.1,
            52.0,
            90.0,
            at + 2400,
        )
        .await?;
    }
    for (kind, secret, chat, on) in [
        (
            "slack",
            format!(
                "https://hooks.{}/services/{}",
                content::DOMAIN,
                hex(&random_bytes::<12>()?)
            ),
            "",
            true,
        ),
        (
            "discord",
            format!(
                "https://chat.{}/hooks/{}",
                content::DOMAIN,
                hex(&random_bytes::<12>()?)
            ),
            "",
            true,
        ),
        ("telegram", random_text()?, "demo-chat", false),
    ] {
        sqlx::query("INSERT INTO alert_channels (kind, secret_enc, chat_id, enabled) VALUES ($1, $2, $3, $4)")
            .bind(kind)
            .bind(vault.seal(secret.as_bytes(), format!("alert-channel:{kind}").as_bytes())?)
            .bind(chat)
            .bind(on)
            .execute(&mut **tx)
            .await?;
    }
    sqlx::query("INSERT INTO alert_webhook (url, secret_enc, enabled) VALUES ($1, $2, true)")
        .bind(format!("https://alerts.{}/hook", content::DOMAIN))
        .bind(vault.seal(&random_bytes::<32>()?, WEBHOOK_AAD)?)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn seed_status_page(tx: &mut Tx<'_>, now: i64, app_rows: &[AppRow]) -> Result<(), SeedError> {
    sqlx::query("INSERT INTO status_page (enabled, slug, title) VALUES (true, $1, $2)")
        .bind(content::STATUS_SLUG)
        .bind(content::STATUS_TITLE)
        .execute(&mut **tx)
        .await?;
    for (pos, name) in content::STATUS_APPS.iter().enumerate() {
        let Some(app) = app_of(app_rows, name) else {
            continue;
        };
        sqlx::query("INSERT INTO status_monitors (app_id, name, position) VALUES ($1, $2, $3)")
            .bind(app.id)
            .bind(*name)
            .bind(pos as i32)
            .execute(&mut **tx)
            .await?;
        for d in 0..90i64 {
            let ok = 288 - i32::from(unit(11 + pos as u64, d) < 0.04) * (2 + (d % 5) as i32);
            sqlx::query(
                "INSERT INTO status_daily (app_id, day, ok, total)
                 VALUES ($1, (to_timestamp($2::float8) AT TIME ZONE 'utc')::date, $3, 288)",
            )
            .bind(app.id)
            .bind((now - d * DAY) as f64)
            .bind(ok)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

/// Wipes and fills the demo. `now` is unix seconds.
pub async fn seed(pool: &PgPool, vault: &SecretBox, now: i64) -> Result<Report, SeedError> {
    store::ensure_demo_user(pool).await?;
    let mut tx = pool.begin().await?;
    wipe(&mut tx).await?;
    let mut rep = Report::default();

    // ---- servers
    let servers = seed_servers(&mut tx, now).await?;
    rep.servers = servers.len();

    let app_rows = seed_apps(&mut tx, vault, now, &servers, &mut rep).await?;
    rep.apps = app_rows.len();
    seed_backups(&mut tx, vault, now, &app_rows, &mut rep).await?;
    seed_alerts(&mut tx, vault, now, &servers, &app_rows).await?;
    seed_status_page(&mut tx, now, &app_rows).await?;

    // ---- activity
    rep.activity = activity(&mut tx, &content_resources(&servers, &app_rows), now).await?;

    // ---- 30 days of samples
    let app_list: Vec<(Uuid, String, Uuid)> = app_rows
        .iter()
        .map(|a| (a.id, a.name.to_owned(), a.server))
        .collect();
    let fleet = Fleet::new(&servers, &app_list);
    rep.metric_rows = backfill(&mut tx, &fleet, now).await?;

    tx.commit().await?;
    Ok(rep)
}

/// The built-in rule on app health; added again if someone deleted it.
async fn health_rule(tx: &mut Tx<'_>) -> Result<Uuid, sqlx::Error> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM alert_rules WHERE metric = 'app_health_ok' AND app_id IS NULL LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(id) = found {
        return Ok(id);
    }
    sqlx::query_scalar(
        "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs)
         VALUES ('app_health_ok', 'lt', 1, 120, 'critical', 900) RETURNING id",
    )
    .fetch_one(&mut **tx)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn history(
    tx: &mut Tx<'_>,
    rule: Uuid,
    event: &str,
    metric: &str,
    severity: &str,
    target: &str,
    label: &str,
    value: f64,
    threshold: f64,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO alert_history (at, event, rule_id, metric, severity, target, label, value, threshold)
         VALUES (to_timestamp($1::float8), $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(at as f64)
    .bind(event)
    .bind(rule)
    .bind(metric)
    .bind(severity)
    .bind(target)
    .bind(label)
    .bind(value)
    .bind(threshold)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn content_resources(servers: &[(Uuid, String)], apps: &[AppRow]) -> Vec<String> {
    apps.iter()
        .map(|a| format!("app:{}", a.name))
        .chain(servers.iter().map(|s| format!("server:{}", s.1)))
        .collect()
}

/// About four events a day for 30 days, oldest first so ids follow time.
async fn activity(tx: &mut Tx<'_>, resources: &[String], now: i64) -> Result<usize, sqlx::Error> {
    let total = 120usize;
    for k in 0..total {
        let at = now - 30 * DAY
            + (k as i64) * (30 * DAY / total as i64)
            + (unit(5, k as i64) * 3000.0) as i64;
        let action =
            content::ACTIVITY[(unit(1, k as i64) * content::ACTIVITY.len() as f64) as usize];
        let who = content::ACTORS[(unit(2, k as i64) * content::ACTORS.len() as f64) as usize];
        let resource = &resources[(unit(3, k as i64) * resources.len() as f64) as usize];
        let outcome = if unit(4, k as i64) < 0.07 {
            "failure"
        } else {
            "success"
        };
        sqlx::query(
            "INSERT INTO audit_log (at, actor_kind, actor_id, actor_role, action, resource, outcome)
             VALUES (to_timestamp($1::float8), 'user', $2, $3, $4, $5, $6)",
        )
        .bind(at as f64)
        .bind(who)
        .bind(if who == "lena" { "owner" } else { "admin" })
        .bind(action)
        .bind(resource)
        .bind(outcome)
        .execute(&mut **tx)
        .await?;
    }
    Ok(total)
}

const CHUNK: usize = 8000;

/// Raw samples for the last 48 hours, hourly rows for the 28 days before.
async fn backfill(tx: &mut Tx<'_>, fleet: &Fleet, now: i64) -> Result<usize, sqlx::Error> {
    let end = now - now.rem_euclid(STEP);
    let raw_from = end - 48 * 3600;
    let mut raw: Vec<(String, &'static str, f64, f64)> = Vec::new();
    let mut hourly: HashMap<(String, &'static str, i64), (f64, f64, i32)> = HashMap::new();
    let mut t = end - 30 * DAY;
    while t <= end {
        for s in &fleet.servers {
            for sm in s.samples(t, true, now) {
                let target = sm.entity.target(s.id);
                if t >= raw_from {
                    raw.push((target, sm.metric, t as f64, sm.value));
                } else {
                    let e = hourly
                        .entry((target, sm.metric, hour_start(t)))
                        .or_insert((0.0, 0.0, 0));
                    e.0 += sm.value;
                    e.1 = e.1.max(sm.value);
                    e.2 += 1;
                }
            }
        }
        t += STEP;
    }
    let rows = raw.len() + hourly.len();
    for part in raw.chunks(CHUNK) {
        sqlx::query(
            "INSERT INTO metrics (target, metric, at, value)
             SELECT t, m, to_timestamp(a), v FROM UNNEST($1::text[], $2::text[], $3::float8[], $4::float8[]) AS x(t, m, a, v)",
        )
        .bind(part.iter().map(|r| r.0.clone()).collect::<Vec<_>>())
        .bind(part.iter().map(|r| r.1).collect::<Vec<_>>())
        .bind(part.iter().map(|r| r.2).collect::<Vec<_>>())
        .bind(part.iter().map(|r| r.3).collect::<Vec<_>>())
        .execute(&mut **tx)
        .await?;
    }
    let hourly: Vec<_> = hourly.into_iter().collect();
    for part in hourly.chunks(CHUNK) {
        sqlx::query(
            "INSERT INTO metrics_hourly (target, metric, hour, avg_value, max_value, samples)
             SELECT t, m, to_timestamp(h), s / n, x, n
               FROM UNNEST($1::text[], $2::text[], $3::float8[], $4::float8[], $5::float8[], $6::int4[])
                    AS u(t, m, h, s, x, n)",
        )
        .bind(part.iter().map(|((t, _, _), _)| t.clone()).collect::<Vec<_>>())
        .bind(part.iter().map(|((_, m, _), _)| *m).collect::<Vec<_>>())
        .bind(part.iter().map(|((_, _, h), _)| *h as f64).collect::<Vec<_>>())
        .bind(part.iter().map(|(_, v)| v.0).collect::<Vec<_>>())
        .bind(part.iter().map(|(_, v)| v.1).collect::<Vec<_>>())
        .bind(part.iter().map(|(_, v)| v.2).collect::<Vec<_>>())
        .execute(&mut **tx)
        .await?;
    }
    Ok(rows)
}
