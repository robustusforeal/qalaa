//! The daily audit export: rows since the last export go into one gzip JSONL file whose
//! header holds the hash of the previous file, the file is encrypted and uploaded under
//! `audit/`, read back and checked, and only then may old rows leave the database (the
//! prune is a separate step, done by a database function that refuses anything that is not
//! inside a verified export). Run once a day by the backup worker, or by the Owner or an
//! Admin from the status page.

use qalaa_core::audit::Outcome;
use qalaa_core::backup::chain::{self, GENESIS};
use qalaa_core::backup::job::Failed;
use qalaa_core::backup::records::{
    self as backups, ExportRow, NewExport, StorageConfig, audit_context, audit_object_key,
};
use qalaa_core::backup::store::{UploadSession, download_decrypted};
use qalaa_core::digest::sha256_hex;
use tokio::sync::mpsc;

use crate::web::actions;
use crate::web::backups::s3::S3Store;
use crate::web::common::audit;
use crate::web::monitoring::alerts::{self, FailureAlert, Kind};
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

/// A row younger than this is left for the next run: it may belong to a transaction that
/// started before a later row but has not committed yet.
const QUIET_SECS: i64 = 300;
const MAX_ROWS: i64 = 50_000;
const MAX_FILES_PER_RUN: usize = 20;
/// Rows stay in the database this long, and are pruned only after a verified export.
const KEEP_DAYS: i32 = 365;
const DAY: i64 = 86_400;

fn fail(detail: impl std::fmt::Display) -> Failed {
    Failed {
        code: "export_failed",
        detail: detail.to_string(),
    }
}

/// Runs one export pass if one is due (or `force`). Never panics; every failure is
/// recorded, audited and mailed.
#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
pub async fn run(st: &AppState, force: bool) {
    let cfg = match backups::load_storage(&st.pool, &st.vault).await {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            tracing::error!("audit export: storage settings could not be read: {e}");
            return;
        }
    };
    let now = now_secs();
    match backups::claim_audit_export(&st.pool, now, now + DAY, force).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::error!("audit export: claim failed: {e}");
            return;
        }
    }
    match export_all(st, &cfg, now).await {
        Ok(files) => {
            if let Err(e) = backups::set_audit_error(&st.pool, None).await {
                tracing::error!("audit export: status not saved: {e}");
            }
            if files > 0 {
                audit(
                    st,
                    None,
                    actions::AUDIT_EXPORT,
                    "audit-export",
                    Outcome::Success,
                    serde_json::json!({ "files": files }),
                )
                .await;
            }
        }
        Err(f) => {
            tracing::error!("audit export failed: {}: {}", f.code, f.detail);
            if let Err(e) = backups::set_audit_error(&st.pool, Some(f.code)).await {
                tracing::error!("audit export: status not saved: {e}");
            }
            audit(
                st,
                None,
                actions::AUDIT_EXPORT,
                "audit-export",
                Outcome::Failure,
                serde_json::json!({ "code": f.code }),
            )
            .await;
            alerts::spawn_failure(
                st,
                FailureAlert {
                    kind: Kind::AuditExportFailed,
                    app_id: uuid::Uuid::nil(),
                    app: "audit".to_owned(),
                    server: "-".to_owned(),
                    digest: "-".to_owned(),
                    code: f.code.to_owned(),
                    error: f.detail,
                },
                Vec::new(),
            );
        }
    }
}

async fn export_all(st: &AppState, cfg: &StorageConfig, now: i64) -> Result<u32, Failed> {
    let store = S3Store::connect(cfg).await.map_err(fail)?;
    let retain = cfg.view.object_lock_days.map(|d| now + i64::from(d) * DAY);
    let mut files = 0u32;
    for _ in 0..MAX_FILES_PER_RUN {
        let last = backups::last_export(&st.pool).await.map_err(fail)?;
        if let Some(l) = last.as_ref().filter(|l| l.verified_at.is_none()) {
            verify(st, &store, l).await?;
        }
        let after = last.as_ref().map_or(0, |l| l.last_id);
        let prev = last
            .as_ref()
            .map_or(GENESIS, |l| l.file_sha256.as_str())
            .to_owned();
        let rows = backups::audit_rows_after(&st.pool, after, QUIET_SECS, MAX_ROWS)
            .await
            .map_err(fail)?;
        if rows.is_empty() {
            break;
        }
        let file = chain::build(&rows, &prev, now).map_err(fail)?;
        let (first, lastid) = (file.header.first_id, file.header.last_id);
        let key = audit_object_key(first, lastid, now);
        let mut up = UploadSession::new(
            &store,
            &key,
            retain,
            &st.vault,
            &audit_context(first, lastid),
        );
        if let Err(e) = up.feed(&file.gz).await {
            up.abort().await;
            return Err(fail(e));
        }
        let stored = up.complete().await.map_err(fail)?;
        let id = backups::record_export(
            &st.pool,
            &NewExport {
                first_id: first,
                last_id: lastid,
                rows: i64::try_from(rows.len()).unwrap_or(i64::MAX),
                object_key: &key,
                file_sha256: &file.sha256,
                prev_sha256: &prev,
                stored_size: i64::try_from(stored.size).unwrap_or(i64::MAX),
                stored_sha256: &stored.sha256,
            },
        )
        .await
        .map_err(fail)?;
        let row = backups::last_export(&st.pool)
            .await
            .map_err(fail)?
            .filter(|r| r.id == id)
            .ok_or_else(|| fail("the export record was not found"))?;
        verify(st, &store, &row).await?;
        files += 1;
    }
    // A separate step, after the verified export. The database function writes its own
    // audit row and refuses anything not covered by a verified export.
    if let Err(e) = backups::prune_audit(&st.pool, KEEP_DAYS).await {
        tracing::error!("audit prune failed: {e}");
        audit(
            st,
            None,
            actions::AUDIT_EXPORT,
            "audit-export",
            Outcome::Failure,
            serde_json::json!({ "step": "prune" }),
        )
        .await;
    }
    Ok(files)
}

/// Reads the object back, decrypts it and checks it against what was exported. Only then
/// is the export marked verified.
async fn verify(st: &AppState, store: &S3Store, e: &ExportRow) -> Result<(), Failed> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
    let size = u64::try_from(e.stored_size).map_err(|_| fail("invalid stored size"))?;
    let ctx = audit_context(e.first_id, e.last_id);
    let collect = async {
        let mut all = Vec::new();
        while let Some(c) = rx.recv().await {
            all.extend(c);
        }
        all
    };
    let (res, plain) = tokio::join!(
        download_decrypted(
            store,
            &e.object_key,
            size,
            &e.stored_sha256,
            &st.vault,
            &ctx,
            tx
        ),
        collect
    );
    let bad = |detail: &str| Failed {
        code: "verify_failed",
        detail: detail.to_owned(),
    };
    res.map_err(|err| bad(&err.to_string()))?;
    if sha256_hex(&plain) != e.file_sha256 {
        return Err(bad("the stored file does not match its hash"));
    }
    let (h, _) = chain::read(&plain).map_err(|err| bad(&err.to_string()))?;
    if h.first_id != e.first_id || h.last_id != e.last_id || h.prev_sha256 != e.prev_sha256 {
        return Err(bad("the stored header does not match the record"));
    }
    backups::mark_export_verified(&st.pool, e.id)
        .await
        .map_err(|err| bad(&err.to_string()))?;
    audit(
        st,
        None,
        actions::AUDIT_EXPORT_VERIFY,
        "audit-export",
        Outcome::Success,
        serde_json::json!({ "first_id": e.first_id, "last_id": e.last_id }),
    )
    .await;
    Ok(())
}
