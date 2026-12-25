//! The backup and restore-drill state machines, independent of how the server is reached
//! and of which store is used. A backup either ends as one complete, verified-by-hash
//! object or leaves nothing in the store. A drill never touches a live database: the host
//! restores into a throwaway container of its own.

use tokio::sync::mpsc;

use super::host::BackupHost;
use super::spec::{DrillSpec, DumpSpec, RestoreSpec};
use super::store::{
    DownloadError, ObjectStore, UploadError, UploadSession, Uploaded, download_decrypted,
};
use crate::auth::crypto::SecretBox;

/// Why a job failed. The code is stable and stored with the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub code: &'static str,
    pub detail: String,
}

fn failed(code: &'static str, detail: impl Into<String>) -> Failed {
    Failed {
        code,
        detail: detail.into(),
    }
}

/// Codes a backup or drill can carry, for the UI to translate.
pub const CODES: &[&str] = &[
    "dump_failed",
    "dump_timeout",
    "upload_failed",
    "empty_dump",
    "no_backup",
    "backup_corrupt",
    "download_failed",
    "restore_failed",
    "restore_timeout",
    "check_failed",
    "unsupported",
    "interrupted",
    "invalid_config",
    "no_storage",
    "no_server",
    "export_failed",
    "verify_failed",
    "safety_failed",
    "volume_missing",
];

pub struct BackupRequest<'a> {
    pub spec: &'a DumpSpec,
    pub key: &'a str,
    /// Binds every encrypted frame to this backup.
    pub context: &'a [u8],
    pub retain_until: Option<i64>,
}

pub async fn run_backup<H: BackupHost, S: ObjectStore>(
    host: &H,
    store: &S,
    vault: &SecretBox,
    req: &BackupRequest<'_>,
) -> Result<Uploaded, Failed> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(4);
    let mut session = UploadSession::new(store, req.key, req.retain_until, vault, req.context);
    let mut plain_len = 0u64;
    let consume = async {
        // Moved in, so an error below drops it and the dump stops at its next write.
        let mut rx = rx;
        while let Some(chunk) = rx.recv().await {
            plain_len += chunk.len() as u64;
            session.feed(&chunk).await?;
        }
        Ok::<(), UploadError>(())
    };
    let (dumped, consumed) = tokio::join!(host.dump(req.spec, tx), consume);

    if let Err(e) = consumed {
        session.abort().await;
        return Err(failed("upload_failed", e.to_string()));
    }
    if let Err(e) = dumped {
        session.abort().await;
        let code = if e.volume_missing {
            "volume_missing"
        } else if e.timed_out {
            "dump_timeout"
        } else {
            "dump_failed"
        };
        return Err(failed(code, e.detail));
    }
    if plain_len == 0 {
        session.abort().await;
        return Err(failed("empty_dump", "the dump produced no data"));
    }
    session
        .complete()
        .await
        .map_err(|e| failed("upload_failed", e.to_string()))
}

pub struct StoredBackup<'a> {
    pub key: &'a str,
    pub size: u64,
    pub sha256: &'a str,
    pub context: &'a [u8],
}

/// Restores a stored backup on `host` and checks it. Returns the checked row count.
pub async fn run_drill<H: BackupHost, S: ObjectStore>(
    host: &H,
    store: &S,
    vault: &SecretBox,
    backup: &StoredBackup<'_>,
    spec: &DrillSpec,
) -> Result<i64, Failed> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(4);
    let (downloaded, restored) = tokio::join!(
        download_decrypted(
            store,
            backup.key,
            backup.size,
            backup.sha256,
            vault,
            backup.context,
            tx
        ),
        host.drill(spec, rx)
    );
    // The download error is the root cause unless it only says the host stopped reading.
    match downloaded {
        Ok(()) => {}
        Err(DownloadError::Receiver) => {}
        Err(e @ (DownloadError::Checksum | DownloadError::Crypto(_))) => {
            return Err(failed("backup_corrupt", e.to_string()));
        }
        Err(e @ DownloadError::Store(_)) => return Err(failed("download_failed", e.to_string())),
    }
    let report = restored.map_err(|e| {
        let code = if e.timed_out {
            "restore_timeout"
        } else {
            "restore_failed"
        };
        failed(code, e.detail)
    })?;
    if report.rows <= 0 {
        return Err(failed("check_failed", "the restored data has no rows"));
    }
    Ok(report.rows)
}

/// Reads the whole object, decrypting and checking the checksum, and throws the data away.
/// A restore starts only after this passed, because the checksum is known only at the end.
async fn verify_stored<S: ObjectStore>(
    store: &S,
    vault: &SecretBox,
    backup: &StoredBackup<'_>,
) -> Result<(), Failed> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
    let drain = async { while rx.recv().await.is_some() {} };
    let (res, ()) = tokio::join!(
        download_decrypted(
            store,
            backup.key,
            backup.size,
            backup.sha256,
            vault,
            backup.context,
            tx
        ),
        drain
    );
    match res {
        Ok(()) => Ok(()),
        Err(e @ (DownloadError::Checksum | DownloadError::Crypto(_))) => {
            Err(failed("backup_corrupt", e.to_string()))
        }
        Err(e) => Err(failed("download_failed", e.to_string())),
    }
}

/// Restores a stored backup into the live database. The object is verified end to end
/// first and nothing is sent to the host if that fails. Only the PostgreSQL restore is all
/// or nothing after that point (see `BackupHost::restore`).
pub async fn run_restore<H: BackupHost, S: ObjectStore>(
    host: &H,
    store: &S,
    vault: &SecretBox,
    backup: &StoredBackup<'_>,
    spec: &RestoreSpec,
) -> Result<(), Failed> {
    verify_stored(store, vault, backup).await?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>(4);
    let (downloaded, restored) = tokio::join!(
        download_decrypted(
            store,
            backup.key,
            backup.size,
            backup.sha256,
            vault,
            backup.context,
            tx
        ),
        host.restore(spec, rx)
    );
    restored.map_err(|e| {
        let code = if e.volume_missing {
            "volume_missing"
        } else if e.timed_out {
            "restore_timeout"
        } else {
            "restore_failed"
        };
        failed(code, e.detail)
    })?;
    // Verified a moment ago; this only fails if the object changed in between.
    match downloaded {
        Ok(()) | Err(DownloadError::Receiver) => Ok(()),
        Err(e) => Err(failed("backup_corrupt", e.to_string())),
    }
}

/// `safety` takes a fresh backup of the current data. The restore runs only if it
/// succeeded, and a failure is reported as `safety_failed` without touching the host.
pub async fn restore_with_safety<H: BackupHost, S: ObjectStore>(
    host: &H,
    store: &S,
    vault: &SecretBox,
    safety: impl std::future::Future<Output = Result<(), Failed>>,
    backup: &StoredBackup<'_>,
    spec: &RestoreSpec,
) -> Result<(), Failed> {
    safety
        .await
        .map_err(|f| failed("safety_failed", format!("{}: {}", f.code, f.detail)))?;
    run_restore(host, store, vault, backup, spec).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::super::host::{DrillReport, HostError};
    use super::super::spec::Kind;
    use super::super::store::fake::MemStore;
    use super::*;

    fn vault() -> SecretBox {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).unwrap();
        SecretBox::from_key_bytes(&k).unwrap()
    }

    fn dump_spec() -> DumpSpec {
        DumpSpec {
            kind: Kind::Postgres,
            container: "db".into(),
            db_name: "app".into(),
            db_user: "postgres".into(),
            password_env: String::new(),
            volume: String::new(),
            pause_container: None,
        }
    }

    fn drill_spec() -> DrillSpec {
        DrillSpec {
            kind: Kind::Postgres,
            run_id: "r1".into(),
            image: "postgres:16-alpine".into(),
            table: Some("users".into()),
        }
    }

    #[derive(Default)]
    struct FakeHost {
        chunks: Vec<Vec<u8>>,
        dump_result: Option<HostError>,
        drill_rows: i64,
        drill_error: Option<HostError>,
        restored: Mutex<Vec<u8>>,
        cleaned: Mutex<u32>,
        restore_error: Option<HostError>,
        /// Restore commands issued to the live database.
        live_restores: Mutex<u32>,
        live_bytes: Mutex<Vec<u8>>,
    }

    impl BackupHost for FakeHost {
        async fn dump(&self, _: &DumpSpec, out: mpsc::Sender<Vec<u8>>) -> Result<(), HostError> {
            for c in &self.chunks {
                out.send(c.clone())
                    .await
                    .map_err(|_| HostError::failed("output closed"))?;
            }
            self.dump_result.clone().map_or(Ok(()), Err)
        }

        async fn drill(
            &self,
            _: &DrillSpec,
            mut input: mpsc::Receiver<Vec<u8>>,
        ) -> Result<DrillReport, HostError> {
            while let Some(c) = input.recv().await {
                self.restored.lock().unwrap().extend(c);
            }
            // the throwaway container is removed on every path
            *self.cleaned.lock().unwrap() += 1;
            match &self.drill_error {
                Some(e) => Err(e.clone()),
                None => Ok(DrillReport {
                    rows: self.drill_rows,
                }),
            }
        }

        async fn restore(
            &self,
            _: &RestoreSpec,
            mut input: mpsc::Receiver<Vec<u8>>,
        ) -> Result<(), HostError> {
            *self.live_restores.lock().unwrap() += 1;
            while let Some(c) = input.recv().await {
                self.live_bytes.lock().unwrap().extend(c);
            }
            self.restore_error.clone().map_or(Ok(()), Err)
        }
    }

    fn restore_spec() -> RestoreSpec {
        RestoreSpec {
            kind: Kind::Postgres,
            container: "db".into(),
            db_name: "app".into(),
            db_user: "postgres".into(),
            password_env: String::new(),
            volume: String::new(),
            app_container: None,
        }
    }

    #[tokio::test]
    async fn restore_streams_the_exact_bytes_after_a_good_safety_backup() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        let host = FakeHost::default();
        run_restore_ok(&host, &store, &v, &up).await;
        assert_eq!(*host.live_restores.lock().unwrap(), 1);
        assert_eq!(*host.live_bytes.lock().unwrap(), b"table users rows");
    }

    async fn run_restore_ok(host: &FakeHost, store: &MemStore, v: &SecretBox, up: &Uploaded) {
        restore_with_safety(
            host,
            store,
            v,
            async { Ok(()) },
            &backup(up),
            &restore_spec(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_failed_safety_backup_aborts_before_the_host_is_touched() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        let host = FakeHost::default();
        let e = restore_with_safety(
            &host,
            &store,
            &v,
            async { Err(failed("dump_failed", "boom")) },
            &backup(&up),
            &restore_spec(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "safety_failed");
        assert_eq!(*host.live_restores.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_backup_that_fails_verification_never_reaches_the_host() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        // wrong recorded checksum: every frame still decrypts, only the final check fails
        let bad = "0".repeat(64);
        let wrong_sum = StoredBackup {
            sha256: &bad,
            ..backup(&up)
        };
        let host = FakeHost::default();
        let e = run_restore(&host, &store, &v, &wrong_sum, &restore_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "backup_corrupt");
        assert_eq!(*host.live_restores.lock().unwrap(), 0);

        // a flipped byte fails authentication
        {
            let mut o = store.objects.lock().unwrap();
            let b = o.get_mut("backups/t/1.qbk").unwrap();
            let last = b.len() - 1;
            b[last] ^= 1;
        }
        let e = run_restore(&host, &store, &v, &backup(&up), &restore_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "backup_corrupt");
        assert_eq!(*host.live_restores.lock().unwrap(), 0);

        // a missing object is a download failure
        store.objects.lock().unwrap().clear();
        let e = run_restore(&host, &store, &v, &backup(&up), &restore_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "download_failed");
        assert_eq!(*host.live_restores.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_failing_restore_is_reported_with_its_step() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        let host = FakeHost {
            restore_error: Some(HostError::failed("pg_restore exit 1")),
            ..FakeHost::default()
        };
        let e = run_restore(&host, &store, &v, &backup(&up), &restore_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "restore_failed");
        let host = FakeHost {
            restore_error: Some(HostError::timeout("slow")),
            ..FakeHost::default()
        };
        let e = run_restore(&host, &store, &v, &backup(&up), &restore_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "restore_timeout");
    }

    fn req<'a>(spec: &'a DumpSpec) -> BackupRequest<'a> {
        BackupRequest {
            spec,
            key: "backups/t/1.qbk",
            context: b"ctx",
            retain_until: None,
        }
    }

    #[tokio::test]
    async fn a_good_dump_becomes_one_encrypted_object() {
        let v = vault();
        let store = MemStore::default();
        let host = FakeHost {
            chunks: vec![b"PGDMP-part-one".to_vec(), b"-part-two".to_vec()],
            ..FakeHost::default()
        };
        let spec = dump_spec();
        let up = run_backup(&host, &store, &v, &req(&spec)).await.unwrap();
        let stored = store.objects.lock().unwrap()["backups/t/1.qbk"].clone();
        assert_eq!(stored.len() as u64, up.size);
        assert!(!stored.windows(5).any(|w| w == b"PGDMP"));
    }

    #[tokio::test]
    async fn a_failing_dump_leaves_nothing_and_reports_the_step() {
        let v = vault();
        let store = MemStore::default();
        let host = FakeHost {
            chunks: vec![b"partial".to_vec()],
            dump_result: Some(HostError::failed("exit status 1")),
            ..FakeHost::default()
        };
        let spec = dump_spec();
        let err = run_backup(&host, &store, &v, &req(&spec))
            .await
            .unwrap_err();
        assert_eq!(err.code, "dump_failed");
        assert!(store.objects.lock().unwrap().is_empty());

        let host = FakeHost {
            dump_result: Some(HostError::timeout("slow")),
            chunks: vec![b"x".to_vec()],
            ..FakeHost::default()
        };
        let err = run_backup(&host, &store, &v, &req(&spec))
            .await
            .unwrap_err();
        assert_eq!(err.code, "dump_timeout");
    }

    #[tokio::test]
    async fn an_empty_dump_is_a_failure_not_an_empty_backup() {
        let v = vault();
        let store = MemStore::default();
        let spec = dump_spec();
        let err = run_backup(&FakeHost::default(), &store, &v, &req(&spec))
            .await
            .unwrap_err();
        assert_eq!(err.code, "empty_dump");
        assert!(store.objects.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_store_failure_is_an_upload_failure() {
        let v = vault();
        let store = MemStore::default();
        *store.fail_put.lock().unwrap() = true;
        let host = FakeHost {
            chunks: vec![b"data".to_vec()],
            ..FakeHost::default()
        };
        let spec = dump_spec();
        let err = run_backup(&host, &store, &v, &req(&spec))
            .await
            .unwrap_err();
        assert_eq!(err.code, "upload_failed");
    }

    async fn stored(v: &SecretBox, store: &MemStore) -> Uploaded {
        let host = FakeHost {
            chunks: vec![b"table users rows".to_vec()],
            ..FakeHost::default()
        };
        let spec = dump_spec();
        run_backup(&host, store, v, &req(&spec)).await.unwrap()
    }

    fn backup<'a>(up: &'a Uploaded) -> StoredBackup<'a> {
        StoredBackup {
            key: "backups/t/1.qbk",
            size: up.size,
            sha256: &up.sha256,
            context: b"ctx",
        }
    }

    #[tokio::test]
    async fn drill_restores_the_exact_bytes_and_passes_on_rows() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        let host = FakeHost {
            drill_rows: 42,
            ..FakeHost::default()
        };
        let rows = run_drill(&host, &store, &v, &backup(&up), &drill_spec())
            .await
            .unwrap();
        assert_eq!(rows, 42);
        assert_eq!(*host.restored.lock().unwrap(), b"table users rows");
        assert_eq!(*host.cleaned.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn drill_fails_on_an_empty_table_a_bad_restore_and_a_corrupt_object() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;

        let host = FakeHost::default();
        let e = run_drill(&host, &store, &v, &backup(&up), &drill_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "check_failed");

        let host = FakeHost {
            drill_error: Some(HostError::failed("pg_restore exit 1")),
            drill_rows: 5,
            ..FakeHost::default()
        };
        let e = run_drill(&host, &store, &v, &backup(&up), &drill_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "restore_failed");
        assert_eq!(*host.cleaned.lock().unwrap(), 1);

        // flip one stored byte: the frame no longer authenticates
        {
            let mut o = store.objects.lock().unwrap();
            let b = o.get_mut("backups/t/1.qbk").unwrap();
            let last = b.len() - 1;
            b[last] ^= 1;
        }
        let host = FakeHost {
            drill_rows: 5,
            ..FakeHost::default()
        };
        let e = run_drill(&host, &store, &v, &backup(&up), &drill_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "backup_corrupt");
    }

    #[tokio::test]
    async fn a_missing_object_is_a_download_failure_not_a_restore_failure() {
        let v = vault();
        let store = MemStore::default();
        let up = stored(&v, &store).await;
        store.objects.lock().unwrap().clear();
        let host = FakeHost {
            drill_rows: 1,
            ..FakeHost::default()
        };
        let e = run_drill(&host, &store, &v, &backup(&up), &drill_spec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "download_failed");
    }
}
