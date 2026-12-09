//! The object store behind a trait, and the streaming upload and download built on it.
//! The upload encrypts as it goes and keeps at most one part in memory. The checksum is
//! the SHA-256 of the bytes the store holds (the ciphertext).

use std::future::Future;

use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::sigv4::hex;
use super::stream::{Decryptor, Encryptor, StreamError};
use crate::auth::crypto::SecretBox;

/// S3 multipart parts must be at least 5 MiB, except the last one.
pub const PART_SIZE: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, thiserror::Error)]
pub enum StoreError {
    #[error("{0}")]
    Failed(String),
    #[error("the object does not exist")]
    NotFound,
}

pub trait ObjectStore: Send + Sync {
    /// `retain_until` is a unix time. When set, the object is written with Object Lock.
    fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        retain_until: Option<i64>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn create_multipart(
        &self,
        key: &str,
        retain_until: Option<i64>,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    /// Returns the part's ETag.
    fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        number: u32,
        body: Vec<u8>,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn abort_multipart(
        &self,
        key: &str,
        upload_id: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn get_range(
        &self,
        key: &str,
        start: u64,
        len: u64,
    ) -> impl Future<Output = Result<Vec<u8>, StoreError>> + Send;

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uploaded {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("encryption: {0}")]
    Crypto(#[from] StreamError),
}

/// One object being written. Nothing is visible in the store until `complete`.
pub struct UploadSession<'a, S: ObjectStore> {
    store: &'a S,
    key: String,
    retain_until: Option<i64>,
    enc: Option<Encryptor<'a>>,
    pending: Vec<u8>,
    hasher: Sha256,
    size: u64,
    multipart: Option<(String, Vec<(u32, String)>)>,
}

impl<'a, S: ObjectStore> UploadSession<'a, S> {
    pub fn new(
        store: &'a S,
        key: &str,
        retain_until: Option<i64>,
        vault: &'a SecretBox,
        context: &[u8],
    ) -> Self {
        Self {
            store,
            key: key.to_owned(),
            retain_until,
            enc: Some(Encryptor::new(vault, context)),
            pending: Vec::new(),
            hasher: Sha256::new(),
            size: 0,
            multipart: None,
        }
    }

    fn take(&mut self, cipher: &[u8]) {
        self.hasher.update(cipher);
        self.size += cipher.len() as u64;
        self.pending.extend_from_slice(cipher);
    }

    async fn flush_full_parts(&mut self) -> Result<(), StoreError> {
        while self.pending.len() >= PART_SIZE {
            let rest = self.pending.split_off(PART_SIZE);
            let part = std::mem::replace(&mut self.pending, rest);
            self.send_part(part).await?;
        }
        Ok(())
    }

    async fn send_part(&mut self, body: Vec<u8>) -> Result<(), StoreError> {
        if self.multipart.is_none() {
            let id = self
                .store
                .create_multipart(&self.key, self.retain_until)
                .await?;
            self.multipart = Some((id, Vec::new()));
        }
        let Some((id, parts)) = self.multipart.as_mut() else {
            return Err(StoreError::Failed("multipart state lost".into()));
        };
        let number = u32::try_from(parts.len() + 1)
            .map_err(|_| StoreError::Failed("too many parts".into()))?;
        let etag = self.store.upload_part(&self.key, id, number, body).await?;
        parts.push((number, etag));
        Ok(())
    }

    /// Adds plaintext. An error leaves the session to be aborted.
    pub async fn feed(&mut self, plain: &[u8]) -> Result<(), UploadError> {
        let cipher = match self.enc.as_mut() {
            Some(e) => e.push(plain)?,
            None => return Err(StreamError::Format.into()),
        };
        self.take(&cipher);
        self.flush_full_parts().await?;
        Ok(())
    }

    /// Writes the last frame and makes the object visible.
    pub async fn complete(mut self) -> Result<Uploaded, UploadError> {
        let Some(enc) = self.enc.take() else {
            return Err(StreamError::Format.into());
        };
        let tail = enc.finish()?;
        self.take(&tail);
        let result = if self.multipart.is_none() {
            let body = std::mem::take(&mut self.pending);
            self.store
                .put(&self.key, body, self.retain_until)
                .await
                .map_err(UploadError::from)
        } else {
            let last = std::mem::take(&mut self.pending);
            let r = if last.is_empty() {
                Ok(())
            } else {
                self.send_part(last).await
            };
            match (r, self.multipart.as_ref()) {
                (Ok(()), Some((id, parts))) => self
                    .store
                    .complete_multipart(&self.key, id, parts)
                    .await
                    .map_err(UploadError::from),
                (Err(e), _) => Err(e.into()),
                (Ok(()), None) => Ok(()),
            }
        };
        match result {
            Ok(()) => Ok(Uploaded {
                size: self.size,
                sha256: hex(&self.hasher.clone().finalize()),
            }),
            Err(e) => {
                self.abort().await;
                Err(e)
            }
        }
    }

    /// Drops everything written so far. Best effort: the store may keep an incomplete
    /// upload, which bucket lifecycle rules should expire (see docs/backups.md).
    pub async fn abort(mut self) {
        if let Some((id, _)) = self.multipart.take()
            && let Err(e) = self.store.abort_multipart(&self.key, &id).await
        {
            tracing::warn!("could not abort the upload of {}: {e}", self.key);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("decryption: {0}")]
    Crypto(#[from] StreamError),
    #[error("the stored object does not match its recorded checksum")]
    Checksum,
    #[error("the receiver went away")]
    Receiver,
}

/// Reads the object in parts, checks its checksum, decrypts and sends the plaintext to
/// `out`. A wrong checksum is reported after the last byte, so a receiver must not trust
/// the data until this returns `Ok`.
pub async fn download_decrypted<S: ObjectStore>(
    store: &S,
    key: &str,
    size: u64,
    expected_sha256: &str,
    vault: &SecretBox,
    context: &[u8],
    out: mpsc::Sender<Vec<u8>>,
) -> Result<(), DownloadError> {
    let mut dec = Decryptor::new(vault, context);
    let mut hasher = Sha256::new();
    let mut at = 0u64;
    while at < size {
        let len = (size - at).min(PART_SIZE as u64);
        let part = store.get_range(key, at, len).await?;
        if part.len() as u64 != len {
            return Err(StoreError::Failed("the store returned a short read".into()).into());
        }
        hasher.update(&part);
        let plain = dec.push(&part)?;
        if !plain.is_empty() && out.send(plain).await.is_err() {
            return Err(DownloadError::Receiver);
        }
        at += len;
    }
    dec.finish()?;
    if hex(&hasher.finalize()) != expected_sha256 {
        return Err(DownloadError::Checksum);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    /// An in-memory store that records what the code asked of it.
    #[derive(Default)]
    pub struct MemStore {
        pub objects: Mutex<HashMap<String, Vec<u8>>>,
        pub uploads: Mutex<HashMap<String, Vec<Vec<u8>>>>,
        pub locks: Mutex<Vec<Option<i64>>>,
        pub aborted: Mutex<u32>,
        pub fail_put: Mutex<bool>,
        pub fail_delete: Mutex<bool>,
    }

    impl ObjectStore for MemStore {
        async fn put(&self, key: &str, body: Vec<u8>, r: Option<i64>) -> Result<(), StoreError> {
            if *self.fail_put.lock().unwrap() {
                return Err(StoreError::Failed("put refused".into()));
            }
            self.locks.lock().unwrap().push(r);
            self.objects.lock().unwrap().insert(key.to_owned(), body);
            Ok(())
        }
        async fn create_multipart(&self, key: &str, r: Option<i64>) -> Result<String, StoreError> {
            self.locks.lock().unwrap().push(r);
            self.uploads
                .lock()
                .unwrap()
                .insert(key.to_owned(), Vec::new());
            Ok(key.to_owned())
        }
        async fn upload_part(
            &self,
            key: &str,
            _: &str,
            n: u32,
            body: Vec<u8>,
        ) -> Result<String, StoreError> {
            let mut u = self.uploads.lock().unwrap();
            let parts = u.get_mut(key).ok_or(StoreError::NotFound)?;
            assert_eq!(parts.len() + 1, n as usize, "parts arrive in order");
            parts.push(body);
            Ok(format!("etag{n}"))
        }
        async fn complete_multipart(
            &self,
            key: &str,
            _: &str,
            parts: &[(u32, String)],
        ) -> Result<(), StoreError> {
            let mut u = self.uploads.lock().unwrap();
            let got = u.remove(key).ok_or(StoreError::NotFound)?;
            assert_eq!(got.len(), parts.len());
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_owned(), got.concat());
            Ok(())
        }
        async fn abort_multipart(&self, key: &str, _: &str) -> Result<(), StoreError> {
            self.uploads.lock().unwrap().remove(key);
            *self.aborted.lock().unwrap() += 1;
            Ok(())
        }
        async fn get_range(&self, key: &str, start: u64, len: u64) -> Result<Vec<u8>, StoreError> {
            let o = self.objects.lock().unwrap();
            let b = o.get(key).ok_or(StoreError::NotFound)?;
            let s = usize::try_from(start).unwrap();
            let e = (s + usize::try_from(len).unwrap()).min(b.len());
            Ok(b[s..e].to_vec())
        }
        async fn delete(&self, key: &str) -> Result<(), StoreError> {
            if *self.fail_delete.lock().unwrap() {
                return Err(StoreError::Failed("delete refused".into()));
            }
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::MemStore;
    use super::*;

    fn vault() -> SecretBox {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).unwrap();
        SecretBox::from_key_bytes(&k).unwrap()
    }

    async fn collect(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        let mut all = Vec::new();
        while let Some(c) = rx.recv().await {
            all.extend(c);
        }
        all
    }

    #[tokio::test]
    async fn small_object_is_one_put_and_big_one_is_multipart() {
        let v = vault();
        let store = MemStore::default();

        let mut s = UploadSession::new(&store, "small", None, &v, b"c");
        s.feed(b"hello").await.unwrap();
        let up = s.complete().await.unwrap();
        assert_eq!(store.objects.lock().unwrap()["small"].len() as u64, up.size);
        assert!(store.uploads.lock().unwrap().is_empty());

        let mut plain = vec![0u8; 20 * 1024 * 1024];
        getrandom::fill(&mut plain).unwrap();
        let mut s = UploadSession::new(&store, "big", Some(99), &v, b"c");
        for c in plain.chunks(3_000_000) {
            s.feed(c).await.unwrap();
        }
        let up = s.complete().await.unwrap();
        let stored = store.objects.lock().unwrap()["big"].clone();
        assert_eq!(stored.len() as u64, up.size);
        assert_eq!(super::super::sigv4::sha256_hex(&stored), up.sha256);
        assert!(store.locks.lock().unwrap().contains(&Some(99)));
        // the bucket never holds the plaintext
        assert!(!stored.windows(64).any(|w| w == &plain[1000..1064]));
    }

    #[tokio::test]
    async fn upload_then_download_round_trips_and_checks_the_hash() {
        let v = vault();
        let store = MemStore::default();
        let mut plain = vec![0u8; 9 * 1024 * 1024 + 5];
        getrandom::fill(&mut plain).unwrap();
        let mut s = UploadSession::new(&store, "k", None, &v, b"ctx");
        s.feed(&plain).await.unwrap();
        let up = s.complete().await.unwrap();

        let (tx, mut rx) = mpsc::channel(4);
        let (res, got) = tokio::join!(
            download_decrypted(&store, "k", up.size, &up.sha256, &v, b"ctx", tx),
            collect(&mut rx)
        );
        res.unwrap();
        assert_eq!(got, plain);

        let (tx, mut rx) = mpsc::channel(4);
        let bad = "0".repeat(64);
        let (res, _) = tokio::join!(
            download_decrypted(&store, "k", up.size, &bad, &v, b"ctx", tx),
            collect(&mut rx)
        );
        assert!(matches!(res, Err(DownloadError::Checksum)));
    }

    #[tokio::test]
    async fn a_failed_put_aborts_and_nothing_is_stored() {
        let v = vault();
        let store = MemStore::default();
        *store.fail_put.lock().unwrap() = true;
        let mut s = UploadSession::new(&store, "k", None, &v, b"c");
        s.feed(b"x").await.unwrap();
        assert!(s.complete().await.is_err());
        assert!(store.objects.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn abort_discards_an_open_multipart_upload() {
        let v = vault();
        let store = MemStore::default();
        let mut s = UploadSession::new(&store, "k", None, &v, b"c");
        let mut plain = vec![0u8; 10 * 1024 * 1024];
        getrandom::fill(&mut plain).unwrap();
        s.feed(&plain).await.unwrap();
        assert!(!store.uploads.lock().unwrap().is_empty());
        s.abort().await;
        assert!(store.uploads.lock().unwrap().is_empty());
        assert_eq!(*store.aborted.lock().unwrap(), 1);
        assert!(store.objects.lock().unwrap().is_empty());
    }
}
