//! Client-side encryption of a byte stream, so the object store never sees plaintext.
//!
//! Format: the magic `QBK1`, then frames. A frame is a 4-byte big-endian length and one
//! `SecretBox` message (random nonce, AES-256-GCM) of at most `FRAME` bytes of plaintext.
//! The associated data of every frame is the caller's context, the frame number and a
//! "last frame" flag, so frames cannot be reordered, dropped, moved to another object or
//! cut short without the tag check failing. The last frame may be empty.

use crate::auth::crypto::SecretBox;

pub const MAGIC: &[u8; 4] = b"QBK1";
pub const FRAME: usize = 1024 * 1024;
/// nonce (12) + tag (16) plus slack for a future version.
const MAX_SEALED: usize = FRAME + 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamError {
    #[error("not an encrypted Qalaa stream")]
    Format,
    #[error("a frame failed authentication")]
    Crypto,
    #[error("the stream ended early")]
    Truncated,
    #[error("data after the last frame")]
    Trailing,
}

fn frame_aad(context: &[u8], n: u64, last: bool) -> Vec<u8> {
    let mut a = context.to_vec();
    a.extend_from_slice(&n.to_be_bytes());
    a.push(u8::from(last));
    a
}

pub struct Encryptor<'a> {
    key: &'a SecretBox,
    context: Vec<u8>,
    buf: Vec<u8>,
    n: u64,
    started: bool,
}

impl<'a> Encryptor<'a> {
    pub fn new(key: &'a SecretBox, context: &[u8]) -> Self {
        Self {
            key,
            context: context.to_vec(),
            buf: Vec::new(),
            n: 0,
            started: false,
        }
    }

    fn header(&mut self, out: &mut Vec<u8>) {
        if !self.started {
            self.started = true;
            out.extend_from_slice(MAGIC);
        }
    }

    fn seal(&mut self, plain: &[u8], last: bool, out: &mut Vec<u8>) -> Result<(), StreamError> {
        let sealed = self
            .key
            .seal(plain, &frame_aad(&self.context, self.n, last))
            .map_err(|_| StreamError::Crypto)?;
        self.n += 1;
        let len = u32::try_from(sealed.len()).map_err(|_| StreamError::Crypto)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&sealed);
        Ok(())
    }

    /// Adds plaintext and returns the ciphertext that is ready. The last bytes stay
    /// buffered until `finish`, because the final frame is marked.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, StreamError> {
        let mut out = Vec::new();
        self.header(&mut out);
        self.buf.extend_from_slice(data);
        while self.buf.len() > FRAME {
            let rest = self.buf.split_off(FRAME);
            let full = std::mem::replace(&mut self.buf, rest);
            self.seal(&full, false, &mut out)?;
        }
        Ok(out)
    }

    pub fn finish(mut self) -> Result<Vec<u8>, StreamError> {
        let mut out = Vec::new();
        self.header(&mut out);
        let last = std::mem::take(&mut self.buf);
        self.seal(&last, true, &mut out)?;
        Ok(out)
    }
}

pub struct Decryptor<'a> {
    key: &'a SecretBox,
    context: Vec<u8>,
    buf: Vec<u8>,
    n: u64,
    magic_seen: bool,
    done: bool,
}

impl<'a> Decryptor<'a> {
    pub fn new(key: &'a SecretBox, context: &[u8]) -> Self {
        Self {
            key,
            context: context.to_vec(),
            buf: Vec::new(),
            n: 0,
            magic_seen: false,
            done: false,
        }
    }

    /// Adds ciphertext and returns the plaintext of every frame that is now complete.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, StreamError> {
        if self.done && !data.is_empty() {
            return Err(StreamError::Trailing);
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if !self.magic_seen {
                if self.buf.len() < MAGIC.len() {
                    break;
                }
                if &self.buf[..MAGIC.len()] != MAGIC {
                    return Err(StreamError::Format);
                }
                self.buf.drain(..MAGIC.len());
                self.magic_seen = true;
            }
            if self.done {
                if self.buf.is_empty() {
                    break;
                }
                return Err(StreamError::Trailing);
            }
            let Some(head) = self.buf.get(..4) else { break };
            let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if len > MAX_SEALED {
                return Err(StreamError::Format);
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let sealed: Vec<u8> = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            let (plain, last) = match self
                .key
                .open(&sealed, &frame_aad(&self.context, self.n, false))
            {
                Ok(p) => (p, false),
                Err(_) => (
                    self.key
                        .open(&sealed, &frame_aad(&self.context, self.n, true))
                        .map_err(|_| StreamError::Crypto)?,
                    true,
                ),
            };
            self.n += 1;
            out.extend_from_slice(&plain);
            self.done = last;
        }
        Ok(out)
    }

    /// Fails unless the last frame arrived: a stream cut at a frame boundary is caught here.
    pub fn finish(self) -> Result<(), StreamError> {
        if self.done && self.buf.is_empty() {
            Ok(())
        } else {
            Err(StreamError::Truncated)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretBox {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).unwrap();
        SecretBox::from_key_bytes(&k).unwrap()
    }

    fn random(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        getrandom::fill(&mut v).unwrap();
        v
    }

    fn encrypt(k: &SecretBox, ctx: &[u8], plain: &[u8], chunk: usize) -> Vec<u8> {
        let mut e = Encryptor::new(k, ctx);
        let mut out = Vec::new();
        for c in plain.chunks(chunk.max(1)) {
            out.extend(e.push(c).unwrap());
        }
        out.extend(e.finish().unwrap());
        out
    }

    fn decrypt(
        k: &SecretBox,
        ctx: &[u8],
        sealed: &[u8],
        chunk: usize,
    ) -> Result<Vec<u8>, StreamError> {
        let mut d = Decryptor::new(k, ctx);
        let mut out = Vec::new();
        for c in sealed.chunks(chunk.max(1)) {
            out.extend(d.push(c)?);
        }
        d.finish()?;
        Ok(out)
    }

    #[test]
    fn round_trip_across_frame_boundaries_and_odd_chunks() {
        let k = key();
        for size in [0, 1, FRAME - 1, FRAME, FRAME + 1, 3 * FRAME + 17] {
            let plain = random(size);
            let sealed = encrypt(&k, b"ctx", &plain, 700_000);
            assert_eq!(
                decrypt(&k, b"ctx", &sealed, 99_991).unwrap(),
                plain,
                "{size}"
            );
        }
    }

    #[test]
    fn ciphertext_does_not_contain_the_plaintext() {
        let k = key();
        let marker = b"PLAINTEXT-MARKER-0123456789";
        let sealed = encrypt(&k, b"ctx", marker, 1000);
        assert!(!sealed.windows(marker.len()).any(|w| w == marker));
    }

    #[test]
    fn wrong_key_or_context_is_refused() {
        let k = key();
        let sealed = encrypt(&k, b"a", b"data", 10);
        assert_eq!(
            decrypt(&key(), b"a", &sealed, 1000),
            Err(StreamError::Crypto)
        );
        assert_eq!(decrypt(&k, b"b", &sealed, 1000), Err(StreamError::Crypto));
    }

    #[test]
    fn a_flipped_byte_is_refused() {
        let k = key();
        let mut sealed = encrypt(&k, b"a", &random(5000), 1000);
        let mid = sealed.len() / 2;
        sealed[mid] ^= 1;
        assert!(decrypt(&k, b"a", &sealed, 1000).is_err());
    }

    #[test]
    fn truncation_and_dropped_frames_are_caught() {
        let k = key();
        let plain = random(2 * FRAME + 10);
        let sealed = encrypt(&k, b"a", &plain, 100_000);
        // cut inside the last frame
        assert_eq!(
            decrypt(&k, b"a", &sealed[..sealed.len() - 3], 4096),
            Err(StreamError::Truncated)
        );
        // cut exactly after the first frame
        let first = 4 + 4 + (FRAME + 12 + 16);
        assert_eq!(
            decrypt(&k, b"a", &sealed[..first], 4096),
            Err(StreamError::Truncated)
        );
        // drop the first frame
        let mut dropped = sealed[..4].to_vec();
        dropped.extend_from_slice(&sealed[first..]);
        assert!(decrypt(&k, b"a", &dropped, 4096).is_err());
    }

    #[test]
    fn trailing_bytes_and_bad_magic_are_refused() {
        let k = key();
        let mut sealed = encrypt(&k, b"a", b"x", 10);
        sealed.push(0);
        assert_eq!(decrypt(&k, b"a", &sealed, 1000), Err(StreamError::Trailing));
        assert_eq!(
            decrypt(&k, b"a", b"NOPE....", 1000),
            Err(StreamError::Format)
        );
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::*;

    const CTX: &[u8] = b"props";

    fn key() -> SecretBox {
        SecretBox::from_key_bytes(&crate::auth::token::random_bytes::<32>().unwrap()).unwrap()
    }

    /// A payload that depends only on its length and a seed, so a failure shrinks to a
    /// short length.
    fn payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Cuts `data` into pieces whose sizes cycle through `sizes` (all at least 1).
    fn split<'a>(data: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
        let mut out = Vec::new();
        let mut rest = data;
        let mut i = 0;
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(sizes[i % sizes.len()].min(rest.len()));
            out.push(head);
            rest = tail;
            i += 1;
        }
        out
    }

    fn seal(k: &SecretBox, plain: &[u8], sizes: &[usize]) -> Vec<u8> {
        let mut e = Encryptor::new(k, CTX);
        let mut out = Vec::new();
        for piece in split(plain, sizes) {
            out.extend(e.push(piece).unwrap());
        }
        out.extend(e.finish().unwrap());
        out
    }

    fn open(k: &SecretBox, sealed: &[u8], sizes: &[usize]) -> Result<Vec<u8>, StreamError> {
        let mut d = Decryptor::new(k, CTX);
        let mut out = Vec::new();
        for piece in split(sealed, sizes) {
            out.extend(d.push(piece)?);
        }
        d.finish()?;
        Ok(out)
    }

    fn sizes() -> impl Strategy<Value = Vec<usize>> {
        prop::collection::vec(1usize..=70_000, 1..6)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn any_chunking_round_trips(
            len in 0usize..=307_200,
            seed in any::<u8>(),
            write in sizes(),
            read in sizes(),
        ) {
            let k = key();
            let plain = payload(len, seed);
            let sealed = seal(&k, &plain, &write);
            prop_assert_eq!(open(&k, &sealed, &read), Ok(plain));
        }

        #[test]
        fn one_flipped_byte_is_refused(
            len in 0usize..=307_200,
            seed in any::<u8>(),
            write in sizes(),
            read in sizes(),
            at in any::<prop::sample::Index>(),
            mask in 1u8..=255,
        ) {
            let k = key();
            let mut sealed = seal(&k, &payload(len, seed), &write);
            let i = at.index(sealed.len());
            sealed[i] ^= mask;
            prop_assert!(open(&k, &sealed, &read).is_err());
        }

        #[test]
        fn a_cut_stream_is_refused(
            len in 0usize..=307_200,
            seed in any::<u8>(),
            write in sizes(),
            read in sizes(),
            at in any::<prop::sample::Index>(),
        ) {
            let k = key();
            let sealed = seal(&k, &payload(len, seed), &write);
            let cut = at.index(sealed.len());
            prop_assert!(open(&k, &sealed[..cut], &read).is_err());
        }
    }
}
