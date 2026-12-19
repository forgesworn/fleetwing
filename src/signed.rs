//! Experimental signed media profile, draft 1. See docs/signed-v1.md.
//!
//! Require an authenticated roster and a fresh device signing key for each
//! grant. Do not allow the relay to select the public key or disable signatures.
//! This outer envelope is a ForgeSworn extension, separate from RFC 9605.

use crate::provider::digest;
use crate::{Error, MAX_HEADER, MAX_METADATA, Suite};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

/// Extra wire bytes beyond the standard SFrame.
pub const SIGNATURE_LEN: usize = 64;
/// Storage overhead including maximum header, GCM tag and signature.
pub const OVERHEAD: usize = crate::OVERHEAD + SIGNATURE_LEN;

const DOMAIN: &[u8] = b"ForgeSworn SFrame signed v1\0";
const SIGN_DOMAIN: &[u8] = b"ForgeSworn signature v1\0";
pub(crate) const PREFIX: usize = DOMAIN.len() + 2 + 32 + 8 + 16 + 32;
/// Metadata bytes available after binding the signed session.
pub const MAX_APP_METADATA: usize = MAX_METADATA - PREFIX - 2;

/// One authenticated publishing grant. Its public key, KID and suite are
/// supplied separately. The application must retire all of them on revocation.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Scope {
    /// Unpredictable, unique identifier for this call instance.
    pub call: [u8; 32],
    /// Authorised membership generation.
    pub epoch: u64,
    /// Fresh random identifier for this device's track and grant.
    pub track: [u8; 16],
}

impl Scope {
    pub(crate) fn prefix(&self, suite: Suite, public: &[u8; 32]) -> [u8; PREFIX] {
        let mut prefix = [0; PREFIX];
        let mut offset = 0;
        for field in [
            DOMAIN,
            &(suite as u16).to_be_bytes(),
            &self.call,
            &self.epoch.to_be_bytes(),
            &self.track,
            public,
        ] {
            prefix[offset..offset + field.len()].copy_from_slice(field);
            offset += field.len();
        }
        prefix
    }
}

// Keep the immutable signed prefix anchored at offset MAX_HEADER inside a
// reusable AAD buffer so each frame only writes its header and app metadata.
const AAD_LEN: usize = MAX_HEADER + MAX_METADATA;
const META_LEN_OFFSET: usize = MAX_HEADER + PREFIX;
const META_OFFSET: usize = META_LEN_OFFSET + 2;

fn init_aad_buffer(prefix: &[u8; PREFIX]) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[MAX_HEADER..META_LEN_OFFSET].copy_from_slice(prefix);
    aad
}

#[inline(always)]
fn write_app_metadata(aad: &mut [u8; AAD_LEN], metadata: &[u8]) -> usize {
    aad[META_LEN_OFFSET..META_OFFSET].copy_from_slice(&(metadata.len() as u16).to_be_bytes());
    let end = META_OFFSET + metadata.len();
    if !metadata.is_empty() {
        aad[META_OFFSET..end].copy_from_slice(metadata);
    }
    end
}

fn prehash_prefix(prefix: &[u8; PREFIX]) -> digest::Context {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(prefix);
    hash
}

#[cfg(target_arch = "wasm32")]
#[inline]
pub(crate) fn sign_domain_message(digest: &[u8; 32]) -> [u8; SIGN_DOMAIN.len() + 32] {
    let mut out = [0; SIGN_DOMAIN.len() + 32];
    out[..SIGN_DOMAIN.len()].copy_from_slice(SIGN_DOMAIN);
    out[SIGN_DOMAIN.len()..].copy_from_slice(digest);
    out
}

// Hash the complete ciphertext, including the header and tag. A member knows
// the GCM key. Signing just a GCM tag would not bind the content against them.
#[inline]
fn message(
    prefix_hash: &digest::Context,
    metadata: &[u8],
    frame: &[u8],
) -> [u8; SIGN_DOMAIN.len() + 32] {
    let mut hash = prefix_hash.clone();
    hash.update(&(metadata.len() as u16).to_be_bytes());
    if !metadata.is_empty() {
        hash.update(metadata);
    }
    hash.update(frame);
    let mut out = [0; SIGN_DOMAIN.len() + 32];
    out[..SIGN_DOMAIN.len()].copy_from_slice(SIGN_DOMAIN);
    out[SIGN_DOMAIN.len()..].copy_from_slice(hash.finish().as_ref());
    out
}

/// Signed-only sender. Keep the signing seed secret from every listener.
pub struct Sender {
    inner: crate::Sender,
    signing: SigningKey,
    aad: [u8; AAD_LEN],
    prefix_hash: digest::Context,
}

impl Sender {
    /// Supply a fresh, independent 32-byte random Ed25519 seed and fresh media key.
    pub fn new(
        suite: Suite,
        kid: u64,
        base_key: &[u8],
        scope: Scope,
        seed: &[u8; 32],
    ) -> Result<Self, Error> {
        let signing = SigningKey::from_bytes(seed);
        let prefix = scope.prefix(suite, signing.verifying_key().as_bytes());
        let prefix_hash = prehash_prefix(&prefix);
        Ok(Self {
            inner: crate::Sender::new(suite, kid, base_key)?,
            signing,
            aad: init_aad_buffer(&prefix),
            prefix_hash,
        })
    }

    /// Provision this ephemeral public key through authenticated signalling.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Remaining SFrame block budget before mandatory rekey.
    pub fn blocks_left(&self) -> u64 {
        self.inner.blocks_left()
    }

    #[cfg(target_arch = "wasm32")]
    #[inline]
    pub(crate) fn next_wire_len(&self, payload_len: usize) -> Result<usize, Error> {
        Ok(self.inner.next_wire_len(payload_len)? + SIGNATURE_LEN)
    }

    /// As for [crate::Sender::seal_in_place], reserving [OVERHEAD] extra bytes.
    pub fn seal_in_place<'a>(
        &mut self,
        storage: &'a mut [u8],
        len: usize,
        metadata: &[u8],
    ) -> Result<&'a mut [u8], Error> {
        if len > crate::MAX_PAYLOAD || metadata.len() > MAX_APP_METADATA {
            return Err(Error::SizeLimit);
        }
        let storage = storage
            .get_mut(..len + OVERHEAD)
            .ok_or(Error::BufferTooSmall)?;
        let aad_end = write_app_metadata(&mut self.aad, metadata);
        let frame = self
            .inner
            .seal_in_place_anchored_aad(storage, len, &mut self.aad, aad_end)?;
        let signature = self
            .signing
            .sign(&message(&self.prefix_hash, metadata, frame));
        let offset = len + crate::OVERHEAD - frame.len();
        storage[len + crate::OVERHEAD..].copy_from_slice(&signature.to_bytes());
        Ok(&mut storage[offset..])
    }

    /// Encrypt and sign `plaintext` into a separate output buffer `out`, leaving
    /// `plaintext` untouched and requiring no leading headroom.
    pub fn seal_into<'a>(
        &mut self,
        plaintext: &[u8],
        metadata: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        let len = plaintext.len();
        if len > crate::MAX_PAYLOAD || metadata.len() > MAX_APP_METADATA {
            return Err(Error::SizeLimit);
        }
        let counter = self.inner.next.ok_or(Error::RekeyRequired)?;
        let n = self.inner.context.kid.header_len(counter);
        let frame_len = n + len + crate::TAG_LEN;
        let total = frame_len + SIGNATURE_LEN;
        let wire = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
        let (frame_buf, sig_buf) = wire.split_at_mut(frame_len);
        let aad_end = write_app_metadata(&mut self.aad, metadata);
        let frame =
            self.inner
                .seal_into_anchored_aad(plaintext, frame_buf, &mut self.aad, aad_end)?;
        let signature = self
            .signing
            .sign(&message(&self.prefix_hash, metadata, frame));
        sig_buf.copy_from_slice(&signature.to_bytes());
        Ok(wire)
    }
}

/// Signed-only receiver. Never retry failed input as ordinary SFrame.
pub struct Receiver {
    inner: crate::Receiver,
    verifying: VerifyingKey,
    aad: [u8; AAD_LEN],
    prefix_hash: digest::Context,
}

impl Receiver {
    /// Pin an authorised public key from the authenticated roster.
    pub fn new(
        suite: Suite,
        kid: u64,
        base_key: &[u8],
        scope: Scope,
        public: &[u8; 32],
    ) -> Result<Self, Error> {
        let verifying = VerifyingKey::from_bytes(public).map_err(|_| Error::InvalidSigningKey)?;
        if verifying.is_weak() {
            return Err(Error::InvalidSigningKey);
        }
        let prefix = scope.prefix(suite, public);
        let prefix_hash = prehash_prefix(&prefix);
        Ok(Self {
            inner: crate::Receiver::new(suite, kid, base_key)?,
            verifying,
            aad: init_aad_buffer(&prefix),
            prefix_hash,
        })
    }

    #[cfg(target_arch = "wasm32")]
    #[inline]
    pub(crate) fn preview_plain_len(
        &self,
        wire: &[u8],
        metadata_len: usize,
    ) -> Result<usize, Error> {
        let n = wire
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(Error::Truncated)?;
        if metadata_len > MAX_APP_METADATA {
            return Err(Error::SizeLimit);
        }
        let binding_len = PREFIX + 2 + metadata_len;
        self.inner.preview_plain_len(&wire[..n], binding_len)
    }

    /// Check shape and replay eligibility, verify the signature, then authenticate
    /// and decrypt the SFrame. Neither failure commits the counter.
    pub fn open_in_place<'a>(
        &mut self,
        wire: &'a mut [u8],
        metadata: &[u8],
    ) -> Result<&'a mut [u8], Error> {
        let n = wire
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(Error::Truncated)?;
        if metadata.len() > MAX_APP_METADATA {
            return Err(Error::SizeLimit);
        }
        let (frame, suffix) = wire.split_at_mut(n);
        let binding_len = PREFIX + 2 + metadata.len();
        let preview = self.inner.preview(frame, binding_len)?;
        let signature = Signature::from_slice(suffix).map_err(|_| Error::Authentication)?;
        self.verifying
            .verify_strict(&message(&self.prefix_hash, metadata, frame), &signature)
            .map_err(|_| Error::Authentication)?;
        let aad_end = write_app_metadata(&mut self.aad, metadata);
        self.inner
            .open_checked_anchored_aad(frame, preview, &mut self.aad, aad_end)
    }

    /// Verify the signature, authenticate, and decrypt `wire` into a separate
    /// output buffer `out`, leaving `wire` untouched. On any error the entire
    /// `out` slice is zeroised and replay state remains unchanged.
    pub fn open_into<'a>(
        &mut self,
        wire: &[u8],
        metadata: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        let res = (|| -> Result<usize, Error> {
            let n = wire
                .len()
                .checked_sub(SIGNATURE_LEN)
                .ok_or(Error::Truncated)?;
            if metadata.len() > MAX_APP_METADATA {
                return Err(Error::SizeLimit);
            }
            let (frame, suffix) = wire.split_at(n);
            let binding_len = PREFIX + 2 + metadata.len();
            let preview = self.inner.preview(frame, binding_len)?;
            let len = frame.len() - preview.0 - crate::TAG_LEN;
            if out.len() < len {
                return Err(Error::BufferTooSmall);
            }
            let signature = Signature::from_slice(suffix).map_err(|_| Error::Authentication)?;
            self.verifying
                .verify_strict(&message(&self.prefix_hash, metadata, frame), &signature)
                .map_err(|_| Error::Authentication)?;
            let aad_end = write_app_metadata(&mut self.aad, metadata);
            self.inner
                .open_into_checked_anchored_aad(frame, out, preview, &mut self.aad, aad_end)
                .map(|plain| plain.len())
        })();
        match res {
            Ok(len) => Ok(&mut out[..len]),
            Err(e) => {
                out.zeroize();
                Err(e)
            }
        }
    }
}
