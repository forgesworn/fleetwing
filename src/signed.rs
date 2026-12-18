//! Experimental signed media profile, draft 1. See docs/signed-v1.md.
//!
//! Require an authenticated roster and a fresh device signing key for each
//! grant. Do not allow the relay to select the public key or disable signatures.
//! This outer envelope is a ForgeSworn extension, separate from RFC 9605.

use crate::provider::digest;
use crate::{Error, MAX_METADATA, Suite};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Extra wire bytes beyond the standard SFrame.
pub const SIGNATURE_LEN: usize = 64;
/// Storage overhead including maximum header, GCM tag and signature.
pub const OVERHEAD: usize = crate::OVERHEAD + SIGNATURE_LEN;

const DOMAIN: &[u8] = b"ForgeSworn SFrame signed v1\0";
const SIGN_DOMAIN: &[u8] = b"ForgeSworn signature v1\0";
const PREFIX: usize = DOMAIN.len() + 2 + 32 + 8 + 16 + 32;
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
    fn prefix(&self, suite: Suite, public: &[u8; 32]) -> [u8; PREFIX] {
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

fn bind<'a>(
    prefix: &[u8; PREFIX],
    metadata: &[u8],
    out: &'a mut [u8; MAX_METADATA],
) -> Result<&'a [u8], Error> {
    if metadata.len() > MAX_APP_METADATA {
        return Err(Error::SizeLimit);
    }
    out[..PREFIX].copy_from_slice(prefix);
    out[PREFIX..PREFIX + 2].copy_from_slice(&(metadata.len() as u16).to_be_bytes());
    let len = PREFIX + 2 + metadata.len();
    out[PREFIX + 2..len].copy_from_slice(metadata);
    Ok(&out[..len])
}

// Hash the complete ciphertext, including the header and tag. A member knows
// the GCM key. Signing just a GCM tag would not bind the content against them.
fn message(binding: &[u8], frame: &[u8]) -> [u8; SIGN_DOMAIN.len() + 32] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(binding);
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
    prefix: [u8; PREFIX],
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
        Ok(Self {
            inner: crate::Sender::new(suite, kid, base_key)?,
            signing,
            prefix,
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

    /// As for [crate::Sender::seal_in_place], reserving [OVERHEAD] extra bytes.
    pub fn seal_in_place<'a>(
        &mut self,
        storage: &'a mut [u8],
        len: usize,
        metadata: &[u8],
    ) -> Result<&'a mut [u8], Error> {
        if len > crate::MAX_PAYLOAD {
            return Err(Error::SizeLimit);
        }
        let storage = storage
            .get_mut(..len + OVERHEAD)
            .ok_or(Error::BufferTooSmall)?;
        let mut scratch = [0; MAX_METADATA];
        let binding = bind(&self.prefix, metadata, &mut scratch)?;
        let frame = self.inner.seal_in_place(storage, len, binding)?;
        let signature = self.signing.sign(&message(binding, frame));
        let offset = len + crate::OVERHEAD - frame.len();
        storage[len + crate::OVERHEAD..].copy_from_slice(&signature.to_bytes());
        Ok(&mut storage[offset..])
    }
}

/// Signed-only receiver. Never retry failed input as ordinary SFrame.
pub struct Receiver {
    inner: crate::Receiver,
    verifying: VerifyingKey,
    prefix: [u8; PREFIX],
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
        Ok(Self {
            inner: crate::Receiver::new(suite, kid, base_key)?,
            verifying,
            prefix: scope.prefix(suite, public),
        })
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
        let (frame, suffix) = wire.split_at_mut(n);
        let mut scratch = [0; MAX_METADATA];
        let binding = bind(&self.prefix, metadata, &mut scratch)?;
        let preview = self.inner.preview(frame, binding.len())?;
        let signature = Signature::from_slice(suffix).map_err(|_| Error::Authentication)?;
        self.verifying
            .verify_strict(&message(binding, frame), &signature)
            .map_err(|_| Error::Authentication)?;
        self.inner.open_checked(frame, binding, preview)
    }
}
