//! Fleetwing by ForgeSworn. RFC 9605 media frame encryption. One sender or receiver per fresh, independently keyed stream.
//!
//! This library supplies no key exchange. Never repeat a sending base key, even on
//! reconnect or after process restart. Rotate keys before retiring either context.
//! Discard failed frames silently. See the repository README for integration rules.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod crypto;
mod header;
mod replay;
#[cfg(feature = "signed")]
pub mod signed;

#[cfg(not(target_arch = "wasm32"))]
use aws_lc_rs as provider;
use core::fmt;
use crypto::Context;
pub use header::{Header, MAX_HEADER};
use provider::aead;
#[cfg(target_arch = "wasm32")]
use ring as provider;
use zeroize::Zeroize;

/// Both supported suites carry a full 128-bit authentication tag.
pub const TAG_LEN: usize = 16;
/// Reserve this many extra bytes in each buffer before writing a plaintext.
pub const OVERHEAD: usize = MAX_HEADER + TAG_LEN;
/// Local profile limit for authenticated, out-of-band metadata.
pub const MAX_METADATA: usize = 512;
/// Maximum plaintext size in bytes per SFrame operation.
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
/// Local per-key sending limit. Charge GHASH input blocks including the length block.
pub const BLOCK_BUDGET: u64 = 1 << 32;

/// Cipher suite selected in authenticated signalling. SFrame carries no suite field.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u16)]
pub enum Suite {
    /// AES_128_GCM_SHA256_128
    Aes128GcmSha256 = 4,
    /// AES_256_GCM_SHA512_128
    Aes256GcmSha512 = 5,
}

impl TryFrom<u16> for Suite {
    type Error = Error;
    fn try_from(value: u16) -> Result<Self, Error> {
        match value {
            4 => Ok(Self::Aes128GcmSha256),
            5 => Ok(Self::Aes256GcmSha512),
            _ => Err(Error::UnsupportedSuite),
        }
    }
}

/// Local failures. Never reflect these details back to a peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// No implicit fallback to another algorithm.
    UnsupportedSuite,
    /// Base keys must contain 16 to 64 bytes of random key material.
    KeyLength,
    /// An integer used more bytes than necessary.
    NonCanonical,
    /// The header or full authentication tag is missing.
    Truncated,
    /// The caller did not supply sufficient storage.
    BufferTooSmall,
    /// A local metadata or payload limit was exceeded.
    SizeLimit,
    /// No key is installed for this identifier.
    WrongKeyId,
    /// Counter or block budget exhausted. Provision a fresh key.
    RekeyRequired,
    /// The counter is too old or was already accepted.
    Replay,
    /// Invalid media or metadata. Discard the entire buffer.
    Authentication,
    /// The cryptographic provider could not complete the operation.
    Provider,
    /// Signing key was malformed or weak.
    InvalidSigningKey,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SFrame {self:?}")
    }
}
impl std::error::Error for Error {}

/// Single-owner, encryption-only context. No cloning, rewinding or caller-set nonces.
pub struct Sender {
    context: Context,
    next: Option<u64>,
    blocks_left: u64,
}

/// Single-owner, decryption-only context with a 128-counter replay window.
pub struct Receiver {
    context: Context,
    window: replay::Window,
}

// Both providers accept contiguous AAD. Only the small metadata field is copied.
// With no metadata we authenticate the original header directly.
#[inline]
fn aad<'a>(
    header: &'a [u8],
    metadata: &[u8],
    scratch: &'a mut [u8; MAX_HEADER + MAX_METADATA],
) -> aead::Aad<&'a [u8]> {
    if metadata.is_empty() {
        return aead::Aad::from(header);
    }
    let n = header.len() + metadata.len();
    scratch[..header.len()].copy_from_slice(header);
    scratch[header.len()..n].copy_from_slice(metadata);
    aead::Aad::from(&scratch[..n])
}

impl Sender {
    /// Create with a fresh base key and initial counter zero. The caller must
    /// ensure exclusive use of this key across all devices, restarts and streams.
    pub fn new(suite: Suite, kid: u64, base_key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(suite, kid, base_key)?,
            next: Some(0),
            blocks_left: BLOCK_BUDGET,
        })
    }

    /// Remaining budget for planning proactive key rotation.
    pub fn blocks_left(&self) -> u64 {
        self.blocks_left
    }

    /// Write plaintext starting at offset [MAX_HEADER], leaving [TAG_LEN] bytes
    /// at the end. Only transmit the returned subslice, never the entire storage.
    /// Metadata is authenticated out of band and excluded from this slice.
    pub fn seal_in_place<'a>(
        &mut self,
        storage: &'a mut [u8],
        len: usize,
        metadata: &[u8],
    ) -> Result<&'a mut [u8], Error> {
        if len > MAX_PAYLOAD || metadata.len() > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        let storage = storage
            .get_mut(..len + OVERHEAD)
            .ok_or(Error::BufferTooSmall)?;
        let counter = self.next.ok_or(Error::RekeyRequired)?;
        let mut header = [0; MAX_HEADER];
        let n = Header {
            kid: self.context.kid,
            counter,
        }
        .encode(&mut header);
        let blocks = len.div_ceil(16) + (n + metadata.len()).div_ceil(16) + 1;
        // Reserve before invoking the provider. Even a failed invocation burns the nonce.
        self.blocks_left = self
            .blocks_left
            .checked_sub(blocks as u64)
            .ok_or(Error::RekeyRequired)?;
        self.next = counter.checked_add(1);

        let wire = &mut storage[MAX_HEADER - n..];
        let (prefix, body) = wire.split_at_mut(n);
        prefix.copy_from_slice(&header[..n]);
        let (payload, suffix) = body.split_at_mut(len);
        let tag = self
            .context
            .key
            .seal_in_place_separate_tag(
                self.context.nonce(counter),
                aad(prefix, metadata, &mut [0; MAX_HEADER + MAX_METADATA]),
                payload,
            )
            .map_err(|_| Error::Provider)?;
        suffix.copy_from_slice(tag.as_ref());
        Ok(wire)
    }
}

impl Receiver {
    /// Install an incoming key once. Preserve this context across reconnects.
    pub fn new(suite: Suite, kid: u64, base_key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(suite, kid, base_key)?,
            window: replay::Window::default(),
        })
    }

    /// Authenticate, decrypt and mark a complete frame as received. Render only
    /// the returned plaintext. On any error discard the frame without retrying.
    pub fn open_in_place<'a>(
        &mut self,
        wire: &'a mut [u8],
        metadata: &[u8],
    ) -> Result<&'a mut [u8], Error> {
        let preview = self.preview(wire, metadata.len())?;
        self.open_checked(wire, metadata, preview)
    }

    fn open_checked<'a>(
        &mut self,
        wire: &'a mut [u8],
        metadata: &[u8],
        (n, counter, next_window): (usize, u64, replay::Window),
    ) -> Result<&'a mut [u8], Error> {
        let (prefix, body) = wire.split_at_mut(n);
        let nonce = self.context.nonce(counter);
        let result = self.context.key.open_in_place(
            nonce,
            aad(prefix, metadata, &mut [0; MAX_HEADER + MAX_METADATA]),
            body,
        );
        if result.is_err() {
            body.zeroize();
            return Err(Error::Authentication);
        }
        self.window = next_window;
        let len = body.len() - TAG_LEN;
        Ok(&mut body[..len])
    }

    fn preview(
        &self,
        wire: &[u8],
        metadata_len: usize,
    ) -> Result<(usize, u64, replay::Window), Error> {
        let (header, n) = Header::parse(wire)?;
        let len = wire
            .len()
            .checked_sub(n + TAG_LEN)
            .ok_or(Error::Truncated)?;
        if len > MAX_PAYLOAD || metadata_len > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        if header.kid != self.context.kid {
            return Err(Error::WrongKeyId);
        }
        Ok((n, header.counter, self.window.preview(header.counter)?))
    }
}

#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
mod wasm;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
