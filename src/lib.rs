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
    aad: [u8; 64],
}

/// Single-owner, decryption-only context with a 128-counter replay window.
pub struct Receiver {
    context: Context,
    window: replay::Window,
    aad: [u8; 64],
}

// Both providers accept contiguous AAD. Reuse a 64-byte inline buffer inside
// the context to avoid stack zero-initialisation on the common empty- and
// small-metadata paths.
#[inline(always)]
fn with_aad<R>(
    scratch: &mut [u8; 64],
    header: &[u8],
    metadata: &[u8],
    f: impl FnOnce(aead::Aad<&[u8]>) -> R,
) -> R {
    if metadata.is_empty() {
        return f(aead::Aad::from(header));
    }
    let n = header.len() + metadata.len();
    if n <= scratch.len() {
        scratch[..header.len()].copy_from_slice(header);
        scratch[header.len()..n].copy_from_slice(metadata);
        return f(aead::Aad::from(&scratch[..n]));
    }
    with_large_aad(header, metadata, f)
}

#[cold]
#[inline(never)]
fn with_large_aad<R>(header: &[u8], metadata: &[u8], f: impl FnOnce(aead::Aad<&[u8]>) -> R) -> R {
    let mut scratch = [0u8; MAX_HEADER + MAX_METADATA];
    let n = header.len() + metadata.len();
    scratch[..header.len()].copy_from_slice(header);
    scratch[header.len()..n].copy_from_slice(metadata);
    f(aead::Aad::from(&scratch[..n]))
}

impl Sender {
    /// Create with a fresh base key and initial counter zero. The caller must
    /// ensure exclusive use of this key across all devices, restarts and streams.
    pub fn new(suite: Suite, kid: u64, base_key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(suite, kid, base_key)?,
            next: Some(0),
            blocks_left: BLOCK_BUDGET,
            aad: [0; 64],
        })
    }

    /// Remaining budget for planning proactive key rotation.
    pub fn blocks_left(&self) -> u64 {
        self.blocks_left
    }

    #[cfg(target_arch = "wasm32")]
    #[inline]
    pub(crate) fn next_wire_len(&self, payload_len: usize) -> Result<usize, Error> {
        let counter = self.next.ok_or(Error::RekeyRequired)?;
        Ok(self.context.kid.header_len(counter) + payload_len + TAG_LEN)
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
        let (counter, n) = self.reserve(len, metadata.len())?;

        let wire = &mut storage[MAX_HEADER - n..];
        let (prefix, body) = wire.split_at_mut(n);
        self.context.kid.write_header(counter, prefix);
        let (payload, suffix) = body.split_at_mut(len);
        let context = &self.context;
        let result = with_aad(&mut self.aad, prefix, metadata, |aad| {
            context.seal_in_place_tag(counter, aad, payload, suffix)
        });
        if result.is_err() {
            wire.zeroize();
            return Err(Error::Provider);
        }
        Ok(wire)
    }

    /// Encrypt `plaintext` into a separate output buffer `out`, leaving
    /// `plaintext` untouched and requiring no leading headroom. Reserve at
    /// least `plaintext.len() + OVERHEAD` bytes in `out` (or the exact encoded
    /// header length plus `plaintext.len() + TAG_LEN`).
    pub fn seal_into<'a>(
        &mut self,
        plaintext: &[u8],
        metadata: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        let len = plaintext.len();
        if len > MAX_PAYLOAD || metadata.len() > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        let counter = self.next.ok_or(Error::RekeyRequired)?;
        let n = self.context.kid.header_len(counter);
        let total = n + len + TAG_LEN;
        let wire = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
        self.commit_reservation(counter, n, len, metadata.len())?;

        let (prefix, body) = wire.split_at_mut(n);
        self.context.kid.write_header(counter, prefix);
        let (out_ct, out_tag) = body.split_at_mut(len);
        let context = &self.context;
        let result = with_aad(&mut self.aad, prefix, metadata, |aad| {
            context.seal_out_of_place(counter, aad, plaintext, out_ct, out_tag)
        });
        if result.is_err() {
            wire.zeroize();
            return Err(Error::Provider);
        }
        Ok(wire)
    }

    #[cfg(feature = "signed")]
    #[inline]
    pub(crate) fn seal_in_place_anchored_aad<'a>(
        &mut self,
        storage: &'a mut [u8],
        len: usize,
        aad_buf: &mut [u8; MAX_HEADER + MAX_METADATA],
        aad_end: usize,
    ) -> Result<&'a mut [u8], Error> {
        let binding_len = aad_end - MAX_HEADER;
        if len > MAX_PAYLOAD || binding_len > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        let storage = storage
            .get_mut(..len + OVERHEAD)
            .ok_or(Error::BufferTooSmall)?;
        let (counter, n) = self.reserve(len, binding_len)?;

        let wire = &mut storage[MAX_HEADER - n..];
        let (prefix, body) = wire.split_at_mut(n);
        self.context.kid.write_header(counter, prefix);
        let aad_start = MAX_HEADER - n;
        aad_buf[aad_start..MAX_HEADER].copy_from_slice(prefix);
        let (payload, suffix) = body.split_at_mut(len);
        let result = self.context.seal_in_place_tag(
            counter,
            aead::Aad::from(&aad_buf[aad_start..aad_end]),
            payload,
            suffix,
        );
        if result.is_err() {
            wire.zeroize();
            return Err(Error::Provider);
        }
        Ok(wire)
    }

    #[cfg(feature = "signed")]
    #[inline]
    pub(crate) fn seal_into_anchored_aad<'a>(
        &mut self,
        plaintext: &[u8],
        out: &'a mut [u8],
        aad_buf: &mut [u8; MAX_HEADER + MAX_METADATA],
        aad_end: usize,
    ) -> Result<&'a mut [u8], Error> {
        let len = plaintext.len();
        let binding_len = aad_end - MAX_HEADER;
        if len > MAX_PAYLOAD || binding_len > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        let counter = self.next.ok_or(Error::RekeyRequired)?;
        let n = self.context.kid.header_len(counter);
        let total = n + len + TAG_LEN;
        let wire = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
        self.commit_reservation(counter, n, len, binding_len)?;

        let (prefix, body) = wire.split_at_mut(n);
        self.context.kid.write_header(counter, prefix);
        let aad_start = MAX_HEADER - n;
        aad_buf[aad_start..MAX_HEADER].copy_from_slice(prefix);
        let (out_ct, out_tag) = body.split_at_mut(len);
        let result = self.context.seal_out_of_place(
            counter,
            aead::Aad::from(&aad_buf[aad_start..aad_end]),
            plaintext,
            out_ct,
            out_tag,
        );
        if result.is_err() {
            wire.zeroize();
            return Err(Error::Provider);
        }
        Ok(wire)
    }

    #[inline]
    fn reserve(&mut self, len: usize, metadata_len: usize) -> Result<(u64, usize), Error> {
        let counter = self.next.ok_or(Error::RekeyRequired)?;
        let n = self.context.kid.header_len(counter);
        self.commit_reservation(counter, n, len, metadata_len)?;
        Ok((counter, n))
    }

    #[inline]
    fn commit_reservation(
        &mut self,
        counter: u64,
        header_len: usize,
        len: usize,
        metadata_len: usize,
    ) -> Result<(), Error> {
        let blocks = len.div_ceil(16) + (header_len + metadata_len).div_ceil(16) + 1;
        // Reserve before invoking the provider. Even a failed invocation burns the nonce.
        self.blocks_left = self
            .blocks_left
            .checked_sub(blocks as u64)
            .ok_or(Error::RekeyRequired)?;
        self.next = counter.checked_add(1);
        Ok(())
    }
}

impl Receiver {
    /// Install an incoming key once. Preserve this context across reconnects.
    pub fn new(suite: Suite, kid: u64, base_key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(suite, kid, base_key)?,
            window: replay::Window::default(),
            aad: [0; 64],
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

    /// Authenticate and decrypt `wire` into a separate output buffer `out`,
    /// leaving `wire` untouched. On any error the entire `out` slice is
    /// zeroised and replay state remains unchanged.
    pub fn open_into<'a>(
        &mut self,
        wire: &[u8],
        metadata: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        let res = (|| -> Result<usize, Error> {
            let preview = self.preview(wire, metadata.len())?;
            self.open_into_checked(wire, metadata, out, preview)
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

    #[inline]
    fn open_checked<'a>(
        &mut self,
        wire: &'a mut [u8],
        metadata: &[u8],
        (n, counter, next_window): (usize, u64, replay::Window),
    ) -> Result<&'a mut [u8], Error> {
        let (prefix, body) = wire.split_at_mut(n);
        let len = body.len() - TAG_LEN;
        let (payload, tag) = body.split_at_mut(len);
        let context = &self.context;
        let result = with_aad(&mut self.aad, prefix, metadata, |aad| {
            context.open_in_place_split(counter, aad, payload, tag)
        });
        if result.is_err() {
            body.zeroize();
            return Err(Error::Authentication);
        }
        self.window = next_window;
        Ok(&mut body[..len])
    }

    #[inline]
    fn open_into_checked<'a>(
        &mut self,
        wire: &[u8],
        metadata: &[u8],
        out: &'a mut [u8],
        (n, counter, next_window): (usize, u64, replay::Window),
    ) -> Result<&'a mut [u8], Error> {
        let (prefix, body) = wire.split_at(n);
        let len = body.len() - TAG_LEN;
        let dest = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let (ciphertext, tag) = body.split_at(len);
        let context = &self.context;
        let result = with_aad(&mut self.aad, prefix, metadata, |aad| {
            context.open_out_of_place(counter, aad, ciphertext, tag, dest)
        });
        if result.is_err() {
            return Err(Error::Authentication);
        }
        self.window = next_window;
        Ok(dest)
    }

    #[cfg(feature = "signed")]
    #[inline]
    pub(crate) fn open_checked_anchored_aad<'a>(
        &mut self,
        wire: &'a mut [u8],
        (n, counter, next_window): (usize, u64, replay::Window),
        aad_buf: &mut [u8; MAX_HEADER + MAX_METADATA],
        aad_end: usize,
    ) -> Result<&'a mut [u8], Error> {
        let (prefix, body) = wire.split_at_mut(n);
        let len = body.len() - TAG_LEN;
        let (payload, tag) = body.split_at_mut(len);
        let aad_start = MAX_HEADER - n;
        aad_buf[aad_start..MAX_HEADER].copy_from_slice(prefix);
        let result = self.context.open_in_place_split(
            counter,
            aead::Aad::from(&aad_buf[aad_start..aad_end]),
            payload,
            tag,
        );
        if result.is_err() {
            body.zeroize();
            return Err(Error::Authentication);
        }
        self.window = next_window;
        Ok(&mut body[..len])
    }

    #[cfg(feature = "signed")]
    #[inline]
    pub(crate) fn open_into_checked_anchored_aad<'a>(
        &mut self,
        wire: &[u8],
        out: &'a mut [u8],
        (n, counter, next_window): (usize, u64, replay::Window),
        aad_buf: &mut [u8; MAX_HEADER + MAX_METADATA],
        aad_end: usize,
    ) -> Result<&'a mut [u8], Error> {
        let (prefix, body) = wire.split_at(n);
        let len = body.len() - TAG_LEN;
        let dest = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let (ciphertext, tag) = body.split_at(len);
        let aad_start = MAX_HEADER - n;
        aad_buf[aad_start..MAX_HEADER].copy_from_slice(prefix);
        let result = self.context.open_out_of_place(
            counter,
            aead::Aad::from(&aad_buf[aad_start..aad_end]),
            ciphertext,
            tag,
            dest,
        );
        if result.is_err() {
            return Err(Error::Authentication);
        }
        self.window = next_window;
        Ok(dest)
    }

    #[cfg(target_arch = "wasm32")]
    #[inline]
    pub(crate) fn preview_plain_len(
        &self,
        wire: &[u8],
        metadata_len: usize,
    ) -> Result<usize, Error> {
        let (n, _, _) = self.preview(wire, metadata_len)?;
        Ok(wire.len() - n - TAG_LEN)
    }

    #[inline]
    fn preview(
        &self,
        wire: &[u8],
        metadata_len: usize,
    ) -> Result<(usize, u64, replay::Window), Error> {
        if let Some((counter, n)) = self.context.kid.parse_matching(wire)? {
            let len = wire
                .len()
                .checked_sub(n + TAG_LEN)
                .ok_or(Error::Truncated)?;
            if len > MAX_PAYLOAD || metadata_len > MAX_METADATA {
                return Err(Error::SizeLimit);
            }
            return Ok((n, counter, self.window.preview(counter)?));
        }
        self.preview_mismatch(wire, metadata_len)
    }

    #[cold]
    #[inline(never)]
    fn preview_mismatch(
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
        if header.kid != self.context.kid.kid {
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
