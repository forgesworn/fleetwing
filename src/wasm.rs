// Worker bindings. Keep typed arrays at the edge and enforce lengths before
// copying into Wasm. Frame storage grows monotonically and is zeroised on drop.
use crate::crypto::{KEY_LABEL, SALT_LABEL, nonce_bytes};
use crate::header::{EncodedKid, Header};
use crate::{
    BLOCK_BUDGET, Error, MAX_HEADER, MAX_METADATA, MAX_PAYLOAD, OVERHEAD, Receiver, Sender, Suite,
    TAG_LEN,
};
#[cfg(feature = "signed")]
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn js_error(error: Error) -> JsValue {
    JsValue::from_str(&error.to_string())
}

fn suite(id: f64) -> Result<Suite, JsValue> {
    match id {
        4.0 => Ok(Suite::Aes128GcmSha256),
        5.0 => Ok(Suite::Aes256GcmSha512),
        _ => Err(js_error(Error::UnsupportedSuite)),
    }
}

fn integer(value: JsValue) -> Result<u64, JsValue> {
    u64::try_from(value).map_err(|_| JsValue::from_str("Expected unsigned 64-bit BigInt"))
}

fn copy<'a>(input: &Uint8Array, out: &'a mut [u8]) -> Result<&'a [u8], JsValue> {
    let dest = out
        .get_mut(..input.length() as usize)
        .ok_or_else(|| js_error(Error::SizeLimit))?;
    input.copy_to(dest);
    Ok(dest)
}

#[inline]
fn with_meta<R>(
    input: &Uint8Array,
    f: impl FnOnce(&[u8]) -> Result<R, JsValue>,
) -> Result<R, JsValue> {
    let len = input.length() as usize;
    if len == 0 {
        return f(&[]);
    }
    if len <= 64 {
        let mut small = [0u8; 64];
        input.copy_to(&mut small[..len]);
        return f(&small[..len]);
    }
    if len > MAX_METADATA {
        return Err(js_error(Error::SizeLimit));
    }
    let mut large = [0u8; MAX_METADATA];
    input.copy_to(&mut large[..len]);
    f(&large[..len])
}

#[inline]
fn ensure_len(buf: &mut Vec<u8>, needed: usize) {
    if buf.len() < needed {
        buf.resize(needed, 0);
    }
}

#[cfg(feature = "signed")]
fn fixed<const N: usize>(input: &Uint8Array) -> Result<[u8; N], JsValue> {
    if input.length() as usize != N {
        return Err(JsValue::from_str("Invalid fixed-width value"));
    }
    let mut bytes = [0; N];
    input.copy_to(&mut bytes);
    Ok(bytes)
}

enum SendMode {
    Standard(Box<Sender>),
    #[cfg(feature = "signed")]
    Signed(Box<crate::signed::Sender>),
}

#[wasm_bindgen]
pub struct FrameSender {
    inner: SendMode,
    buf: Vec<u8>,
}

impl Drop for FrameSender {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl FrameSender {
    fn seal_bytes<'a>(&'a mut self, data: &Uint8Array, meta: &[u8]) -> Result<&'a [u8], JsValue> {
        let len = data.length() as usize;
        if len > MAX_PAYLOAD {
            return Err(js_error(Error::SizeLimit));
        }
        let extra = match self.inner {
            SendMode::Standard(_) => OVERHEAD,
            #[cfg(feature = "signed")]
            SendMode::Signed(_) => crate::signed::OVERHEAD,
        };
        let needed = len + extra;
        ensure_len(&mut self.buf, needed);
        data.copy_to(&mut self.buf[MAX_HEADER..MAX_HEADER + len]);
        let slice = &mut self.buf[..needed];
        let range = match &mut self.inner {
            SendMode::Standard(tx) => tx.seal_in_place(slice, len, meta),
            #[cfg(feature = "signed")]
            SendMode::Signed(tx) => tx.seal_in_place(slice, len, meta),
        }
        .map(|wire| {
            let wire_len = wire.len();
            needed - wire_len..needed
        });
        match range {
            Ok(r) => Ok(&self.buf[r]),
            Err(e) => {
                self.buf[..needed].zeroize();
                Err(js_error(e))
            }
        }
    }
}

#[wasm_bindgen]
impl FrameSender {
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        key: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let mut secret = Zeroizing::new([0; 64]);
        let tx = Sender::new(suite(id)?, integer(kid)?, copy(key, secret.as_mut())?)
            .map_err(js_error)?;
        Ok(Self {
            inner: SendMode::Standard(Box::new(tx)),
            buf: Vec::new(),
        })
    }

    #[cfg(feature = "signed")]
    pub fn signed(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        key: &Uint8Array,
        call: &Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "bigint")] epoch: JsValue,
        track: &Uint8Array,
        seed: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let scope = crate::signed::Scope {
            call: fixed(call)?,
            epoch: integer(epoch)?,
            track: fixed(track)?,
        };
        let mut secret = Zeroizing::new([0; 64]);
        let seed = Zeroizing::new(fixed(seed)?);
        let tx = crate::signed::Sender::new(
            suite(id)?,
            integer(kid)?,
            copy(key, secret.as_mut())?,
            scope,
            &seed,
        )
        .map_err(js_error)?;
        Ok(Self {
            inner: SendMode::Signed(Box::new(tx)),
            buf: Vec::new(),
        })
    }

    #[cfg(feature = "signed")]
    pub fn public_key(&self) -> Result<Uint8Array, JsValue> {
        match &self.inner {
            SendMode::Signed(tx) => Ok(Uint8Array::from(tx.public_key().as_slice())),
            _ => Err(JsValue::from_str("Unsigned sender")),
        }
    }

    pub fn blocks_left(&self) -> u64 {
        match &self.inner {
            SendMode::Standard(tx) => tx.blocks_left(),
            #[cfg(feature = "signed")]
            SendMode::Signed(tx) => tx.blocks_left(),
        }
    }

    pub fn seal(
        &mut self,
        data: &Uint8Array,
        metadata: &Uint8Array,
    ) -> Result<Uint8Array, JsValue> {
        with_meta(metadata, |meta| {
            let wire = self.seal_bytes(data, meta)?;
            Ok(Uint8Array::from(wire))
        })
    }

    /// Seal into a caller-supplied `out` typed array without allocating a new
    /// `Uint8Array`, returning the exact wire byte length written.
    pub fn seal_into(
        &mut self,
        data: &Uint8Array,
        metadata: &Uint8Array,
        out: &Uint8Array,
    ) -> Result<usize, JsValue> {
        let len = data.length() as usize;
        if len > MAX_PAYLOAD {
            return Err(js_error(Error::SizeLimit));
        }
        let wire_len = match &self.inner {
            SendMode::Standard(tx) => tx.next_wire_len(len),
            #[cfg(feature = "signed")]
            SendMode::Signed(tx) => tx.next_wire_len(len),
        }
        .map_err(js_error)?;
        if (out.length() as usize) < wire_len {
            return Err(js_error(Error::BufferTooSmall));
        }
        with_meta(metadata, |meta| {
            let wire = self.seal_bytes(data, meta)?;
            out.subarray(0, wire.len() as u32).copy_from(wire);
            Ok(wire.len())
        })
    }
}

enum ReceiveMode {
    Standard(Box<Receiver>),
    #[cfg(feature = "signed")]
    Signed(Box<crate::signed::Receiver>),
}

#[wasm_bindgen]
pub struct FrameReceiver {
    inner: ReceiveMode,
    buf: Vec<u8>,
}

impl Drop for FrameReceiver {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[wasm_bindgen]
impl FrameReceiver {
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        key: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let mut secret = Zeroizing::new([0; 64]);
        let rx = Receiver::new(suite(id)?, integer(kid)?, copy(key, secret.as_mut())?)
            .map_err(js_error)?;
        Ok(Self {
            inner: ReceiveMode::Standard(Box::new(rx)),
            buf: Vec::new(),
        })
    }

    #[cfg(feature = "signed")]
    pub fn signed(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        key: &Uint8Array,
        call: &Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "bigint")] epoch: JsValue,
        track: &Uint8Array,
        public: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let scope = crate::signed::Scope {
            call: fixed(call)?,
            epoch: integer(epoch)?,
            track: fixed(track)?,
        };
        let mut secret = Zeroizing::new([0; 64]);
        let rx = crate::signed::Receiver::new(
            suite(id)?,
            integer(kid)?,
            copy(key, secret.as_mut())?,
            scope,
            &fixed(public)?,
        )
        .map_err(js_error)?;
        Ok(Self {
            inner: ReceiveMode::Signed(Box::new(rx)),
            buf: Vec::new(),
        })
    }

    pub fn open(
        &mut self,
        data: &Uint8Array,
        metadata: &Uint8Array,
    ) -> Result<Uint8Array, JsValue> {
        let len = data.length() as usize;
        let extra = match self.inner {
            ReceiveMode::Standard(_) => OVERHEAD,
            #[cfg(feature = "signed")]
            ReceiveMode::Signed(_) => crate::signed::OVERHEAD,
        };
        if len > MAX_PAYLOAD + extra {
            return Err(js_error(Error::SizeLimit));
        }
        with_meta(metadata, |meta| {
            ensure_len(&mut self.buf, len);
            let slice = &mut self.buf[..len];
            data.copy_to(slice);
            let plain = match &mut self.inner {
                ReceiveMode::Standard(rx) => rx.open_in_place(slice, meta),
                #[cfg(feature = "signed")]
                ReceiveMode::Signed(rx) => rx.open_in_place(slice, meta),
            }
            .map_err(js_error)?;
            let result = Uint8Array::from(&*plain);
            plain.zeroize();
            Ok(result)
        })
    }

    /// Open into a caller-supplied `out` typed array without allocating a new
    /// `Uint8Array`, returning the exact plaintext byte length written. On any
    /// error `out` is zero-filled.
    pub fn open_into(
        &mut self,
        data: &Uint8Array,
        metadata: &Uint8Array,
        out: &Uint8Array,
    ) -> Result<usize, JsValue> {
        let res = (|| -> Result<usize, JsValue> {
            let len = data.length() as usize;
            let extra = match self.inner {
                ReceiveMode::Standard(_) => OVERHEAD,
                #[cfg(feature = "signed")]
                ReceiveMode::Signed(_) => crate::signed::OVERHEAD,
            };
            if len > MAX_PAYLOAD + extra {
                return Err(js_error(Error::SizeLimit));
            }
            with_meta(metadata, |meta| {
                ensure_len(&mut self.buf, len);
                let slice = &mut self.buf[..len];
                data.copy_to(slice);
                let plain_len = match &self.inner {
                    ReceiveMode::Standard(rx) => rx.preview_plain_len(slice, meta.len()),
                    #[cfg(feature = "signed")]
                    ReceiveMode::Signed(rx) => rx.preview_plain_len(slice, meta.len()),
                }
                .map_err(js_error)?;
                if (out.length() as usize) < plain_len {
                    return Err(js_error(Error::BufferTooSmall));
                }
                let plain = match &mut self.inner {
                    ReceiveMode::Standard(rx) => rx.open_in_place(slice, meta),
                    #[cfg(feature = "signed")]
                    ReceiveMode::Signed(rx) => rx.open_in_place(slice, meta),
                }
                .map_err(js_error)?;
                let written = plain.len();
                out.subarray(0, written as u32).copy_from(plain);
                plain.zeroize();
                Ok(written)
            })
        })();
        if res.is_err() {
            out.fill(0, 0, out.length());
        }
        res
    }
}

fn hkdf_info_bytes(suite: Suite, kid: u64) -> Uint8Array {
    let (hash_id, key_bits): (u8, u16) = match suite {
        Suite::Aes128GcmSha256 => (0, 128),
        Suite::Aes256GcmSha512 => (1, 256),
    };
    let kid_bytes = kid.to_be_bytes();
    let suite_bytes = (suite as u16).to_be_bytes();
    let key_len = KEY_LABEL.len() + 10;
    let mut out = [0u8; 4 + 32 + 33];
    out[0] = hash_id;
    out[1..3].copy_from_slice(&key_bits.to_be_bytes());
    out[3] = key_len as u8;
    let mut pos = 4;
    for part in [
        KEY_LABEL,
        &kid_bytes,
        &suite_bytes,
        SALT_LABEL,
        &kid_bytes,
        &suite_bytes,
    ] {
        out[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    Uint8Array::from(&out[..pos])
}

#[cfg(feature = "signed")]
enum SubtleSignMode {
    Seed(SigningKey),
    External([u8; 32]),
}

#[cfg(feature = "signed")]
struct SubtleSignedSend {
    signer: SubtleSignMode,
    prefix: [u8; crate::signed::PREFIX],
}

/// Internal protocol state machine for the Web Crypto (`subtle.js`) sender.
/// Do not transmit its outputs without Web Crypto AEAD encryption.
#[wasm_bindgen]
pub struct SubtleSenderState {
    suite: Suite,
    kid: EncodedKid,
    salt: Zeroizing<[u8; 12]>,
    salt_set: bool,
    next: Option<u64>,
    blocks_left: u64,
    #[cfg(feature = "signed")]
    signed: Option<SubtleSignedSend>,
    scratch: [u8; 1 + 12 + MAX_HEADER + MAX_METADATA],
}

impl Drop for SubtleSenderState {
    fn drop(&mut self) {
        self.scratch.zeroize();
    }
}

impl SubtleSenderState {
    fn check_limits(&self, payload_len: usize, meta_len: usize) -> Result<usize, Error> {
        if payload_len > MAX_PAYLOAD {
            return Err(Error::SizeLimit);
        }
        #[cfg(feature = "signed")]
        if self.signed.is_some() {
            if meta_len > crate::signed::MAX_APP_METADATA {
                return Err(Error::SizeLimit);
            }
            return Ok(crate::signed::PREFIX + 2 + meta_len);
        }
        if meta_len > MAX_METADATA {
            return Err(Error::SizeLimit);
        }
        Ok(meta_len)
    }

    fn extra_overhead(&self) -> usize {
        #[cfg(feature = "signed")]
        if self.signed.is_some() {
            return TAG_LEN + crate::signed::SIGNATURE_LEN;
        }
        TAG_LEN
    }
}

#[wasm_bindgen]
impl SubtleSenderState {
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        base_key_len: usize,
    ) -> Result<Self, JsValue> {
        let s = suite(id)?;
        let kid_val = integer(kid)?;
        if !(16..=64).contains(&base_key_len) {
            return Err(js_error(Error::KeyLength));
        }
        Ok(Self {
            suite: s,
            kid: EncodedKid::new(kid_val),
            salt: Zeroizing::new([0; 12]),
            salt_set: false,
            next: Some(0),
            blocks_left: BLOCK_BUDGET,
            #[cfg(feature = "signed")]
            signed: None,
            scratch: [0; 1 + 12 + MAX_HEADER + MAX_METADATA],
        })
    }

    #[cfg(feature = "signed")]
    pub fn signed(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        base_key_len: usize,
        call: &Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "bigint")] epoch: JsValue,
        track: &Uint8Array,
        seed: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let s = suite(id)?;
        let kid_val = integer(kid)?;
        if !(16..=64).contains(&base_key_len) {
            return Err(js_error(Error::KeyLength));
        }
        let scope = crate::signed::Scope {
            call: fixed(call)?,
            epoch: integer(epoch)?,
            track: fixed(track)?,
        };
        let seed = Zeroizing::new(fixed(seed)?);
        let signing = SigningKey::from_bytes(&seed);
        let prefix = scope.prefix(s, signing.verifying_key().as_bytes());
        Ok(Self {
            suite: s,
            kid: EncodedKid::new(kid_val),
            salt: Zeroizing::new([0; 12]),
            salt_set: false,
            next: Some(0),
            blocks_left: BLOCK_BUDGET,
            signed: Some(SubtleSignedSend {
                signer: SubtleSignMode::Seed(signing),
                prefix,
            }),
            scratch: [0; 1 + 12 + MAX_HEADER + MAX_METADATA],
        })
    }

    #[cfg(feature = "signed")]
    pub fn signed_external(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        base_key_len: usize,
        call: &Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "bigint")] epoch: JsValue,
        track: &Uint8Array,
        public: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let s = suite(id)?;
        let kid_val = integer(kid)?;
        if !(16..=64).contains(&base_key_len) {
            return Err(js_error(Error::KeyLength));
        }
        let scope = crate::signed::Scope {
            call: fixed(call)?,
            epoch: integer(epoch)?,
            track: fixed(track)?,
        };
        let pub_bytes: [u8; 32] = fixed(public)?;
        let verifying =
            VerifyingKey::from_bytes(&pub_bytes).map_err(|_| js_error(Error::InvalidSigningKey))?;
        if verifying.is_weak() {
            return Err(js_error(Error::InvalidSigningKey));
        }
        let prefix = scope.prefix(s, &pub_bytes);
        Ok(Self {
            suite: s,
            kid: EncodedKid::new(kid_val),
            salt: Zeroizing::new([0; 12]),
            salt_set: false,
            next: Some(0),
            blocks_left: BLOCK_BUDGET,
            signed: Some(SubtleSignedSend {
                signer: SubtleSignMode::External(pub_bytes),
                prefix,
            }),
            scratch: [0; 1 + 12 + MAX_HEADER + MAX_METADATA],
        })
    }

    pub fn hkdf_info(&self) -> Uint8Array {
        hkdf_info_bytes(self.suite, self.kid.kid)
    }

    pub fn set_salt(&mut self, salt: &Uint8Array) -> Result<(), JsValue> {
        if self.salt_set || salt.length() != 12 {
            return Err(js_error(Error::Provider));
        }
        salt.copy_to(self.salt.as_mut_slice());
        self.salt_set = true;
        Ok(())
    }

    pub fn is_signed(&self) -> bool {
        #[cfg(feature = "signed")]
        {
            self.signed.is_some()
        }
        #[cfg(not(feature = "signed"))]
        {
            false
        }
    }

    pub fn blocks_left(&self) -> u64 {
        self.blocks_left
    }

    #[cfg(feature = "signed")]
    pub fn public_key(&self) -> Result<Uint8Array, JsValue> {
        match &self.signed {
            Some(SubtleSignedSend {
                signer: SubtleSignMode::Seed(sk),
                ..
            }) => Ok(Uint8Array::from(sk.verifying_key().as_bytes().as_slice())),
            Some(SubtleSignedSend {
                signer: SubtleSignMode::External(pk),
                ..
            }) => Ok(Uint8Array::from(pk.as_slice())),
            None => Err(JsValue::from_str("Unsigned sender")),
        }
    }

    pub fn next_wire_len(&self, payload_len: usize, metadata_len: usize) -> Result<usize, JsValue> {
        if !self.salt_set {
            return Err(js_error(Error::Provider));
        }
        self.check_limits(payload_len, metadata_len)
            .map_err(js_error)?;
        let counter = self.next.ok_or_else(|| js_error(Error::RekeyRequired))?;
        Ok(self.kid.header_len(counter) + payload_len + self.extra_overhead())
    }

    /// Reserve the next counter and block budget, returning packed bytes:
    /// `[header_len (1 B)] || [nonce (12 B)] || [aad = header || (metadata or binding)]`.
    pub fn prepare_seal(
        &mut self,
        payload_len: usize,
        metadata: &Uint8Array,
    ) -> Result<Uint8Array, JsValue> {
        if !self.salt_set {
            return Err(js_error(Error::Provider));
        }
        let meta_len = metadata.length() as usize;
        let aad_extra_len = self.check_limits(payload_len, meta_len).map_err(js_error)?;
        let counter = self.next.ok_or_else(|| js_error(Error::RekeyRequired))?;
        let n = self.kid.header_len(counter);
        let blocks = payload_len.div_ceil(16) + (n + aad_extra_len).div_ceil(16) + 1;
        // Reserve before calling Web Crypto so even a failed encrypt burns the nonce.
        self.blocks_left = self
            .blocks_left
            .checked_sub(blocks as u64)
            .ok_or_else(|| js_error(Error::RekeyRequired))?;
        self.next = counter.checked_add(1);

        self.scratch[0] = n as u8;
        self.scratch[1..13].copy_from_slice(&nonce_bytes(&self.salt, counter));
        self.kid
            .write_header(counter, &mut self.scratch[13..13 + n]);
        let mut pos = 13 + n;
        #[cfg(feature = "signed")]
        if let Some(signed) = &self.signed {
            self.scratch[pos..pos + crate::signed::PREFIX].copy_from_slice(&signed.prefix);
            pos += crate::signed::PREFIX;
            self.scratch[pos..pos + 2].copy_from_slice(&(meta_len as u16).to_be_bytes());
            pos += 2;
        }
        if meta_len > 0 {
            metadata.copy_to(&mut self.scratch[pos..pos + meta_len]);
            pos += meta_len;
        }
        let out = Uint8Array::from(&self.scratch[..pos]);
        self.scratch[1..13].zeroize();
        Ok(out)
    }

    #[cfg(feature = "signed")]
    pub fn sign_digest(&self, digest: &Uint8Array) -> Result<Uint8Array, JsValue> {
        if digest.length() != 32 {
            return Err(js_error(Error::Provider));
        }
        let Some(SubtleSignedSend {
            signer: SubtleSignMode::Seed(signing),
            ..
        }) = &self.signed
        else {
            return Err(js_error(Error::Provider));
        };
        let mut hash = [0u8; 32];
        digest.copy_to(&mut hash);
        let msg = crate::signed::sign_domain_message(&hash);
        let sig = signing.sign(&msg);
        Ok(Uint8Array::from(sig.to_bytes().as_slice()))
    }

    #[cfg(feature = "signed")]
    pub fn sign_message(&self, digest: &Uint8Array) -> Result<Uint8Array, JsValue> {
        if digest.length() != 32 || self.signed.is_none() {
            return Err(js_error(Error::Provider));
        }
        let mut hash = [0u8; 32];
        digest.copy_to(&mut hash);
        let msg = crate::signed::sign_domain_message(&hash);
        Ok(Uint8Array::from(msg.as_slice()))
    }
}

#[cfg(feature = "signed")]
struct SubtleSignedReceive {
    verifying: VerifyingKey,
    prefix: [u8; crate::signed::PREFIX],
}

/// Internal protocol state machine for the Web Crypto (`subtle.js`) receiver.
/// Replay state only advances when `commit_open` succeeds after authentication.
#[wasm_bindgen]
pub struct SubtleReceiverState {
    suite: Suite,
    kid: EncodedKid,
    salt: Zeroizing<[u8; 12]>,
    salt_set: bool,
    window: crate::replay::Window,
    prepared: Option<u64>,
    #[cfg(feature = "signed")]
    signed: Option<SubtleSignedReceive>,
    #[cfg(feature = "signed")]
    verified: Option<u64>,
    scratch: [u8; 1 + 8 + 12 + MAX_HEADER + MAX_METADATA],
}

impl Drop for SubtleReceiverState {
    fn drop(&mut self) {
        self.scratch.zeroize();
    }
}

#[wasm_bindgen]
impl SubtleReceiverState {
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        base_key_len: usize,
    ) -> Result<Self, JsValue> {
        let s = suite(id)?;
        let kid_val = integer(kid)?;
        if !(16..=64).contains(&base_key_len) {
            return Err(js_error(Error::KeyLength));
        }
        Ok(Self {
            suite: s,
            kid: EncodedKid::new(kid_val),
            salt: Zeroizing::new([0; 12]),
            salt_set: false,
            window: crate::replay::Window::default(),
            prepared: None,
            #[cfg(feature = "signed")]
            signed: None,
            #[cfg(feature = "signed")]
            verified: None,
            scratch: [0; 1 + 8 + 12 + MAX_HEADER + MAX_METADATA],
        })
    }

    #[cfg(feature = "signed")]
    pub fn signed(
        id: f64,
        #[wasm_bindgen(unchecked_param_type = "bigint")] kid: JsValue,
        base_key_len: usize,
        call: &Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "bigint")] epoch: JsValue,
        track: &Uint8Array,
        public: &Uint8Array,
    ) -> Result<Self, JsValue> {
        let s = suite(id)?;
        let kid_val = integer(kid)?;
        if !(16..=64).contains(&base_key_len) {
            return Err(js_error(Error::KeyLength));
        }
        let scope = crate::signed::Scope {
            call: fixed(call)?,
            epoch: integer(epoch)?,
            track: fixed(track)?,
        };
        let pub_bytes: [u8; 32] = fixed(public)?;
        let verifying =
            VerifyingKey::from_bytes(&pub_bytes).map_err(|_| js_error(Error::InvalidSigningKey))?;
        if verifying.is_weak() {
            return Err(js_error(Error::InvalidSigningKey));
        }
        let prefix = scope.prefix(s, &pub_bytes);
        Ok(Self {
            suite: s,
            kid: EncodedKid::new(kid_val),
            salt: Zeroizing::new([0; 12]),
            salt_set: false,
            window: crate::replay::Window::default(),
            prepared: None,
            signed: Some(SubtleSignedReceive { verifying, prefix }),
            verified: None,
            scratch: [0; 1 + 8 + 12 + MAX_HEADER + MAX_METADATA],
        })
    }

    pub fn hkdf_info(&self) -> Uint8Array {
        hkdf_info_bytes(self.suite, self.kid.kid)
    }

    pub fn set_salt(&mut self, salt: &Uint8Array) -> Result<(), JsValue> {
        if self.salt_set || salt.length() != 12 {
            return Err(js_error(Error::Provider));
        }
        salt.copy_to(self.salt.as_mut_slice());
        self.salt_set = true;
        Ok(())
    }

    pub fn is_signed(&self) -> bool {
        #[cfg(feature = "signed")]
        {
            self.signed.is_some()
        }
        #[cfg(not(feature = "signed"))]
        {
            false
        }
    }

    /// Parse the canonical header, enforce KID, size limits and replay preview
    /// without advancing replay state, and return packed bytes:
    /// `[header_len (1 B)] || [counter (8 B BE)] || [nonce (12 B)] || [aad]`.
    pub fn prepare_open(
        &mut self,
        wire_prefix: &Uint8Array,
        wire_len: usize,
        metadata: &Uint8Array,
    ) -> Result<Uint8Array, JsValue> {
        self.prepared = None;
        #[cfg(feature = "signed")]
        {
            self.verified = None;
        }
        if !self.salt_set {
            return Err(js_error(Error::Provider));
        }
        let meta_len = metadata.length() as usize;
        #[cfg(feature = "signed")]
        let (frame_len, aad_extra_len) = if self.signed.is_some() {
            let frame_len = wire_len
                .checked_sub(crate::signed::SIGNATURE_LEN)
                .ok_or_else(|| js_error(Error::Truncated))?;
            if meta_len > crate::signed::MAX_APP_METADATA {
                return Err(js_error(Error::SizeLimit));
            }
            (frame_len, crate::signed::PREFIX + 2 + meta_len)
        } else {
            (wire_len, meta_len)
        };
        #[cfg(not(feature = "signed"))]
        let (frame_len, aad_extra_len) = (wire_len, meta_len);

        let expected_prefix = frame_len.min(MAX_HEADER);
        if wire_prefix.length() as usize != expected_prefix {
            return Err(js_error(Error::Truncated));
        }
        let mut prefix_buf = [0u8; MAX_HEADER];
        if expected_prefix > 0 {
            wire_prefix.copy_to(&mut prefix_buf[..expected_prefix]);
        }
        let prefix = &prefix_buf[..expected_prefix];

        let (n, counter) =
            if let Some((counter, n)) = self.kid.parse_matching(prefix).map_err(js_error)? {
                let plain_len = frame_len
                    .checked_sub(n + TAG_LEN)
                    .ok_or_else(|| js_error(Error::Truncated))?;
                if plain_len > MAX_PAYLOAD || aad_extra_len > MAX_METADATA {
                    return Err(js_error(Error::SizeLimit));
                }
                let _ = self.window.preview(counter).map_err(js_error)?;
                (n, counter)
            } else {
                let (header, n) = Header::parse(prefix).map_err(js_error)?;
                let plain_len = frame_len
                    .checked_sub(n + TAG_LEN)
                    .ok_or_else(|| js_error(Error::Truncated))?;
                if plain_len > MAX_PAYLOAD || aad_extra_len > MAX_METADATA {
                    return Err(js_error(Error::SizeLimit));
                }
                if header.kid != self.kid.kid {
                    return Err(js_error(Error::WrongKeyId));
                }
                let _ = self.window.preview(header.counter).map_err(js_error)?;
                (n, header.counter)
            };

        self.prepared = Some(counter);
        self.scratch[0] = n as u8;
        self.scratch[1..9].copy_from_slice(&counter.to_be_bytes());
        self.scratch[9..21].copy_from_slice(&nonce_bytes(&self.salt, counter));
        self.scratch[21..21 + n].copy_from_slice(&prefix[..n]);
        let mut pos = 21 + n;
        #[cfg(feature = "signed")]
        if let Some(signed) = &self.signed {
            self.scratch[pos..pos + crate::signed::PREFIX].copy_from_slice(&signed.prefix);
            pos += crate::signed::PREFIX;
            self.scratch[pos..pos + 2].copy_from_slice(&(meta_len as u16).to_be_bytes());
            pos += 2;
        }
        if meta_len > 0 {
            metadata.copy_to(&mut self.scratch[pos..pos + meta_len]);
            pos += meta_len;
        }
        let out = Uint8Array::from(&self.scratch[..pos]);
        self.scratch[9..21].zeroize();
        Ok(out)
    }

    #[cfg(feature = "signed")]
    pub fn verify_digest(
        &mut self,
        digest: &Uint8Array,
        signature: &Uint8Array,
    ) -> Result<(), JsValue> {
        self.verified = None;
        let Some(counter) = self.prepared else {
            return Err(js_error(Error::Authentication));
        };
        let Some(signed) = &self.signed else {
            return Err(js_error(Error::Provider));
        };
        if digest.length() != 32 || signature.length() as usize != crate::signed::SIGNATURE_LEN {
            return Err(js_error(Error::Authentication));
        }
        let mut hash = [0u8; 32];
        digest.copy_to(&mut hash);
        let mut sig_bytes = [0u8; crate::signed::SIGNATURE_LEN];
        signature.copy_to(&mut sig_bytes);
        let msg = crate::signed::sign_domain_message(&hash);
        let sig = Signature::from_bytes(&sig_bytes);
        signed
            .verifying
            .verify_strict(&msg, &sig)
            .map_err(|_| js_error(Error::Authentication))?;
        self.verified = Some(counter);
        Ok(())
    }

    /// Commit replay state after Web Crypto AES-GCM decryption succeeds.
    pub fn commit_open(&mut self, counter_hi: u32, counter_lo: u32) -> Result<(), JsValue> {
        let prepared = self.prepared.take();
        #[cfg(feature = "signed")]
        let verified = self.verified.take();
        if !self.salt_set {
            return Err(js_error(Error::Provider));
        }
        let counter = (u64::from(counter_hi) << 32) | u64::from(counter_lo);
        if prepared != Some(counter) {
            return Err(js_error(Error::Authentication));
        }
        #[cfg(feature = "signed")]
        if self.signed.is_some() && verified != Some(counter) {
            return Err(js_error(Error::Authentication));
        }
        self.window = self.window.preview(counter).map_err(js_error)?;
        Ok(())
    }
}
