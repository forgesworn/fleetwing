// Worker bindings. Keep typed arrays at the edge and enforce lengths before
// copying into Wasm. Frame storage grows monotonically and is zeroised on drop.
use crate::{Error, MAX_HEADER, MAX_METADATA, MAX_PAYLOAD, OVERHEAD, Receiver, Sender, Suite};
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
