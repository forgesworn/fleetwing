// Worker bindings. Keep typed arrays at the edge and enforce lengths before
// copying into Wasm. Frame storage grows on demand and is reused per context.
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
        let len = data.length() as usize;
        if len > MAX_PAYLOAD {
            return Err(js_error(Error::SizeLimit));
        }
        let mut scratch = [0; MAX_METADATA];
        let meta = copy(metadata, &mut scratch)?;
        let extra = match self.inner {
            SendMode::Standard(_) => OVERHEAD,
            #[cfg(feature = "signed")]
            SendMode::Signed(_) => crate::signed::OVERHEAD,
        };
        self.buf.resize(len + extra, 0);
        data.copy_to(&mut self.buf[MAX_HEADER..MAX_HEADER + len]);
        let result = match &mut self.inner {
            SendMode::Standard(tx) => tx.seal_in_place(&mut self.buf, len, meta),
            #[cfg(feature = "signed")]
            SendMode::Signed(tx) => tx.seal_in_place(&mut self.buf, len, meta),
        };
        match result {
            Ok(wire) => Ok(Uint8Array::from(&*wire)),
            Err(e) => {
                self.buf.as_mut_slice().zeroize();
                Err(js_error(e))
            }
        }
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
        let mut scratch = [0; MAX_METADATA];
        let meta = copy(metadata, &mut scratch)?;
        self.buf.resize(len, 0);
        data.copy_to(&mut self.buf);
        let plain = match &mut self.inner {
            ReceiveMode::Standard(rx) => rx.open_in_place(&mut self.buf, meta),
            #[cfg(feature = "signed")]
            ReceiveMode::Signed(rx) => rx.open_in_place(&mut self.buf, meta),
        }
        .map_err(js_error)?;
        let result = Uint8Array::from(&*plain);
        plain.zeroize();
        Ok(result)
    }
}
