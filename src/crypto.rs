use crate::aead;
use crate::header::EncodedKid;
use crate::provider::hkdf;
use crate::{Error, Suite};
use zeroize::Zeroizing;

pub(crate) const KEY_LABEL: &[u8] = b"SFrame 1.0 Secret key ";
pub(crate) const SALT_LABEL: &[u8] = b"SFrame 1.0 Secret salt ";

#[inline]
pub(crate) fn nonce_bytes(salt: &[u8; 12], counter: u64) -> [u8; 12] {
    let mut bytes = *salt;
    let lo = u64::from_be_bytes([
        bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
    ]) ^ counter;
    bytes[4..12].copy_from_slice(&lo.to_be_bytes());
    bytes
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) struct Context {
    pub(crate) kid: EncodedKid,
    pub(crate) key: aead::LessSafeKey,
    salt: Zeroizing<[u8; 12]>,
}

fn derive(
    suite: Suite,
    kid: u64,
    base_key: &[u8],
    key: &mut [u8],
    salt: &mut [u8; 12],
) -> Result<(), Error> {
    let hash = match suite {
        Suite::Aes128GcmSha256 => hkdf::HKDF_SHA256,
        Suite::Aes256GcmSha512 => hkdf::HKDF_SHA512,
    };
    let secret = hkdf::Salt::new(hash, &[]).extract(base_key);
    let kid = kid.to_be_bytes();
    let suite = (suite as u16).to_be_bytes();
    for (label, out) in [(KEY_LABEL, key), (SALT_LABEL, salt.as_mut_slice())] {
        secret
            .expand(&[label, &kid, &suite], Length(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| Error::Provider)?;
    }
    Ok(())
}

impl Context {
    pub(crate) fn new(suite: Suite, kid: u64, base_key: &[u8]) -> Result<Self, Error> {
        if !(16..=64).contains(&base_key.len()) {
            return Err(Error::KeyLength);
        }
        let alg = match suite {
            Suite::Aes128GcmSha256 => &aead::AES_128_GCM,
            Suite::Aes256GcmSha512 => &aead::AES_256_GCM,
        };
        let mut bytes = Zeroizing::new([0; 32]);
        let mut salt = Zeroizing::new([0; 12]);
        let key = &mut bytes[..alg.key_len()];
        derive(suite, kid, base_key, key, &mut salt)?;
        let key = aead::UnboundKey::new(alg, key).map_err(|_| Error::Provider)?;
        Ok(Self {
            kid: EncodedKid::new(kid),
            key: aead::LessSafeKey::new(key),
            salt,
        })
    }

    /// Nonces derive from the exact counter in the authenticated header.
    #[inline]
    pub(crate) fn nonce(&self, counter: u64) -> aead::Nonce {
        aead::Nonce::assume_unique_for_key(nonce_bytes(&self.salt, counter))
    }

    #[inline]
    pub(crate) fn seal_in_place_tag(
        &self,
        counter: u64,
        aad: aead::Aad<&[u8]>,
        payload: &mut [u8],
        suffix: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.key
                .seal_in_place_scatter(self.nonce(counter), aad, payload, &[], suffix)
                .map_err(|_| Error::Provider)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let tag = self
                .key
                .seal_in_place_separate_tag(self.nonce(counter), aad, payload)
                .map_err(|_| Error::Provider)?;
            suffix.copy_from_slice(tag.as_ref());
            Ok(())
        }
    }

    #[inline]
    pub(crate) fn open_in_place_split(
        &self,
        counter: u64,
        aad: aead::Aad<&[u8]>,
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.key
                .open_in_place_separate_tag(self.nonce(counter), aad, tag, payload)
                .map(|_| ())
                .map_err(|_| Error::Authentication)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let tag_arr: [u8; crate::TAG_LEN] = tag.try_into().map_err(|_| Error::Truncated)?;
            self.key
                .open_in_place_separate_tag(
                    self.nonce(counter),
                    aad,
                    aead::Tag::from(tag_arr),
                    payload,
                    0..,
                )
                .map(|_| ())
                .map_err(|_| Error::Authentication)
        }
    }

    #[inline]
    pub(crate) fn seal_out_of_place(
        &self,
        counter: u64,
        aad: aead::Aad<&[u8]>,
        plaintext: &[u8],
        out_ciphertext: &mut [u8],
        out_tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.key
                .seal_out_of_place_scatter(
                    self.nonce(counter),
                    aad,
                    plaintext,
                    out_ciphertext,
                    &[],
                    out_tag,
                )
                .map_err(|_| Error::Provider)
        }
        #[cfg(target_arch = "wasm32")]
        {
            out_ciphertext.copy_from_slice(plaintext);
            self.seal_in_place_tag(counter, aad, out_ciphertext, out_tag)
        }
    }

    #[inline]
    pub(crate) fn open_out_of_place(
        &self,
        counter: u64,
        aad: aead::Aad<&[u8]>,
        in_ciphertext: &[u8],
        in_tag: &[u8],
        out_plaintext: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.key
                .open_separate_gather(
                    self.nonce(counter),
                    aad,
                    in_ciphertext,
                    in_tag,
                    out_plaintext,
                )
                .map_err(|_| Error::Authentication)
        }
        #[cfg(target_arch = "wasm32")]
        {
            out_plaintext.copy_from_slice(in_ciphertext);
            self.open_in_place_split(counter, aad, out_plaintext, in_tag)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_c3_derivation_and_nonce() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../vectors/gcm.json")).unwrap();
        for v in vectors {
            let suite = Suite::try_from(v["cipher_suite"].as_u64().unwrap() as u16).unwrap();
            let kid = v["kid"].as_u64().unwrap();
            let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
            let expected = bytes("sframe_key");
            let mut key = vec![0; expected.len()];
            let mut salt = [0; 12];
            derive(suite, kid, &bytes("base_key"), &mut key, &mut salt).unwrap();
            assert_eq!(key, expected);
            assert_eq!(salt.as_slice(), bytes("sframe_salt"));
            let ctx = Context::new(suite, kid, &bytes("base_key")).unwrap();
            assert_eq!(
                ctx.nonce(v["ctr"].as_u64().unwrap()).as_ref().as_slice(),
                bytes("nonce")
            );
        }
    }
}
