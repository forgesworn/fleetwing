use crate::aead;
use crate::provider::hkdf;
use crate::{Error, Suite};
use zeroize::Zeroizing;

const KEY_LABEL: &[u8] = b"SFrame 1.0 Secret key ";
const SALT_LABEL: &[u8] = b"SFrame 1.0 Secret salt ";

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) struct Context {
    pub(crate) kid: u64,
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
            kid,
            key: aead::LessSafeKey::new(key),
            salt,
        })
    }

    /// Nonces derive from the exact counter in the authenticated header.
    #[inline]
    pub(crate) fn nonce(&self, counter: u64) -> aead::Nonce {
        let mut bytes = *self.salt;
        for (byte, mask) in bytes[4..].iter_mut().zip(counter.to_be_bytes()) {
            *byte ^= mask;
        }
        aead::Nonce::assume_unique_for_key(bytes)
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
