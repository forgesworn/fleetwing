//! Cross implementation and provider. The reference uses RustCrypto, we use ring.
use forgesworn_sframe::{MAX_HEADER, OVERHEAD, Receiver, Sender, Suite};
use sframe::{
    CipherSuite,
    frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter},
    key::{DecryptionKey, EncryptionKey},
};

#[test]
fn independent_sframe_rs_in_both_directions() {
    for (suite, reference) in [
        (Suite::Aes128GcmSha256, CipherSuite::AesGcm128Sha256),
        (Suite::Aes256GcmSha512, CipherSuite::AesGcm256Sha512),
    ] {
        for kid in [0u64, 7, 8, 255, 256, 1 << 53, u64::MAX] {
            let key = [kid as u8; 32];
            let mut tx = Sender::new(suite, kid, &key).unwrap();
            let mut rx = Receiver::new(suite, kid, &key).unwrap();
            let enc = EncryptionKey::derive_from(reference, kid, key).unwrap();
            let dec = DecryptionKey::derive_from(reference, kid, key).unwrap();
            let mut seq = MonotonicCounter::default();
            for i in 0..=257u16 {
                let size = [0, 1, 15, 16, 17, 80, 128, 1200][i as usize % 8];
                let data = vec![i as u8; size];
                let meta = vec![0xc7; i as usize % 27];
                let mut storage = vec![0; size + OVERHEAD];
                storage[MAX_HEADER..MAX_HEADER + size].copy_from_slice(&data);
                let wire = tx.seal_in_place(&mut storage, size, &meta).unwrap();
                let opened = EncryptedFrameView::try_with_meta_data(wire, &meta)
                    .unwrap()
                    .decrypt(&dec)
                    .unwrap();
                assert_eq!(opened.payload(), data);
                let other = MediaFrameView::try_with_meta_data(&mut seq, &data, &meta)
                    .unwrap()
                    .encrypt(&enc)
                    .unwrap();
                let mut ciphertext = other.sframe_cipher_text().to_vec();
                assert_eq!(wire, ciphertext);
                assert_eq!(rx.open_in_place(&mut ciphertext, &meta).unwrap(), data);
            }
        }
    }
}

#[test]
fn large_counters_preserve_all_bits() {
    let key = [0xee; 32];
    let mut rx = Receiver::new(Suite::Aes256GcmSha512, 42, &key).unwrap();
    let enc = EncryptionKey::derive_from(CipherSuite::AesGcm256Sha512, 42u64, key).unwrap();
    for counter in [0, 1, 1 << 32, (1 << 53) + 1, u64::MAX, u64::MAX - 127] {
        let mut seq = MonotonicCounter::with_start_value(counter, u64::MAX);
        let enc_frame = MediaFrameView::try_new(&mut seq, b"audio")
            .unwrap()
            .encrypt(&enc)
            .unwrap();
        let mut wire = enc_frame.sframe_cipher_text().to_vec();
        assert_eq!(rx.open_in_place(&mut wire, &[]).unwrap(), b"audio");
    }
}
