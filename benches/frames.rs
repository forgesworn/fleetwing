//! Process a frame pair using reusable storage. No key setup or IO in the timer.
use forgesworn_sframe::{MAX_HEADER, OVERHEAD, Receiver, Sender, Suite};
use sframe::{
    CipherSuite,
    frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter},
    key::{DecryptionKey, EncryptionKey},
};
use std::{hint::black_box, time::Instant};

fn quantiles(samples: &mut [u64]) -> [u64; 3] {
    samples.sort_unstable();
    [50, 95, 99].map(|p| samples[(p * samples.len()).div_ceil(100) - 1])
}

fn measure(
    profile: &str,
    suite: Suite,
    len: usize,
    mut pair: impl FnMut() -> (Instant, Instant, Instant),
) {
    let mut seal = Vec::with_capacity(5000);
    let mut open = Vec::with_capacity(5000);
    for i in 0..5500 {
        let (a, b, c) = pair();
        if i >= 500 {
            seal.push((b - a).as_nanos() as u64);
            open.push((c - b).as_nanos() as u64);
        }
    }
    let [s50, s95, s99] = quantiles(&mut seal);
    let [o50, o95, o99] = quantiles(&mut open);
    println!(
        "{profile},{},{len},{s50},{s95},{s99},{o50},{o95},{o99}",
        suite as u16
    );
}

macro_rules! native {
    ($mode:expr, $suite:expr, $len:expr, $tx:expr, $rx:expr, $extra:expr) => {{
        let mut tx = $tx;
        let mut rx = $rx;
        let mut storage = vec![0xab; $len + $extra];
        let meta = [0x45; 16];
        measure($mode, $suite, $len, || {
            let t = Instant::now();
            let wire = tx
                .seal_in_place(black_box(&mut storage), $len, &meta)
                .unwrap();
            let middle = Instant::now();
            let plain = rx.open_in_place(black_box(wire), &meta).unwrap();
            let end = Instant::now();
            black_box(plain);
            (t, middle, end)
        });
        assert_eq!(&storage[MAX_HEADER..MAX_HEADER + $len], vec![0xab; $len]);
    }};
}

// The extra copy on each leg mirrors the reference API for a caller that
// cannot reserve headroom and needs to keep the input buffers unmodified.
fn copying(suite: Suite, kid: u64, key: &[u8], len: usize) {
    let mut tx = Sender::new(suite, kid, key).unwrap();
    let mut rx = Receiver::new(suite, kid, key).unwrap();
    let mut encrypted = vec![0; len + OVERHEAD];
    let mut decrypted = vec![0; len + OVERHEAD];
    let input = vec![0xab; len];
    let meta = [0x45; 16];
    measure("copy", suite, len, || {
        let a = Instant::now();
        encrypted[MAX_HEADER..MAX_HEADER + len].copy_from_slice(black_box(&input));
        let wire = tx.seal_in_place(&mut encrypted, len, &meta).unwrap();
        let b = Instant::now();
        let buf = &mut decrypted[..wire.len()];
        buf.copy_from_slice(black_box(wire));
        let plain = rx.open_in_place(buf, &meta).unwrap();
        let c = Instant::now();
        black_box(plain);
        (a, b, c)
    });
    assert_eq!(&decrypted[5..5 + len], input);
}

fn reference(suite: Suite, kid: u64, key: &[u8], len: usize) {
    let alg = match suite {
        Suite::Aes128GcmSha256 => CipherSuite::AesGcm128Sha256,
        Suite::Aes256GcmSha512 => CipherSuite::AesGcm256Sha512,
    };
    let enc = EncryptionKey::derive_from(alg, kid, key).unwrap();
    let dec = DecryptionKey::derive_from(alg, kid, key).unwrap();
    let mut counter = MonotonicCounter::default();
    let meta = [0x45; 16];
    let input = vec![0xab; len];
    let mut encrypted = Vec::with_capacity(len + 64);
    let mut decrypted = Vec::with_capacity(len + 64);
    measure("sframe-rs", suite, len, || {
        let a = Instant::now();
        let view =
            MediaFrameView::try_with_meta_data(&mut counter, black_box(&input), &meta).unwrap();
        let wire = view.encrypt_into(&enc, &mut encrypted).unwrap();
        let b = Instant::now();
        let frame =
            EncryptedFrameView::try_with_meta_data(black_box(wire.sframe_cipher_text()), &meta)
                .unwrap();
        let plain = frame.decrypt_into(&dec, &mut decrypted).unwrap();
        let c = Instant::now();
        black_box(plain.payload());
        (a, b, c)
    });
    assert_eq!(&decrypted[meta.len()..], input);
}

fn rtci(suite: Suite, kid: u64, key: &[u8], len: usize) {
    use rtci_sframe::{CipherSuite as Alg, SFrameContext};
    let alg = match suite {
        Suite::Aes128GcmSha256 => Alg::Aes128GcmSha256_128,
        Suite::Aes256GcmSha512 => Alg::Aes256GcmSha512_128,
    };
    let mut tx = SFrameContext::with_default_provider(alg).unwrap();
    let mut rx = SFrameContext::with_default_provider(alg).unwrap();
    tx.add_send_key(kid, key).unwrap();
    rx.add_recv_key(kid, key).unwrap();
    let input = vec![0xab; len];
    let meta = [0x45; 16];
    let mut encrypted = Vec::with_capacity(len + 64);
    let mut decrypted = Vec::with_capacity(len);
    measure("rtci", suite, len, || {
        let a = Instant::now();
        encrypted.clear();
        tx.encrypt_into(kid, &meta, black_box(&input), &mut encrypted)
            .unwrap();
        let b = Instant::now();
        decrypted.clear();
        rx.decrypt_into(&meta, black_box(&encrypted), &mut decrypted)
            .unwrap();
        let c = Instant::now();
        black_box(&decrypted);
        (a, b, c)
    });
    assert_eq!(decrypted, input);
}

fn main() {
    println!(
        "profile,suite,bytes,seal_p50_ns,seal_p95_ns,seal_p99_ns,open_p50_ns,open_p95_ns,open_p99_ns"
    );
    for suite in [Suite::Aes128GcmSha256, Suite::Aes256GcmSha512] {
        for (i, len) in [80, 1200, 16_384, 131_072].into_iter().enumerate() {
            let key = [1 + i as u8 + (suite as u8) * 10; 32];
            let kid = 291;
            reference(suite, kid, &key, len);
            if std::env::var_os("REFERENCE_ONLY").is_some() {
                continue;
            }
            rtci(suite, kid, &key, len);
            copying(suite, kid, &key, len);
            native!(
                "rfc",
                suite,
                len,
                Sender::new(suite, kid, &key).unwrap(),
                Receiver::new(suite, kid, &key).unwrap(),
                OVERHEAD
            );
            #[cfg(feature = "signed")]
            {
                use forgesworn_sframe::signed::{self, Scope};
                let scope = Scope {
                    call: [1; 32],
                    epoch: 1,
                    track: [2; 16],
                };
                let key = [key[0] + 100; 32];
                let tx = signed::Sender::new(suite, kid, &key, scope, &[key[0] + 20; 32]).unwrap();
                let rx = signed::Receiver::new(suite, kid, &key, scope, &tx.public_key()).unwrap();
                native!("signed", suite, len, tx, rx, signed::OVERHEAD);
            }
        }
    }
}
