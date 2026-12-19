#![cfg(feature = "signed")]
use forgesworn_sframe::{
    Error, MAX_HEADER, Suite,
    signed::{MAX_APP_METADATA, OVERHEAD, Receiver, Scope, Sender},
};
const SUITE: Suite = Suite::Aes128GcmSha256;
const SCOPE: Scope = Scope {
    call: [1; 32],
    epoch: (1 << 53) + 1,
    track: [2; 16],
};
const KEY: [u8; 32] = [3; 32];

fn sender(seed: u8) -> Sender {
    Sender::new(SUITE, 291, &KEY, SCOPE, &[seed; 32]).unwrap()
}
fn packet(tx: &mut Sender, plain: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; OVERHEAD + plain.len()];
    buf[MAX_HEADER..MAX_HEADER + plain.len()].copy_from_slice(plain);
    tx.seal_in_place(&mut buf, plain.len(), b"audio")
        .unwrap()
        .to_vec()
}
fn receiver(tx: &Sender) -> Receiver {
    Receiver::new(SUITE, 291, &KEY, SCOPE, &tx.public_key()).unwrap()
}

#[test]
fn independent_node_vector_and_valid_signature_over_invalid_tag() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/signed-v1.json")).unwrap();
    let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let mut tx = sender(4);
    let mut rx = receiver(&tx);
    assert_eq!(tx.public_key().as_slice(), bytes("public_key"));
    let mut wire = packet(&mut tx, &bytes("plaintext"));
    assert_eq!(wire, bytes("wire"));
    let mut bad = bytes("signed_bad_tag");
    assert_eq!(
        rx.open_in_place(&mut bad, b"audio"),
        Err(Error::Authentication)
    );
    assert!(bad[3..bad.len() - 64].iter().all(|&b| b == 0));
    assert_eq!(
        rx.open_in_place(&mut wire, b"audio").unwrap(),
        bytes("plaintext")
    );
}

#[test]
fn listener_with_media_key_cannot_claim_the_speakers_track() {
    let mut speaker = sender(4);
    let mut rx = receiver(&speaker);
    let mut real = packet(&mut speaker, b"real");
    let mut listener = sender(5);
    let mut forged = packet(&mut listener, b"fake");
    assert_eq!(
        rx.open_in_place(&mut forged, b"audio"),
        Err(Error::Authentication)
    );
    let offset = forged.len() - 64;
    forged[offset..].copy_from_slice(&real[offset..]);
    assert_eq!(
        rx.open_in_place(&mut forged, b"audio"),
        Err(Error::Authentication)
    );
    // A listener can even generate a valid GCM tag for the speaker's public binding.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/signed-v1.json")).unwrap();
    let binding = hex::decode(v["binding"].as_str().unwrap()).unwrap();
    let mut standard = forgesworn_sframe::Sender::new(SUITE, 291, &KEY).unwrap();
    let mut buf = [0xaa; OVERHEAD + 96];
    let stripped = standard.seal_in_place(&mut buf, 96, &binding).unwrap();
    assert_eq!(
        rx.open_in_place(stripped, b"audio"),
        Err(Error::Authentication)
    );
    let mut bogus = stripped.to_vec();
    bogus.extend_from_slice(&real[offset..]);
    assert_eq!(
        rx.open_in_place(&mut bogus, b"audio"),
        Err(Error::Authentication)
    );
    let mut duplicate = real.clone();
    assert_eq!(rx.open_in_place(&mut real, b"audio").unwrap(), b"real");
    assert_eq!(
        rx.open_in_place(&mut duplicate, b"audio"),
        Err(Error::Replay)
    );
}

#[test]
fn no_cross_scope_rerouting_and_no_unsigned_fallback() {
    let mut tx = sender(4);
    let mut wire = packet(&mut tx, b"screen");
    for scope in [
        Scope {
            call: [0; 32],
            ..SCOPE
        },
        Scope { epoch: 1, ..SCOPE },
        Scope {
            track: [9; 16],
            ..SCOPE
        },
    ] {
        let mut rx = Receiver::new(SUITE, 291, &KEY, scope, &tx.public_key()).unwrap();
        assert_eq!(
            rx.open_in_place(&mut wire, b"audio"),
            Err(Error::Authentication)
        );
    }
    let mut rx = receiver(&tx);
    for pos in [0, 3, wire.len() - 65, wire.len() - 64, wire.len() - 1] {
        let mut damaged = wire.clone();
        damaged[pos] ^= 1;
        assert!(rx.open_in_place(&mut damaged, b"audio").is_err());
    }
    assert!(rx.open_in_place(&mut wire[..63], b"audio").is_err());
    assert!(rx.open_in_place(&mut wire, b"video").is_err());
    let mut plain = forgesworn_sframe::Receiver::new(SUITE, 291, &KEY).unwrap();
    let mut stripped = wire[..wire.len() - 64].to_vec();
    assert_eq!(
        plain.open_in_place(&mut stripped, b"audio"),
        Err(Error::Authentication)
    );
    assert_eq!(rx.open_in_place(&mut wire, b"audio").unwrap(), b"screen");
}

#[test]
fn limits_and_weak_keys() {
    assert!(matches!(
        Receiver::new(SUITE, 291, &KEY, SCOPE, &[0; 32]),
        Err(Error::InvalidSigningKey)
    ));
    let mut tx = sender(4);
    let mut rx = receiver(&tx);
    let mut buf = [0; OVERHEAD];
    assert_eq!(
        tx.seal_in_place(&mut buf, 1, &[]),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        tx.seal_in_place(&mut buf, 0, &[1; MAX_APP_METADATA + 1]),
        Err(Error::SizeLimit)
    );
    let wire = tx
        .seal_in_place(&mut buf, 0, &[1; MAX_APP_METADATA])
        .unwrap();
    assert!(
        rx.open_in_place(wire, &[1; MAX_APP_METADATA])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn aes256_independent_receivers_can_reorder_one_encrypted_stream() {
    let suite = Suite::Aes256GcmSha512;
    let key = [42; 32];
    let mut tx = Sender::new(suite, u64::MAX, &key, SCOPE, &[19; 32]).unwrap();
    let mut peers: Vec<_> = (0..2)
        .map(|_| Receiver::new(suite, u64::MAX, &key, SCOPE, &tx.public_key()).unwrap())
        .collect();
    let frames = [packet(&mut tx, b"one"), packet(&mut tx, b"two")];
    for (i, rx) in peers.iter_mut().enumerate() {
        for n in [i, 1 - i] {
            assert_eq!(
                rx.open_in_place(&mut frames[n].clone(), b"audio").unwrap(),
                [b"one", b"two"][n]
            );
            assert_eq!(
                rx.open_in_place(&mut frames[n].clone(), b"audio"),
                Err(Error::Replay)
            );
        }
    }
}

#[test]
fn independent_aes256_vector_with_long_header_and_full_metadata() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/signed-v1-256.json")).unwrap();
    let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let suite = Suite::Aes256GcmSha512;
    let kid = u64::MAX;
    let key = bytes("base_key");
    let app = bytes("metadata");
    let pt = bytes("plaintext");
    let mut tx = Sender::new(suite, kid, &key, SCOPE, &bytes("seed").try_into().unwrap()).unwrap();
    assert_eq!(tx.public_key().as_slice(), bytes("public_key"));
    let mut rx = Receiver::new(suite, kid, &key, SCOPE, &tx.public_key()).unwrap();
    let mut buf = vec![0; OVERHEAD + pt.len()];
    for _ in 0..256 {
        tx.seal_in_place(&mut buf, 0, &app).unwrap();
    }
    buf[MAX_HEADER..MAX_HEADER + pt.len()].copy_from_slice(&pt);
    let wire = tx.seal_in_place(&mut buf, pt.len(), &app).unwrap();
    assert_eq!(wire, bytes("wire"));
    let mut bad = bytes("signed_bad_tag");
    assert_eq!(rx.open_in_place(&mut bad, &app), Err(Error::Authentication));
    for n in 0..wire.len() {
        assert!(rx.open_in_place(&mut wire[..n].to_vec(), &app).is_err());
    }
    assert_eq!(rx.open_in_place(wire, &app).unwrap(), pt);
}

#[test]
fn signed_out_of_place_matches_in_place_and_fails_closed() {
    let mut tx_in = sender(4);
    let mut tx_out = sender(4);
    let mut rx = receiver(&tx_out);
    let plain = b"signed out-of-place";
    let meta = b"audio";

    let before = tx_out.blocks_left();
    let mut too_small = [0u8; 3 + 19 + 16 + 63];
    assert_eq!(
        tx_out.seal_into(plain, meta, &mut too_small),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(tx_out.blocks_left(), before);

    let mut out = [0u8; OVERHEAD + 19];
    let wire_out = tx_out.seal_into(plain, meta, &mut out).unwrap().to_vec();
    let wire_in = packet(&mut tx_in, plain);
    assert_eq!(wire_out, wire_in);

    let mut short = [0xeeu8; 18];
    assert_eq!(
        rx.open_into(&wire_out, meta, &mut short),
        Err(Error::BufferTooSmall)
    );
    assert!(short.iter().all(|&b| b == 0));

    let mut wide = [0xeeu8; 48];
    assert_eq!(
        rx.open_into(&wire_out[..10], meta, &mut wide),
        Err(Error::Truncated)
    );
    assert!(wide.iter().all(|&b| b == 0));

    wide.fill(0xee);
    assert_eq!(
        rx.open_into(&wire_out, b"video", &mut wide),
        Err(Error::Authentication)
    );
    assert!(wide.iter().all(|&b| b == 0));

    assert_eq!(rx.open_into(&wire_out, meta, &mut wide).unwrap(), plain);
    assert_eq!(rx.open_into(&wire_out, meta, &mut wide), Err(Error::Replay));
    assert!(wide.iter().all(|&b| b == 0));

    // Valid signature over invalid GCM tag must zeroise the entire dst and keep replay untouched.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/signed-v1.json")).unwrap();
    let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let tx_v = sender(4);
    let mut rx_v = receiver(&tx_v);
    let pt = bytes("plaintext");
    let mut out_v = vec![0xeeu8; pt.len() + 16];
    assert_eq!(
        rx_v.open_into(&bytes("signed_bad_tag"), b"audio", &mut out_v),
        Err(Error::Authentication)
    );
    assert!(out_v.iter().all(|&b| b == 0));
    assert_eq!(
        rx_v.open_into(&bytes("wire"), b"audio", &mut out_v)
            .unwrap(),
        pt
    );
}
