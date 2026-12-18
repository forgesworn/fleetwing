use forgesworn_sframe::{
    Error, Header, MAX_HEADER, MAX_METADATA, MAX_PAYLOAD, OVERHEAD, Receiver, Sender, Suite,
};
const SUITE: Suite = Suite::Aes128GcmSha256;

fn seal(tx: &mut Sender, plain: &[u8], meta: &[u8]) -> Vec<u8> {
    let mut storage = vec![0; plain.len() + OVERHEAD];
    storage[MAX_HEADER..MAX_HEADER + plain.len()].copy_from_slice(plain);
    tx.seal_in_place(&mut storage, plain.len(), meta)
        .unwrap()
        .to_vec()
}

#[test]
fn every_single_bit_change_and_every_truncation_rejected() {
    let mut tx = Sender::new(SUITE, 291, &[1; 32]).unwrap();
    let mut rx = Receiver::new(SUITE, 291, &[1; 32]).unwrap();
    let mut wire = seal(&mut tx, b"voice", b"meta");
    for i in 0..wire.len() * 8 {
        let mut forged = wire.clone();
        forged[i / 8] ^= 1 << (i % 8);
        assert!(rx.open_in_place(&mut forged, b"meta").is_err());
    }
    for i in 0..wire.len() {
        assert!(rx.open_in_place(&mut wire[..i].to_vec(), b"meta").is_err());
    }
    let mut failed = wire.clone();
    let n = Header::parse(&wire).unwrap().1;
    assert_eq!(
        rx.open_in_place(&mut failed, b"Meta"),
        Err(Error::Authentication)
    );
    assert!(failed[n..].iter().all(|&b| b == 0));
    assert_eq!(rx.open_in_place(&mut wire, b"meta").unwrap(), b"voice");
}

#[test]
fn reordering_and_window_boundaries_including_untrusted_jump() {
    let mut tx = Sender::new(SUITE, 5, &[2; 32]).unwrap();
    let mut rx = Receiver::new(SUITE, 5, &[2; 32]).unwrap();
    let mut packets: Vec<_> = (0..=300).map(|i| seal(&mut tx, &[i as u8], &[])).collect();
    let mut forged = packets[300].clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        rx.open_in_place(&mut forged, &[]),
        Err(Error::Authentication)
    );
    for i in [0, 129, 2, 128, 127, 126] {
        let mut duplicate = packets[i].clone();
        assert_eq!(rx.open_in_place(&mut packets[i], &[]).unwrap(), &[i as u8]);
        assert_eq!(rx.open_in_place(&mut duplicate, &[]), Err(Error::Replay));
    }
    assert_eq!(rx.open_in_place(&mut packets[1], &[]), Err(Error::Replay));
    rx.open_in_place(&mut packets[300], &[]).unwrap();
    assert_eq!(rx.open_in_place(&mut packets[172], &[]), Err(Error::Replay));
    rx.open_in_place(&mut packets[173], &[]).unwrap();
}

#[test]
fn limits_checked_before_reserving_and_no_writes_outside_frame() {
    let mut tx = Sender::new(SUITE, 0, &[3; 16]).unwrap();
    let mut storage = [0xcd; OVERHEAD + 12];
    let original = storage;
    assert_eq!(
        tx.seal_in_place(&mut storage, 13, &[]),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        tx.seal_in_place(&mut storage, usize::MAX, &[]),
        Err(Error::SizeLimit)
    );
    assert_eq!(
        tx.seal_in_place(&mut storage, 0, &[0; MAX_METADATA + 1]),
        Err(Error::SizeLimit)
    );
    assert_eq!(storage, original);
    let mut rx = Receiver::new(SUITE, 0, &[3; 16]).unwrap();
    let wire = tx
        .seal_in_place(&mut storage, 3, &[0; MAX_METADATA])
        .unwrap();
    assert_eq!(wire[0], 0);
    assert_eq!(
        rx.open_in_place(wire, &[0; MAX_METADATA + 1]),
        Err(Error::SizeLimit)
    );
    assert_eq!(
        rx.open_in_place(wire, &[0; MAX_METADATA]).unwrap(),
        &[0xcd; 3]
    );
    assert_eq!(storage[OVERHEAD + 3..], [0xcd; 9]);
    assert_eq!(storage[..MAX_HEADER - 1], [0xcd; MAX_HEADER - 1]);
    let mut oversized = vec![0; MAX_PAYLOAD + 18];
    assert_eq!(rx.open_in_place(&mut oversized, &[]), Err(Error::SizeLimit));
}

#[test]
fn unknown_suite_bad_key_and_epoch_replacement() {
    for suite in [0, 1, 2, 3, 6, 8, 0xffff] {
        assert_eq!(Suite::try_from(suite), Err(Error::UnsupportedSuite));
    }
    for n in [0, 15, 65] {
        assert!(matches!(
            Sender::new(SUITE, 1, &vec![0; n]),
            Err(Error::KeyLength)
        ));
        assert!(matches!(
            Receiver::new(SUITE, 1, &vec![0; n]),
            Err(Error::KeyLength)
        ));
    }
    let mut tx = Sender::new(SUITE, 1, &[4; 32]).unwrap();
    let mut wire = seal(&mut tx, b"frame", &[]);
    for (suite, kid, key, err) in [
        (SUITE, 2, 4, Error::WrongKeyId),
        (SUITE, 1, 5, Error::Authentication),
        (Suite::Aes256GcmSha512, 1, 4, Error::Authentication),
    ] {
        let mut rx = Receiver::new(suite, kid, &[key; 32]).unwrap();
        assert_eq!(rx.open_in_place(&mut wire.clone(), &[]), Err(err));
    }
    let mut rx = Receiver::new(SUITE, 1, &[4; 32]).unwrap();
    assert_eq!(rx.open_in_place(&mut wire, &[]).unwrap(), b"frame");
}
