use forgesworn_sframe::{Error, Header, MAX_HEADER};

fn check(header: Header, expected: &[u8]) {
    let mut out = [0xcd; MAX_HEADER];
    let len = header.encode(&mut out);
    assert_eq!(&out[..len], expected);
    assert!(out[len..].iter().all(|&b| b == 0xcd));
    assert_eq!(Header::parse(&out), Ok((header, len)));
    for end in 0..len {
        assert_eq!(Header::parse(&expected[..end]), Err(Error::Truncated));
    }
}

#[test]
fn rfc_9605_c1_both_directions() {
    let vectors = include_str!("../vectors/headers.txt");
    assert_eq!(vectors.lines().count(), 289);
    for line in vectors.lines() {
        let mut fields = line.split_whitespace();
        let kid = fields.next().unwrap().parse().unwrap();
        let counter = fields.next().unwrap().parse().unwrap();
        check(
            Header { kid, counter },
            &hex::decode(fields.next().unwrap()).unwrap(),
        );
        assert_eq!(fields.next(), None);
    }
}

#[test]
fn compact_boundary_and_extended_lengths() {
    check(Header { kid: 7, counter: 7 }, &[0x77]);
    check(Header { kid: 8, counter: 7 }, &[0x87, 8]);
    check(Header { kid: 7, counter: 8 }, &[0x78, 8]);
    check(Header { kid: 8, counter: 8 }, &[0x88, 8, 8]);
    check(
        Header {
            kid: 256,
            counter: 65536,
        },
        &[0x9a, 1, 0, 1, 0, 0],
    );
}

#[test]
fn no_aliases_for_compact_values_or_leading_zeroes() {
    for value in 0..8 {
        assert_eq!(Header::parse(&[0x80, value]), Err(Error::NonCanonical));
        assert_eq!(Header::parse(&[0x08, value]), Err(Error::NonCanonical));
    }
    for n in 2..=8 {
        for config in [(7 + n) << 4, 7 + n] {
            let mut bytes = [0xff; MAX_HEADER];
            bytes[0] = config;
            bytes[1] = 0;
            assert_eq!(Header::parse(&bytes), Err(Error::NonCanonical));
        }
    }
}

#[test]
fn every_config_byte_and_every_prefix() {
    for config in 0..=255 {
        let mut bytes = [0xab; MAX_HEADER];
        bytes[0] = config;
        let (header, len) = Header::parse(&bytes).unwrap();
        check(header, &bytes[..len]);
    }
}

#[test]
fn receiver_fast_path_preserves_error_precedence_for_all_kid_widths() {
    use forgesworn_sframe::{OVERHEAD, Receiver, Sender, Suite};
    let kids = [
        0u64,
        7,
        8,
        0xff,
        0x100,
        0x01_0000,
        0x0100_0000,
        0x01_0000_0000,
        0x0100_0000_0000,
        0x01_0000_0000_0000,
        u64::MAX,
    ];
    for kid in kids {
        let key = [0x55u8; 32];
        let mut tx = Sender::new(Suite::Aes128GcmSha256, kid, &key).unwrap();
        let mut rx = Receiver::new(Suite::Aes128GcmSha256, kid, &key).unwrap();

        // Valid round-trip for both in-place and out-of-place across every KID width.
        let mut storage = [0u8; OVERHEAD + 16];
        storage[MAX_HEADER..MAX_HEADER + 16].copy_from_slice(&[0x33; 16]);
        let wire = tx.seal_in_place(&mut storage, 16, b"m").unwrap();
        assert_eq!(rx.open_in_place(wire, b"m").unwrap(), &[0x33; 16]);

        let mut out_wire = [0u8; OVERHEAD + 16];
        let mut out_plain = [0u8; 16];
        let w = tx.seal_into(&[0x44; 16], b"m", &mut out_wire).unwrap();
        assert_eq!(rx.open_into(w, b"m", &mut out_plain).unwrap(), &[0x44; 16]);

        // Non-canonical KID encoding must return NonCanonical, not WrongKeyId.
        let mut bad_noncanon = [0u8; 32];
        bad_noncanon[0] = 0x80;
        bad_noncanon[1] = 0x05;
        assert_eq!(
            rx.open_in_place(&mut bad_noncanon, &[]),
            Err(Error::NonCanonical)
        );
        assert_eq!(
            rx.open_into(&bad_noncanon, &[], &mut out_plain),
            Err(Error::NonCanonical)
        );

        // Truncated header with different KID must return Truncated, not WrongKeyId.
        let mut trunc = [0x90u8, 0x01];
        assert_eq!(rx.open_in_place(&mut trunc, &[]), Err(Error::Truncated));

        // Valid header with wrong KID and valid body length returns WrongKeyId.
        let other_kid = kid.wrapping_add(1);
        let mut other_tx = Sender::new(Suite::Aes128GcmSha256, other_kid, &key).unwrap();
        let mut other_wire = [0u8; OVERHEAD + 4];
        let ow = other_tx.seal_into(b"test", &[], &mut other_wire).unwrap();
        assert_eq!(rx.open_in_place(ow, &[]), Err(Error::WrongKeyId));
    }
}
