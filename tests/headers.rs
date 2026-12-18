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
