use super::*;

#[test]
fn rfc_9605_c3_encrypt_and_decrypt() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../vectors/gcm.json")).unwrap();
    assert_eq!(vectors.len(), 2);
    for v in vectors {
        let suite = Suite::try_from(v["cipher_suite"].as_u64().unwrap() as u16).unwrap();
        let kid = v["kid"].as_u64().unwrap();
        let ctr = v["ctr"].as_u64().unwrap();
        let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let base = bytes("base_key");
        let meta = bytes("metadata");
        let pt = bytes("pt");
        let mut tx = Sender::new(suite, kid, &base).unwrap();
        tx.next = Some(ctr);
        let mut buf = vec![0; pt.len() + OVERHEAD];
        buf[MAX_HEADER..MAX_HEADER + pt.len()].copy_from_slice(&pt);
        let wire = tx.seal_in_place(&mut buf, pt.len(), &meta).unwrap();
        assert_eq!(wire, bytes("ct"));
        let n = Header::parse(wire).unwrap().1;
        assert_eq!([&wire[..n], &meta].concat(), bytes("aad"));
        let mut rx = Receiver::new(suite, kid, &base).unwrap();
        assert_eq!(rx.open_in_place(&mut bytes("ct"), &meta).unwrap(), pt);
    }
}

#[test]
fn final_counter_is_used_once_then_stops() {
    let mut tx = Sender::new(Suite::Aes128GcmSha256, u64::MAX, &[3; 32]).unwrap();
    let mut rx = Receiver::new(Suite::Aes128GcmSha256, u64::MAX, &[3; 32]).unwrap();
    tx.next = Some(u64::MAX);
    let mut buf = [0; OVERHEAD];
    let wire = tx.seal_in_place(&mut buf, 0, &[]).unwrap();
    assert_eq!(Header::parse(wire).unwrap().0.counter, u64::MAX);
    assert!(rx.open_in_place(wire, &[]).unwrap().is_empty());
    for _ in 0..2 {
        assert_eq!(
            tx.seal_in_place(&mut buf, 0, &[]),
            Err(Error::RekeyRequired)
        );
    }
}

#[test]
fn block_budget_includes_metadata_padding_and_lengths() {
    let mut tx = Sender::new(Suite::Aes128GcmSha256, 1, &[4; 32]).unwrap();
    tx.blocks_left = 5;
    let mut buf = [0; OVERHEAD + 17];
    tx.seal_in_place(&mut buf, 17, &[1; 16]).unwrap();
    assert_eq!(tx.blocks_left(), 0);
    assert_eq!(
        tx.seal_in_place(&mut buf, 0, &[]),
        Err(Error::RekeyRequired)
    );
}

#[test]
fn replay_bitmap_agrees_with_a_set_under_jumps_loss_and_reordering() {
    use std::collections::BTreeSet;
    let mut window = replay::Window::default();
    let mut seen = BTreeSet::new();
    let mut high = 0u64;
    let mut state = 0xbeef_0193_0000_1234u64;
    for step in 0..50_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let counter = match step % 127 {
            0 => high + (state >> 25),
            1 | 2 => high + 1,
            3 => high.saturating_sub(127),
            4 => high.saturating_sub(128),
            _ => high.saturating_sub(state % 160),
        };
        let expected = counter.saturating_add(127) >= high && !seen.contains(&counter);
        let proposal = window.preview(counter);
        assert_eq!(proposal.is_ok(), expected);
        if expected && !state.is_multiple_of(3) {
            window = proposal.unwrap();
            seen.insert(counter);
            high = high.max(counter);
        }
    }
}
