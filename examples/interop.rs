//! Binary pipe endpoint for scripts/cisco.py. Only synthetic keys and media.
use forgesworn_sframe::{MAX_HEADER, OVERHEAD, Receiver, Sender, Suite};
use std::io::{Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let send = match std::env::args().nth(1).as_deref() {
        Some("send") => true,
        Some("receive") => false,
        _ => panic!("Specify send or receive"),
    };
    for suite in [Suite::Aes128GcmSha256, Suite::Aes256GcmSha512] {
        for kid in [7, 8, 256, u64::MAX] {
            let key = [suite as u8; 32];
            let mut tx = Sender::new(suite, kid, &key)?;
            let mut rx = Receiver::new(suite, kid, &key)?;
            for i in 0..258 {
                let len = [1, 80, 1200, 16384][i % 4];
                let mut buf = vec![0; len + OVERHEAD];
                let plain = vec![i as u8; len];
                if send {
                    buf[MAX_HEADER..MAX_HEADER + len].copy_from_slice(&plain);
                    let frame = tx.seal_in_place(&mut buf, len, b"media")?;
                    output.write_all(&(frame.len() as u16).to_be_bytes())?;
                    output.write_all(frame)?;
                } else {
                    let mut n = [0; 2];
                    input.read_exact(&mut n)?;
                    let frame = &mut buf[..usize::from(u16::from_be_bytes(n))];
                    input.read_exact(frame)?;
                    assert_eq!(rx.open_in_place(frame, b"media")?, plain);
                }
            }
        }
    }
    if !send {
        assert_eq!(input.read(&mut [0])?, 0);
    }
    Ok(())
}
