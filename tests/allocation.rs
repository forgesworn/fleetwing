use forgesworn_sframe::{OVERHEAD, Receiver, Sender, Suite};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

// A dedicated harness-free integration test isolates the process-wide global
// allocator from libtest's background threads.
fn main() {
    let suite = Suite::Aes128GcmSha256;
    let mut tx = Sender::new(suite, 255, &[2; 32]).unwrap();
    let mut rx = Receiver::new(suite, 255, &[2; 32]).unwrap();
    let mut storage = [0; OVERHEAD + 1200];
    let input = [0x5a; 1200];
    let mut encrypted = [0; OVERHEAD + 1200];
    let mut decrypted = [0; 1200];
    let region = Region::new(GLOBAL);
    for _ in 0..512 {
        let wire = tx.seal_in_place(&mut storage, 1200, b"media").unwrap();
        rx.open_in_place(wire, b"media").unwrap();
        let wire = tx.seal_into(&input, b"media", &mut encrypted).unwrap();
        rx.open_into(wire, b"media", &mut decrypted).unwrap();
    }
    assert_eq!(region.change(), Default::default());

    #[cfg(feature = "signed")]
    {
        use forgesworn_sframe::signed::{self, Scope};
        let scope = Scope {
            call: [1; 32],
            epoch: 10,
            track: [2; 16],
        };
        let mut tx = signed::Sender::new(suite, 23, &[5; 32], scope, &[6; 32]).unwrap();
        let mut rx = signed::Receiver::new(suite, 23, &[5; 32], scope, &tx.public_key()).unwrap();
        let mut storage = [0; signed::OVERHEAD + 1200];
        let mut encrypted = [0; signed::OVERHEAD + 1200];
        let mut decrypted = [0; 1200];
        let region = Region::new(GLOBAL);
        for _ in 0..12 {
            let wire = tx.seal_in_place(&mut storage, 1200, b"media").unwrap();
            rx.open_in_place(wire, b"media").unwrap();
            let wire = tx.seal_into(&input, b"media", &mut encrypted).unwrap();
            rx.open_into(wire, b"media", &mut decrypted).unwrap();
        }
        assert_eq!(region.change(), Default::default());
    }
}
