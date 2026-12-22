//! Any bytes as a passkey database: opening never panics and never takes more memory or time than
//! the limits allow. The limits are far below the real ones, so that the fuzzer gets many tries.
#![no_main]

use libfuzzer_sys::fuzz_target;
use linuxhello_kpxc_bridge::database::{Limits, OpenDatabase};

fuzz_target!(|file: &[u8]| {
    let limits = Limits {
        memory: 1 << 20,
        memory_passes: 1 << 21,
        lanes: 2,
        aes_rounds: 100,
    };
    let _ = OpenDatabase::parse(file, "a test password", &limits);
});
