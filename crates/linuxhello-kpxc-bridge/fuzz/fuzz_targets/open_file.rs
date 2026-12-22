//! Any password and any bytes as a passkey database (the input is the password, a line feed and the
//! file): opening never panics and never takes more memory or time than
//! the limits allow. The limits are far below the real ones, so that the fuzzer gets many tries.
#![no_main]

use libfuzzer_sys::fuzz_target;
use linuxhello_kpxc_bridge::database::{Limits, OpenDatabase};

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(2, |byte| *byte == b'\n');
    let password = String::from_utf8_lossy(parts.next().unwrap_or_default());
    let file = parts.next().unwrap_or_default();
    let limits = Limits {
        memory: 1 << 20,
        memory_passes: 1 << 21,
        lanes: 2,
        aes_rounds: 100,
    };
    let _ = OpenDatabase::parse(file, &password, &limits);
});
