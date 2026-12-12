//! Any bytes as 64-byte reports a browser writes to the key, with a fake clock, for the CTAPHID
//! framing: it never panics, a whole message is never longer than the limit, an answer holds at
//! least one report, and every message cut back into reports by `frames` reads as the same message.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use linuxhello_ctap::ctaphid::{frames, Assembler, Step, MAX_MESSAGE, REPORT_LEN};

fuzz_target!(|data: &[u8]| {
    let mut key = Assembler::new();
    let mut now = Instant::now();
    for chunk in data.chunks_exact(REPORT_LEN) {
        let report: &[u8; REPORT_LEN] = chunk.try_into().unwrap();
        // The first byte also moves the clock 0 to 255 ms, so the 500 ms timeout is reached.
        now += Duration::from_millis(u64::from(report[0]));
        let expired = key.expire(now);
        check(&mut key, expired, now);
        let step = key.push(report, now);
        check(&mut key, step, now);
    }
});

/// Asserts the properties of one step; for a whole message, also the round trip through `frames`.
fn check(key: &mut Assembler, step: Step, now: Instant) {
    match step {
        Step::Request { cid, cmd, data } => {
            assert!(data.len() <= MAX_MESSAGE);
            assert_ne!(cmd & 0x80, 0);
            let reports = frames(cid, cmd, &data).expect("a message within the limit fits");
            let (last, rest) = reports
                .split_last()
                .expect("frames gives at least one report");
            for r in rest {
                assert_eq!(key.push(r, now), Step::Nothing);
            }
            assert_eq!(key.push(last, now), Step::Request { cid, cmd, data });
        }
        Step::Reply(reports) => assert!(!reports.is_empty()),
        Step::Nothing | Step::Cancel { .. } => {}
    }
}
