use std::time::{Duration, Instant};

use super::*;

/// An initialisation report: CID, command, BCNT and the first data bytes.
fn init(cid: u32, cmd: u8, bcnt: u16, data: &[u8]) -> [u8; REPORT_LEN] {
    let mut r = [0u8; REPORT_LEN];
    r[..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = cmd;
    r[5..7].copy_from_slice(&bcnt.to_be_bytes());
    r[7..7 + data.len()].copy_from_slice(data);
    r
}

/// A continuation report: CID, sequence number and data bytes.
fn cont(cid: u32, seq: u8, data: &[u8]) -> [u8; REPORT_LEN] {
    let mut r = [0u8; REPORT_LEN];
    r[..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = seq;
    r[5..5 + data.len()].copy_from_slice(data);
    r
}

/// The one report of a `Step::Reply`.
fn single(step: Step) -> [u8; REPORT_LEN] {
    match step {
        Step::Reply(r) if r.len() == 1 => r[0],
        other => panic!("expected one reply report, got {other:?}"),
    }
}

/// Allocates a channel on `a` and returns its id.
fn allocate(a: &mut Assembler, now: Instant) -> u32 {
    let r = single(a.push(&init(BROADCAST, INIT, 8, &[7; 8]), now));
    u32::from_be_bytes([r[15], r[16], r[17], r[18]])
}

#[test]
fn init_on_broadcast_allocates_a_channel_and_echoes_the_nonce() {
    let mut a = Assembler::new();
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let r = single(a.push(&init(BROADCAST, INIT, 8, &nonce), Instant::now()));
    assert_eq!(r[..4], BROADCAST.to_be_bytes());
    assert_eq!(r[4], INIT);
    assert_eq!(r[5..7], 17u16.to_be_bytes());
    assert_eq!(r[7..15], nonce);
    let cid = u32::from_be_bytes([r[15], r[16], r[17], r[18]]);
    assert_eq!(cid, 1);
    // Protocol 2, version 0.0.0, capabilities WINK | CBOR.
    assert_eq!(r[19..24], [2, 0, 0, 0, 0x05]);
}

#[test]
fn channel_ids_are_never_zero_or_broadcast_and_never_repeat() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..1000 {
        let cid = allocate(&mut a, now);
        assert_ne!(cid, 0);
        assert_ne!(cid, BROADCAST);
        assert!(seen.insert(cid), "channel {cid} handed out twice");
    }
    // Near the end of the id space the next id would be the broadcast channel: refused.
    let mut a = Assembler::starting_at(BROADCAST - 1);
    assert_eq!(allocate(&mut a, now), BROADCAST - 1);
    let r = single(a.push(&init(BROADCAST, INIT, 8, &[0; 8]), now));
    assert_eq!(r, error(BROADCAST, ERR_OTHER));
}

#[test]
fn init_with_a_nonce_of_the_wrong_length_is_invalid_len() {
    let mut a = Assembler::new();
    let now = Instant::now();
    for len in [0u16, 7, 9, 57] {
        let r = single(a.push(&init(BROADCAST, INIT, len, &[0; 8]), now));
        assert_eq!(r, error(BROADCAST, ERR_INVALID_LEN), "length {len}");
    }
}

#[test]
fn init_on_an_allocated_channel_drops_its_assembly() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(a.push(&init(cid, CBOR, 100, &[9; 57]), now), Step::Nothing);
    let r = single(a.push(&init(cid, INIT, 8, &[3; 8]), now));
    assert_eq!(r[..4], cid.to_be_bytes());
    assert_eq!(r[15..19], cid.to_be_bytes());
    // The dropped message's continuation is now ignored.
    assert_eq!(a.push(&cont(cid, 0, &[9; 43]), now), Step::Nothing);
}

#[test]
fn a_message_in_one_report_is_returned_whole() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(
        a.push(&init(cid, CBOR, 1, &[0x04]), now),
        Step::Request {
            cid,
            cmd: CBOR,
            data: vec![0x04]
        }
    );
}

#[test]
fn frames_then_push_round_trip_for_lengths_0_1_57_58_116_117_and_7609() {
    for len in [0usize, 1, 57, 58, 116, 117, MAX_MESSAGE] {
        let mut a = Assembler::new();
        let now = Instant::now();
        let cid = allocate(&mut a, now);
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let reports = frames(cid, CBOR, &data).expect("fits");
        let expected = if len <= 57 {
            1
        } else {
            1 + (len - 57).div_ceil(59)
        };
        assert_eq!(reports.len(), expected, "length {len}");
        let (last, rest) = reports.split_last().expect("one report at least");
        for r in rest {
            assert_eq!(a.push(r, now), Step::Nothing, "length {len}");
        }
        assert_eq!(
            a.push(last, now),
            Step::Request {
                cid,
                cmd: CBOR,
                data
            },
            "length {len}"
        );
    }
}

#[test]
fn bcnt_above_7609_is_invalid_len() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    let r = single(a.push(&init(cid, CBOR, 7610, &[0; 57]), now));
    assert_eq!(r, error(cid, ERR_INVALID_LEN));
    // Nothing was kept: a continuation is ignored.
    assert_eq!(a.push(&cont(cid, 0, &[0; 59]), now), Step::Nothing);
}

#[test]
fn frames_refuses_more_than_7609_bytes() {
    assert_eq!(frames(1, CBOR, &vec![0; MAX_MESSAGE + 1]), Err(TooLong));
    assert!(frames(1, CBOR, &vec![0; MAX_MESSAGE]).is_ok());
}

#[test]
fn a_wrong_sequence_number_is_invalid_seq_and_drops_the_message() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(a.push(&init(cid, CBOR, 200, &[0; 57]), now), Step::Nothing);
    let r = single(a.push(&cont(cid, 1, &[0; 59]), now));
    assert_eq!(r, error(cid, ERR_INVALID_SEQ));
    assert_eq!(a.push(&cont(cid, 0, &[0; 59]), now), Step::Nothing);
}

#[test]
fn a_continuation_without_an_initialisation_is_ignored() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(a.push(&cont(cid, 0, &[0; 59]), now), Step::Nothing);
    assert_eq!(a.push(&cont(0, 0, &[0; 59]), now), Step::Nothing);
}

#[test]
fn another_channel_during_an_assembly_is_busy_and_the_first_completes() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let first = allocate(&mut a, now);
    let second = allocate(&mut a, now);
    let data = vec![5u8; 100];
    let reports = frames(first, CBOR, &data).expect("fits");
    assert_eq!(a.push(&reports[0], now), Step::Nothing);
    let r = single(a.push(&init(second, CBOR, 1, &[4]), now));
    assert_eq!(r, error(second, ERR_CHANNEL_BUSY));
    assert_eq!(
        a.push(&reports[1], now),
        Step::Request {
            cid: first,
            cmd: CBOR,
            data
        }
    );
}

#[test]
fn channel_zero_an_unknown_channel_and_cbor_on_broadcast_are_invalid_channel() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let _ = allocate(&mut a, now);
    for cid in [0u32, 2, 0x1234_5678] {
        let r = single(a.push(&init(cid, CBOR, 1, &[4]), now));
        assert_eq!(r, error(cid, ERR_INVALID_CHANNEL), "channel {cid:#x}");
        let r = single(a.push(&init(cid, INIT, 8, &[0; 8]), now));
        assert_eq!(
            r,
            error(cid, ERR_INVALID_CHANNEL),
            "INIT on channel {cid:#x}"
        );
    }
    let r = single(a.push(&init(BROADCAST, CBOR, 1, &[4]), now));
    assert_eq!(r, error(BROADCAST, ERR_INVALID_CHANNEL));
}

#[test]
fn a_report_more_than_500_ms_late_expires_with_msg_timeout() {
    let mut a = Assembler::new();
    let start = Instant::now();
    let cid = allocate(&mut a, start);
    assert_eq!(
        a.push(&init(cid, CBOR, 200, &[0; 57]), start),
        Step::Nothing
    );
    assert_eq!(a.expire(start + Duration::from_millis(500)), Step::Nothing);
    let r = single(a.expire(start + Duration::from_millis(501)));
    assert_eq!(r, error(cid, ERR_MSG_TIMEOUT));
    assert_eq!(a.expire(start + Duration::from_secs(5)), Step::Nothing);

    // A late continuation is answered the same way by push.
    assert_eq!(
        a.push(&init(cid, CBOR, 200, &[0; 57]), start),
        Step::Nothing
    );
    let r = single(a.push(&cont(cid, 0, &[0; 59]), start + Duration::from_millis(600)));
    assert_eq!(r, error(cid, ERR_MSG_TIMEOUT));
}

#[test]
fn cancel_is_reported_without_a_reply() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(
        a.push(&init(cid, CANCEL, 0, &[]), now),
        Step::Cancel { cid }
    );
    // A cancel during an assembly drops it.
    assert_eq!(a.push(&init(cid, CBOR, 200, &[0; 57]), now), Step::Nothing);
    assert_eq!(
        a.push(&init(cid, CANCEL, 0, &[]), now),
        Step::Cancel { cid }
    );
    assert_eq!(a.push(&cont(cid, 0, &[0; 59]), now), Step::Nothing);
}

#[test]
fn keepalive_and_error_reports_have_the_spec_layout() {
    let mut want = [0u8; REPORT_LEN];
    want[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    want[4] = 0xBB;
    want[5..7].copy_from_slice(&[0, 1]);
    want[7] = KEEPALIVE_UP_NEEDED;
    assert_eq!(keepalive(0x1122_3344, KEEPALIVE_UP_NEEDED), want);

    want[4] = 0xBF;
    want[7] = ERR_INVALID_SEQ;
    assert_eq!(error(0x1122_3344, ERR_INVALID_SEQ), want);
}

#[test]
fn a_second_initialisation_on_the_busy_channel_is_invalid_seq() {
    let mut a = Assembler::new();
    let now = Instant::now();
    let cid = allocate(&mut a, now);
    assert_eq!(a.push(&init(cid, CBOR, 200, &[0; 57]), now), Step::Nothing);
    let r = single(a.push(&init(cid, PING, 1, &[0]), now));
    assert_eq!(r, error(cid, ERR_INVALID_SEQ));
    assert_eq!(a.push(&cont(cid, 0, &[0; 59]), now), Step::Nothing);
}
