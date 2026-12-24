use super::*;

/// A `UHID_OUTPUT` event of `size` bytes whose data are `data`, padded with zeros.
fn output(data: &[u8], size: u16) -> Vec<u8> {
    let mut e = vec![0u8; READ_LEN];
    e[..4].copy_from_slice(&UHID_OUTPUT.to_le_bytes());
    e[DATA_AT..DATA_AT + data.len()].copy_from_slice(data);
    e[SIZE_AT..SIZE_AT + 2].copy_from_slice(&size.to_le_bytes());
    e
}

/// A report whose bytes count up from `first`.
fn report(first: u8) -> [u8; REPORT_LEN] {
    let mut r = [0u8; REPORT_LEN];
    for (i, b) in r.iter_mut().enumerate() {
        *b = first.wrapping_add(i as u8);
    }
    r
}

#[test]
fn an_output_report_with_report_id_zero_loses_that_byte() {
    let r = report(1);
    let mut data = vec![0u8];
    data.extend_from_slice(&r);
    assert_eq!(parse(&output(&data, 65)), Event::Output(r));
}

#[test]
fn an_output_report_of_64_bytes_is_taken_as_is() {
    let r = report(9);
    assert_eq!(parse(&output(&r, 64)), Event::Output(r));
}

#[test]
fn an_output_report_of_another_size_is_dropped() {
    let r = report(5);
    for size in [0u16, 63, 66, 4096, u16::MAX] {
        assert_eq!(parse(&output(&r, size)), Event::Other, "size {size}");
    }
    // 65 bytes whose first byte is not report id 0.
    let mut data = vec![3u8];
    data.extend_from_slice(&r);
    assert_eq!(parse(&output(&data, 65)), Event::Other);
}

#[test]
fn an_event_other_than_output_stop_or_close_is_ignored() {
    let r = report(2);
    for kind in [2u32, 4, 12] {
        let mut e = output(&r, 64);
        e[..4].copy_from_slice(&kind.to_le_bytes());
        assert_eq!(parse(&e), Event::Other, "type {kind}");
    }
}

#[test]
fn a_short_event_is_ignored_not_a_panic() {
    let full = output(&report(4), 64);
    for len in [0usize, 3, 4, 67, SIZE_AT, SIZE_AT + 1] {
        assert_eq!(parse(&full[..len]), Event::Other, "length {len}");
    }
    // Just long enough to hold the size field.
    assert_eq!(parse(&full[..SIZE_AT + 2]), Event::Output(report(4)));
}

#[test]
fn input2_is_type_12_size_64_then_the_report() {
    let r = report(7);
    let e = input2(&r);
    assert_eq!(e.len(), 4102);
    assert_eq!(e[..4], 12u32.to_le_bytes());
    assert_eq!(e[4..6], 64u16.to_le_bytes());
    assert_eq!(e[6..70], r);
    assert!(e[70..].iter().all(|&b| b == 0));
}
