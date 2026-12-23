//! Any bytes as a request to the bridge and as its answer: reading never panics, a frame over the
//! limit is refused before it is read, and a message that decodes is exactly the one encoding of
//! what it decoded to, so nothing hides in the bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use linuxhello_kpxc_bridge::wire::{
    decode_answer, decode_request, encode_answer, encode_request, read_frame, MAX_ANSWER,
    MAX_REQUEST,
};

fuzz_target!(|data: &[u8]| {
    if data.len() <= MAX_REQUEST {
        if let Some(request) = decode_request(data) {
            let again = encode_request(&request).expect("a decoded request fits");
            assert!(again[..] == *data, "a request has one encoding");
        }
    }
    if data.len() <= MAX_ANSWER {
        if let Some(answer) = decode_answer(data) {
            assert_eq!(encode_answer(&answer).as_deref(), Some(data));
        }
    }
    let mut stream = data;
    if let Ok(Some(body)) = read_frame(&mut stream, MAX_REQUEST) {
        assert!((1..=MAX_REQUEST).contains(&body.len()));
    }
});
