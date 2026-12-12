//! Any bytes as one `CTAPHID_CBOR` message for the CTAP2 decoder: it never panics, refuses with
//! one of its own status bytes only, and reads getInfo only from the one-byte message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use linuxhello_ctap::ctap2::{
    decode, Request, ERR_CBOR_UNEXPECTED_TYPE, ERR_INVALID_CBOR, ERR_INVALID_COMMAND,
    ERR_INVALID_LENGTH, ERR_INVALID_PARAMETER, ERR_MISSING_PARAMETER, GET_INFO,
};

fuzz_target!(|data: &[u8]| {
    match decode(data) {
        Ok(Request::GetInfo) => assert_eq!(data, [GET_INFO]),
        Ok(Request::MakeCredential(_) | Request::GetAssertion(_)) => {}
        Err(code) => assert!([
            ERR_INVALID_COMMAND,
            ERR_INVALID_PARAMETER,
            ERR_INVALID_LENGTH,
            ERR_CBOR_UNEXPECTED_TYPE,
            ERR_INVALID_CBOR,
            ERR_MISSING_PARAMETER,
        ]
        .contains(&code)),
    }
});
