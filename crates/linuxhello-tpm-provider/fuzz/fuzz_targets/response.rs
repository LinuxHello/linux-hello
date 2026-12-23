//! Any bytes as an answer of the TPM provider, as the Agent reads it: reading never panics, and a
//! body that decodes is exactly the canonical encoding of what it decoded to. This holds for the
//! general answer, the limits, the two passkey answers (a made credential and a signature), and the
//! password of the passkey file.
#![no_main]

use libfuzzer_sys::fuzz_target;
use linuxhello_tpm_provider::wire::{
    decode_credential, decode_limits, decode_password, decode_response, decode_signature,
    encode_credential, encode_limits, encode_password, encode_response, encode_signature,
};

fuzz_target!(|data: &[u8]| {
    if let Some(response) = decode_response(data) {
        assert_eq!(
            encode_response(&response).as_deref(),
            Some(data),
            "an answer has one encoding"
        );
    }
    if let Some(Ok(limits)) = decode_limits(data) {
        assert_eq!(encode_limits(&limits), data, "limits have one encoding");
    }
    match decode_credential(data) {
        Some(Ok(made)) => assert_eq!(
            encode_credential(&made).as_deref(),
            Some(data),
            "a made credential has one encoding"
        ),
        Some(Err(status)) => assert_eq!(data, [status], "a refusal is the status byte alone"),
        None => {}
    }
    match decode_password(data) {
        Some(Ok(password)) => assert!(
            encode_password(&password)[..] == *data,
            "a password has one encoding"
        ),
        Some(Err(status)) => assert_eq!(data, [status], "a refusal is the status byte alone"),
        None => {}
    }
    match decode_signature(data) {
        Some(Ok(signature)) => assert_eq!(
            encode_signature(&signature),
            data,
            "a signature has one encoding"
        ),
        Some(Err(status)) => assert_eq!(data, [status], "a refusal is the status byte alone"),
        None => {}
    }
});
