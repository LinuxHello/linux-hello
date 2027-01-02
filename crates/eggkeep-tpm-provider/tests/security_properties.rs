//! Tests for the security properties that the TPM credential provider (C4 container `tpmProvider`) owns.
//!
//! Each test is named after its property in `docs/security/properties.md`. Two properties need the
//! whole path from a browser's request to the signature, P-03 and P-11: their tests are in the
//! Agent's crate (`crates/eggkeep-agent/tests/passkey_path.rs`), the only one that can depend on
//! both ends, and P-03 at this provider alone is in `credentials.rs`.

use eggkeep_tpm_provider::keys::{Credential, Tpm, Unlock};
use eggkeep_tpm_provider::server::Server;
use eggkeep_tpm_provider::testing::SoftTpm;
use eggkeep_tpm_provider::wire::{
    decode_credential, decode_enrolled, decode_limits, decode_password, decode_response,
    decode_signature, encode_request, read_frame, write_frame, Auth, Blobs, Password, Request,
    AUTH_BYTES, STATUS_FAILED, STATUS_OK, STATUS_WRONG,
};
use tss_esapi::structures::Public;
use tss_esapi::traits::UnMarshall;
use zeroize::Zeroizing;

/// The stretched PIN of the user in these tests.
const PIN: [u8; AUTH_BYTES] = [7; AUTH_BYTES];
/// The password of the Agent's own key.
const AGENT: [u8; AUTH_BYTES] = [9; AUTH_BYTES];
/// The hash of the relying party id the passkeys are made for.
const RP: [u8; 32] = [1; 32];
/// The password of the passkey file.
const FILE_PASSWORD: &[u8] = b"the password of the passkey file";
/// The digest to sign.
const DIGEST: [u8; 32] = [0x5a; 32];

/// Whether `made` signs under `root` with `pin`, and the signature is by its own key.
fn signs(
    tpm: &mut Tpm,
    root: &Blobs,
    unlock: Option<&Unlock>,
    pin: &[u8; AUTH_BYTES],
    made: &Credential,
) -> bool {
    let signature = tpm
        .sign_with_credential(root, unlock, pin, &made.site_key, &made.key, &RP, &DIGEST)
        .expect("the TPM answers")
        .expect("the PIN is right");
    tpm.verify_credential_signature(&made.public, &DIGEST, &signature)
        .expect("the TPM checks the signature")
}

/// P-08: every key the provider makes and hands to the Agent is bound to this TPM (`fixedTPM`) and
/// to its parent key (`fixedParent`), so the TPM refuses to export it. The public part is what the
/// TPM signed for when it wrapped the private part, so a changed one would not load.
#[test]
fn tpm_keys_are_created_non_exportable() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let plain_root = tpm.enrol(&PIN).unwrap();
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    let passkey = tpm
        .make_credential(&root, Some(&unlock), &PIN, None, &RP)
        .unwrap()
        .expect("the right PIN makes a passkey");
    for (name, key) in [
        ("root key", &plain_root),
        ("root key with the match branch", &root),
        ("Agent's key", &agent),
        ("PIN-proof key", &unlock.key),
        ("site key", &passkey.site_key),
        ("passkey key", &passkey.key),
    ] {
        let attributes = Public::unmarshall(&key.public).unwrap().object_attributes();
        assert!(attributes.fixed_tpm(), "{name}: fixedTPM");
        assert!(attributes.fixed_parent(), "{name}: fixedParent");
    }
}

/// What an answer that is not a refusal may consist of. None of them is private key material: a
/// private part leaves the TPM only wrapped, for this TPM alone.
enum Parts {
    /// The status byte alone.
    Status,
    /// The TPM's three lockout limits.
    Limits,
    /// One key: its public and its wrapped private part.
    Key,
    /// The history key as [`Parts::Key`], and one keyed hash for each value sent.
    KeyAndHashes(usize),
    /// The root key and the PIN-proof key as [`Parts::Key`], with the unlock index's handle and
    /// policy digests.
    RootAndUnlock,
    /// The site key and the passkey key as [`Parts::Key`], and the passkey's public point.
    Passkey,
    /// A signature.
    Signature,
    /// The password of the passkey file, which this operation exists to give back. It is no key.
    Password,
}

/// How many operations [`operation`] tells apart.
const OPERATIONS: usize = 25;

/// The number of the operation `request` asks for, and what it may return. There is no wildcard, so
/// a new operation does not compile until someone says here what it returns; raise [`OPERATIONS`]
/// with it, and the test below fails until it asks for the new one too.
fn operation(request: &Request) -> (usize, Parts) {
    match request {
        Request::Limits => (0, Parts::Limits),
        Request::Loads { .. } => (1, Parts::Status),
        Request::Enrol { .. } => (2, Parts::Key),
        Request::MakeAgentKey { .. } => (3, Parts::Key),
        Request::Verify { .. } => (4, Parts::Status),
        Request::ChangeAuth { .. } => (5, Parts::Key),
        Request::HistoryMacs { inputs, .. } => (6, Parts::KeyAndHashes(inputs.len())),
        Request::EnrolWithUnlock { .. } => (7, Parts::RootAndUnlock),
        Request::OpenWindow { .. } => (8, Parts::Status),
        Request::CloseWindow { .. } => (9, Parts::Status),
        Request::OpenByMatch { .. } => (10, Parts::Status),
        Request::ChangePin { .. } => (11, Parts::RootAndUnlock),
        Request::VerifyBound { .. } => (12, Parts::Status),
        Request::MakeCredential { .. } => (13, Parts::Passkey),
        Request::SignWithCredential { .. } => (14, Parts::Signature),
        Request::MakeCredentialByMatch { .. } => (15, Parts::Passkey),
        Request::SignWithCredentialByMatch { .. } => (16, Parts::Signature),
        Request::SealPassword { .. } => (17, Parts::Key),
        Request::UnsealPassword { .. } => (18, Parts::Password),
        Request::UnsealPasswordByMatch { .. } => (19, Parts::Password),
        Request::WindowIsOpen { .. } => (20, Parts::Status),
        Request::OpenWindowByMatch { .. } => (21, Parts::Status),
        Request::PinTypedSinceStart { .. } => (22, Parts::Status),
        Request::IsSoftware => (23, Parts::Status),
        Request::ForgetUnlock { .. } => (24, Parts::Status),
    }
}

/// Whether a private area that is not encrypted (`TPMT_SENSITIVE`) starts anywhere in `bytes`: a
/// key type, a password and a seed of 0 or 32 bytes, and a secret as long as that type's.
fn holds_a_plain_private_area(bytes: &[u8]) -> bool {
    /// Takes a two-byte length that is one of `lengths`, and that many bytes.
    fn sized<'a>(bytes: &'a [u8], lengths: &[usize]) -> Option<&'a [u8]> {
        let length = usize::from(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]));
        lengths.contains(&length).then_some(())?;
        bytes.get(2 + length..)
    }
    (0..bytes.len()).any(|at| {
        let secret = match bytes[at..] {
            [0x00, 0x01, ..] => 128,       // RSA 2048: one prime
            [0x00, 0x08 | 0x23, ..] => 32, // keyed hash, ECC P-256
            _ => return false,
        };
        sized(&bytes[at + 2..], &[0, 32])
            .and_then(|rest| sized(rest, &[0, 32]))
            .and_then(|rest| sized(rest, &[secret]))
            .is_some()
    })
}

/// Checks that `key`'s private part is one the TPM wrapped: a 32-byte integrity value, then
/// encrypted bytes.
fn assert_wrapped(name: usize, key: &Blobs) {
    assert!(Public::unmarshall(&key.public).is_ok(), "operation {name}");
    assert!(
        key.private.starts_with(&[0, 32]) && key.private.len() > 34 + 32,
        "operation {name}: not a wrapped private part"
    );
}

/// Sends `request` to the provider at `path` and returns its answer as it came over the socket.
fn ask(path: &std::path::Path, request: &Request) -> Vec<u8> {
    let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
    write_frame(&mut stream, &encode_request(request).unwrap()).unwrap();
    read_frame(&mut stream).unwrap().unwrap().to_vec()
}

/// P-09: every operation of the provider's socket, its only interface, is asked on a software TPM.
/// Each answer is exactly the parts its operation may return, with every private part wrapped by
/// the TPM; no answer holds a private area in the clear or a password that was sent; and a refusal
/// is one status byte.
#[test]
fn no_interface_returns_private_key_material() {
    let Some(soft) = SoftTpm::start() else { return };
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("tpm.sock");
    let me = std::fs::metadata("/proc/self").unwrap();
    let (uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (me.uid(), me.gid())
    };
    let mut server = Server::bind(&path, uid, uid, gid, soft.open()).unwrap();
    std::thread::spawn(move || while server.serve_one().is_ok() {});

    let new_pin = [8; AUTH_BYTES];
    let (typed, typed_before) = ([0x61; AUTH_BYTES], [0x62; AUTH_BYTES]);
    let auth = |bytes: [u8; AUTH_BYTES]| -> Auth { Zeroizing::new(bytes) };
    let mut asked = [false; OPERATIONS];
    let mut done = |request: Request| -> Vec<u8> {
        let (name, parts) = operation(&request);
        asked[name] = true;
        let answer = ask(&path, &request);
        assert_eq!(answer[0], STATUS_OK, "operation {name} is done");
        // The decoders accept nothing before, between or after the parts.
        match parts {
            Parts::Status => assert_eq!(answer.len(), 1, "operation {name}"),
            Parts::Limits => assert!(decode_limits(&answer).unwrap().is_ok()),
            Parts::Key => {
                let got = decode_response(&answer).unwrap();
                assert!(got.macs.is_empty(), "operation {name}");
                assert_wrapped(name, &got.blobs.unwrap());
            }
            Parts::KeyAndHashes(wanted) => {
                let got = decode_response(&answer).unwrap();
                assert_eq!(got.macs.len(), wanted);
                assert_wrapped(name, &got.blobs.unwrap());
                // A keyed hash depends on what was hashed; a key sent in its place would not.
                assert_ne!(got.macs[0], got.macs[1]);
            }
            Parts::RootAndUnlock => {
                let (root, unlock) = decode_enrolled(&answer).unwrap().unwrap();
                assert_wrapped(name, &root);
                assert_wrapped(name, &unlock.key);
            }
            Parts::Passkey => {
                let made = decode_credential(&answer).unwrap().unwrap();
                assert_wrapped(name, &made.site_key);
                assert_wrapped(name, &made.key);
            }
            Parts::Signature => assert!(decode_signature(&answer).unwrap().is_ok()),
            Parts::Password => {
                let Some(Ok(given)) = decode_password(&answer) else {
                    panic!("operation {name}: not exactly a password")
                };
                assert!(given.as_bytes() == FILE_PASSWORD, "operation {name}");
            }
        }
        assert!(
            !holds_a_plain_private_area(&answer),
            "operation {name} returned a private area in the clear"
        );
        // The password of the passkey file comes back only from the operations that exist for it.
        assert!(
            matches!(operation(&request).1, Parts::Password)
                || !answer
                    .windows(FILE_PASSWORD.len())
                    .any(|part| part == FILE_PASSWORD),
            "operation {name} returned the password of the passkey file"
        );
        for secret in [PIN, new_pin, AGENT, typed, typed_before] {
            assert!(
                !answer.windows(AUTH_BYTES).any(|part| part == secret),
                "operation {name} returned a password it was sent"
            );
        }
        answer
    };
    let key = |answer: Vec<u8>| decode_response(&answer).unwrap().blobs.unwrap();

    done(Request::Limits);
    done(Request::IsSoftware);
    // A root key that only the PIN opens.
    let blobs = key(done(Request::Enrol { auth: auth(PIN) }));
    done(Request::Loads {
        blobs: blobs.clone(),
        unlock: None,
    });
    done(Request::Verify {
        blobs: blobs.clone(),
        auth: auth(PIN),
    });
    done(Request::HistoryMacs {
        blobs: blobs.clone(),
        auth: auth(PIN),
        key: None,
        inputs: vec![auth(typed), auth(typed_before)],
        unlock: None,
    });
    done(Request::ChangeAuth {
        blobs,
        old: auth(PIN),
        new: auth(new_pin),
    });
    // A root key with the match branch, and a passkey made and used both ways.
    let agent = key(done(Request::MakeAgentKey { auth: auth(AGENT) }));
    let (root, unlock) = decode_enrolled(&done(Request::EnrolWithUnlock {
        pin: auth(PIN),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
    }))
    .unwrap()
    .unwrap();
    done(Request::VerifyBound {
        root: root.clone(),
        unlock: unlock.clone(),
        auth: auth(PIN),
    });
    done(Request::OpenWindow {
        root: root.clone(),
        unlock: unlock.clone(),
        pin: auth(PIN),
    });
    done(Request::WindowIsOpen {
        unlock: unlock.clone(),
    });
    done(Request::OpenByMatch {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
    });
    let made = decode_credential(&done(Request::MakeCredential {
        root: root.clone(),
        unlock: Some(unlock.clone()),
        pin: auth(PIN),
        site_key: None,
        rp_id_hash: RP,
    }))
    .unwrap()
    .unwrap();
    let sign = |pin: [u8; AUTH_BYTES]| Request::SignWithCredential {
        root: root.clone(),
        unlock: Some(unlock.clone()),
        pin: auth(pin),
        site_key: made.site_key.clone(),
        key: made.key.clone(),
        rp_id_hash: RP,
        digest: DIGEST,
    };
    let sign_by_match = || Request::SignWithCredentialByMatch {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
        site_key: made.site_key.clone(),
        key: made.key.clone(),
        rp_id_hash: RP,
        digest: DIGEST,
    };
    done(sign(PIN));
    done(Request::MakeCredentialByMatch {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
        site_key: None,
        rp_id_hash: RP,
    });
    done(sign_by_match());
    let sealed = key(done(Request::SealPassword {
        root: root.clone(),
        unlock: Some(unlock.clone()),
        pin: auth(PIN),
        password: Password::new(Zeroizing::new(FILE_PASSWORD.to_vec())).unwrap(),
    }));
    let unseal = |pin: [u8; AUTH_BYTES]| Request::UnsealPassword {
        root: root.clone(),
        unlock: Some(unlock.clone()),
        pin: auth(pin),
        sealed: sealed.clone(),
    };
    let unseal_by_match = || Request::UnsealPasswordByMatch {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
        sealed: sealed.clone(),
    };
    done(unseal(PIN));
    done(unseal_by_match());
    done(Request::OpenWindowByMatch {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
    });
    done(Request::PinTypedSinceStart {
        unlock: unlock.clone(),
    });
    done(Request::CloseWindow {
        root: root.clone(),
        unlock: unlock.clone(),
        agent: agent.clone(),
        agent_auth: auth(AGENT),
    });

    // Refusals: a closed window, a wrong PIN and a root key that does not load.
    assert_eq!(ask(&path, &sign_by_match()), [STATUS_WRONG]);
    assert_eq!(ask(&path, &sign(new_pin)), [STATUS_WRONG]);
    assert_eq!(ask(&path, &unseal_by_match()), [STATUS_WRONG]);
    let mut damaged = root.clone();
    *damaged.private.last_mut().unwrap() ^= 0xff;
    let refused = Request::MakeCredential {
        root: damaged,
        unlock: Some(unlock.clone()),
        pin: auth(PIN),
        site_key: None,
        rp_id_hash: RP,
    };
    assert_eq!(ask(&path, &refused), [STATUS_FAILED]);

    done(Request::ChangePin {
        root,
        unlock: unlock.clone(),
        old: auth(PIN),
        new: auth(new_pin),
    });
    done(Request::ForgetUnlock { unlock });
    assert_eq!(asked, [true; OPERATIONS], "every operation was asked");
}

/// The check that P-09's test relies on does see a private area in the clear, wherever it starts
/// and whatever its type, so that its silence means something.
#[test]
fn a_private_area_in_the_clear_is_recognised() {
    for (kind, secret) in [(0x01, 128), (0x08, 32), (0x23, 32)] {
        for (password, seed) in [(0, 0), (32, 0), (0, 32), (32, 32)] {
            let mut bytes = vec![STATUS_OK, 0x5a, 0x5a, 0, kind];
            for length in [password, seed, secret] {
                bytes.extend([0, length]);
                bytes.extend(vec![0xa5; usize::from(length)]);
            }
            assert!(holds_a_plain_private_area(&bytes));
            bytes.pop();
            assert!(!holds_a_plain_private_area(&bytes), "cut short");
        }
    }
}

/// P-16: a passkey made before a PIN change still signs after it, with the new PIN, both under a
/// root key that only the PIN opens and under one with the match branch.
#[test]
fn pin_change_keeps_child_keys_loadable() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let new_pin = [8; AUTH_BYTES];

    let root = tpm.enrol(&PIN).unwrap();
    let made = tpm
        .make_credential(&root, None, &PIN, None, &RP)
        .unwrap()
        .unwrap();
    let changed = tpm.change_auth(&root, &PIN, &new_pin).unwrap();
    assert!(signs(&mut tpm, &changed, None, &new_pin, &made));

    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    let made = tpm
        .make_credential(&root, Some(&unlock), &PIN, None, &RP)
        .unwrap()
        .unwrap();
    let (changed, unlock) = tpm.change_pin(&root, &unlock, &PIN, &new_pin).unwrap();
    assert!(signs(&mut tpm, &changed, Some(&unlock), &new_pin, &made));
}

/// P-16: after a PIN change the changed record opens with the new PIN and not with the old one,
/// while a copy of the record made before the change still opens with the old PIN (the old key blob
/// stays valid in the TPM; spike #142). On a software TPM; skipped without `swtpm`.
#[test]
fn old_pin_is_refused_after_a_change() {
    let Some(soft) = eggkeep_tpm_provider::testing::SoftTpm::start() else {
        return;
    };
    let mut tpm = soft.open();
    let (old, new) = ([1_u8; AUTH_BYTES], [2_u8; AUTH_BYTES]);
    let before = tpm.enrol(&old).expect("enrol");
    let after = tpm.change_auth(&before, &old, &new).expect("change");
    assert_eq!(
        tpm.verify(&after, &new).ok(),
        Some(true),
        "the new PIN opens"
    );
    assert_eq!(
        tpm.verify(&after, &old).ok(),
        Some(false),
        "the old PIN does not"
    );
    assert_eq!(
        tpm.verify(&before, &old).ok(),
        Some(true),
        "a copy made before the change still opens with the old PIN"
    );
}

/// P-18, the TPM's half: a reset deletes the wrapped root key, and the TPM keeps no copy. The next
/// enrolment makes another root key, even with the same PIN, and no passkey made under the old one
/// signs again. That the Agent deletes the record is P-44. A copy of the record made before the
/// reset is not destroyed: the last assertion shows that it still opens.
#[test]
fn reset_destroys_root_key_and_every_child_key() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let old = tpm.enrol(&PIN).unwrap();
    let passkey = tpm
        .make_credential(&old, None, &PIN, None, &RP)
        .unwrap()
        .unwrap();
    assert!(signs(&mut tpm, &old, None, &PIN, &passkey));

    // The reset: the Agent deletes `old`. The user then sets the same PIN again.
    let new = tpm.enrol(&PIN).unwrap();
    assert_ne!(new.public, old.public, "the PIN does not give the key back");
    let refused = tpm.sign_with_credential(
        &new,
        None,
        &PIN,
        &passkey.site_key,
        &passkey.key,
        &RP,
        &DIGEST,
    );
    assert!(refused.is_err(), "{refused:?}");
    // The old site key does not carry over into a new passkey either.
    let made = tpm.make_credential(&new, None, &PIN, Some(&passkey.site_key), &RP);
    assert!(made.is_err(), "a site key of the old root key loaded");

    assert!(
        signs(&mut tpm, &old, None, &PIN, &passkey),
        "a copy of the record made before the reset still opens"
    );
}

/// P-24: the provider, started here without its AppArmor profile, refuses to start, says why, and
/// does so before it opens the TPM or binds its socket.
#[test]
fn tpm_provider_refuses_to_start_without_enforced_apparmor_profile() {
    let started = std::time::Instant::now();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_eggkeep-tpm-provider"))
        .env_clear()
        .output()
        .expect("run the provider");
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("refusing to start") && said.contains("AppArmor"),
        "{said}"
    );
    assert!(!said.contains("TPM is not available"), "{said}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
