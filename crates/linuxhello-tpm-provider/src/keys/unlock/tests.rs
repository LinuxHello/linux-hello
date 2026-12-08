//! Tests of the policy steps that the public calls cannot reach: an approval made for one policy
//! session, used in another, on the lock branch and on the match branch, and the lock branch on
//! an index the PIN has not written.

use super::*;
use crate::testing::SoftTpm;

const PIN: [u8; AUTH_BYTES] = [0x11; AUTH_BYTES];
const AGENT: [u8; AUTH_BYTES] = [0x33; AUTH_BYTES];

/// A root key with the match branch, the Agent's key, and the unlock index the PIN has written.
fn made(tpm: &mut Tpm) -> (Blobs, Blobs, Unlock) {
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    (root, agent, unlock)
}

/// Loads the root key and the Agent's key.
fn loaded(tpm: &mut Tpm, root: &Blobs, agent: &Blobs, unlock: &Unlock) -> (KeyHandle, KeyHandle) {
    let r = tpm.load_root(root, Some(unlock)).unwrap();
    let a = tpm
        .load_under_primary(
            Public::unmarshall(&agent.public).unwrap(),
            Private::try_from(agent.private.clone()).unwrap(),
        )
        .unwrap();
    (r, a)
}

#[test]
fn a_signature_over_an_old_nonce_does_not_close_the_window() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made(&mut tpm);
    let (r, a) = loaded(&mut tpm, &root, &agent, &unlock);

    // A real approval by A, for a session that has ended.
    let old = tpm.policy_session(SessionType::Policy).unwrap();
    let old_nonce = tpm.context.tr_sess_get_nonce_tpm(old.into()).unwrap();
    let signature = tpm.sign_policy(r, a, &AGENT, &old_nonce).unwrap();
    tpm.end(old.into());

    // Used again in a new session, with the old nonce or with the new one.
    for with_new_nonce in [false, true] {
        let new = tpm.policy_session(SessionType::Policy).unwrap();
        let nonce = if with_new_nonce {
            tpm.context.tr_sess_get_nonce_tpm(new.into()).unwrap()
        } else {
            old_nonce.clone()
        };
        let replayed = tpm.signed_steps(new, r, a, nonce, signature.clone());
        tpm.end(new.into());
        assert!(
            replayed.is_err(),
            "an old approval was taken (new nonce: {with_new_nonce})"
        );
    }

    let _ = tpm.context.flush_context(a.into());
    let _ = tpm.context.flush_context(r.into());
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
}

#[test]
fn the_tpm_refuses_the_lock_branch_on_an_unwritten_index() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    let (r, a) = loaded(&mut tpm, &root, &agent, &unlock);
    let index = tpm.open_index(unlock.index).unwrap();
    let written = tpm.write_zero(index, r, a, &unlock, &AGENT);
    tpm.close_index(index);
    let _ = tpm.context.flush_context(a.into());
    let _ = tpm.context.flush_context(r.into());
    assert!(written.is_err(), "the lock branch wrote an unwritten index");
    assert_eq!(tpm.window(&unlock), Ok(None));
}

#[test]
fn a_signature_over_an_old_nonce_does_not_open_the_root_key() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made(&mut tpm);
    let (r, a) = loaded(&mut tpm, &root, &agent, &unlock);
    let index = tpm.open_index(unlock.index).unwrap();

    let old = tpm.policy_session(SessionType::Policy).unwrap();
    let old_nonce = tpm.context.tr_sess_get_nonce_tpm(old.into()).unwrap();
    let signature = tpm.sign_policy(r, a, &AGENT, &old_nonce).unwrap();
    tpm.end(old.into());

    for with_new_nonce in [false, true] {
        let new = tpm.policy_session(SessionType::Policy).unwrap();
        let nonce = if with_new_nonce {
            tpm.context.tr_sess_get_nonce_tpm(new.into()).unwrap()
        } else {
            old_nonce.clone()
        };
        let replayed = tpm.match_steps(new, index, r, a, nonce, signature.clone());
        tpm.end(new.into());
        assert!(
            replayed.is_err(),
            "an old approval was taken (new nonce: {with_new_nonce})"
        );
    }

    tpm.close_index(index);
    let _ = tpm.context.flush_context(a.into());
    let _ = tpm.context.flush_context(r.into());
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
}
