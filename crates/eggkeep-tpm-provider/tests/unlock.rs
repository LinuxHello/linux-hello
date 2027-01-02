//! The unlock index U (ADR-0029, decision 2): the TPM's own record that the PIN was entered since
//! the last reboot. The PIN writes 1 to it, a wrong PIN writes nothing and counts in the TPM's
//! lockout, a reboot leaves it unwritten and a suspend keeps it (P-07, P-15). The Agent's key A
//! writes 0 to it when the session locks, and nothing but the PIN writes 1 again.

use eggkeep_tpm_provider::keys::{Blobs, Tpm, Unlock, AUTH_BYTES};
use eggkeep_tpm_provider::testing::SoftTpm;
use tss_esapi::attributes::NvIndexAttributesBuilder;
use tss_esapi::constants::NvIndexType;
use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::resource_handles::{NvAuth, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{MaxNvBuffer, NvPublicBuilder};
use tss_esapi::{Context, TctiNameConf};

const PIN: [u8; AUTH_BYTES] = [0x11; AUTH_BYTES];
const WRONG: [u8; AUTH_BYTES] = [0x22; AUTH_BYTES];
const AGENT: [u8; AUTH_BYTES] = [0x33; AUTH_BYTES];

/// The first handle of the range the unlock index is taken from.
const FIRST: u32 = 0x0180_0000;

/// A root key with the match branch and its unlock index, made with the Agent's key.
fn made(tpm: &mut Tpm) -> (Blobs, Unlock) {
    let (root, _, unlock) = made_with_agent(tpm);
    (root, unlock)
}

/// A raw connection to `soft`, as the owner of the machine would have.
fn owner(soft: &SoftTpm) -> Context {
    Context::new(soft.tcti().parse::<TctiNameConf>().unwrap()).unwrap()
}

/// Defines an ordinary one-byte index at `index` that anyone can write with its empty password.
fn define_open_index(context: &mut Context, index: u32) {
    let attributes = NvIndexAttributesBuilder::new()
        .with_nv_index_type(NvIndexType::Ordinary)
        .with_auth_write(true)
        .with_auth_read(true)
        .with_clear_stclear(true)
        .with_no_da(true)
        .build()
        .unwrap();
    let public = NvPublicBuilder::new()
        .with_nv_index(NvIndexTpmHandle::new(index).unwrap())
        .with_index_name_algorithm(HashingAlgorithm::Sha256)
        .with_index_attributes(attributes)
        .with_data_area_size(1)
        .build()
        .unwrap();
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            c.nv_define_space(Provision::Owner, None, public)
        })
        .unwrap();
}

#[test]
fn the_pin_writes_one_to_the_unlock_index() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (_, unlock) = made(&mut tpm);
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_reboot_leaves_the_unlock_index_unwritten() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, unlock) = made(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    assert_eq!(tpm.window(&unlock), Ok(None));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_suspend_keeps_the_unlock_index() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (_, unlock) = made(&mut tpm);
    drop(tpm);
    soft.suspend();
    let mut tpm = soft.open();
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_wrong_pin_does_not_write_the_unlock_index_and_counts() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, unlock) = made(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    let (before, _) = tpm.counters().unwrap();
    assert_eq!(tpm.open_window(&root, &unlock, &WRONG), Ok(false));
    assert_eq!(tpm.window(&unlock), Ok(None));
    let (after, _) = tpm.counters().unwrap();
    assert_eq!(after, before + 1, "a wrong PIN counts in the TPM's lockout");
}

#[test]
fn the_unlock_index_takes_a_free_handle() {
    let Some(soft) = SoftTpm::start() else { return };
    define_open_index(&mut owner(&soft), FIRST);
    let mut tpm = soft.open();
    let (_, unlock) = made(&mut tpm);
    assert_ne!(unlock.index, FIRST);
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn an_unlock_index_of_another_shape_is_refused() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (_, unlock) = made(&mut tpm);
    let mut context = owner(&soft);
    let handle = context
        .tr_from_tpm_public(TpmHandle::NvIndex(
            NvIndexTpmHandle::new(unlock.index).unwrap(),
        ))
        .unwrap();
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            c.nv_undefine_space(Provision::Owner, NvIndexHandle::from(handle))
        })
        .unwrap();
    define_open_index(&mut context, unlock.index);
    drop(context);
    assert!(tpm.window(&unlock).is_err());
}

/// A root key with the match branch, the Agent's key and the unlock index.
fn made_with_agent(tpm: &mut Tpm) -> (Blobs, Blobs, Unlock) {
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    (root, agent, unlock)
}

/// Undefines the index at `index` as the owner, and defines one there that anyone may write.
fn replace_with_open_index(soft: &SoftTpm, index: u32) {
    let mut context = owner(soft);
    let handle = context
        .tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(index).unwrap()))
        .unwrap();
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            c.nv_undefine_space(Provision::Owner, NvIndexHandle::from(handle))
        })
        .unwrap();
    define_open_index(&mut context, index);
    let handle = context
        .tr_from_tpm_public(TpmHandle::NvIndex(NvIndexTpmHandle::new(index).unwrap()))
        .unwrap();
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            c.nv_write(
                NvAuth::NvIndex(NvIndexHandle::from(handle)),
                NvIndexHandle::from(handle),
                MaxNvBuffer::try_from(vec![1_u8]).unwrap(),
                0,
            )
        })
        .unwrap();
}

#[test]
fn the_match_branch_opens_the_root_key_while_the_window_is_open() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert!(unlock.match_branch.is_some());
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
}

#[test]
fn the_match_branch_does_not_open_the_root_key_after_the_lock() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(false));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
}

#[test]
fn the_match_branch_does_not_open_the_root_key_after_a_reboot() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(false));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
    assert_eq!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
}

#[test]
fn another_keys_signature_does_not_open_the_root_key() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, _, unlock) = made_with_agent(&mut tpm);
    let other = tpm.make_agent_key(&AGENT).unwrap();
    assert_ne!(tpm.open_by_match(&root, &unlock, &other, &AGENT), Ok(true));
}

#[test]
fn the_pin_still_opens_a_root_key_with_the_match_branch() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, _, unlock) = made_with_agent(&mut tpm);
    let (before, _) = tpm.counters().unwrap();
    assert_eq!(tpm.verify_bound(&root, &PIN, Some(&unlock)), Ok(true));
    assert_eq!(tpm.verify_bound(&root, &WRONG, Some(&unlock)), Ok(false));
    let (after, _) = tpm.counters().unwrap();
    assert_eq!(
        after,
        before + 1,
        "a wrong PIN for R counts in the TPM's lockout"
    );
    // Without the record's match branch the key is not one this provider loads.
    assert!(tpm.verify(&root, &PIN).is_err());
}

#[test]
fn a_pin_change_keeps_the_match_branch() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    let changed = tpm
        .change_auth_bound(&root, &PIN, &WRONG, Some(&unlock))
        .unwrap();
    assert_eq!(tpm.verify_bound(&changed, &WRONG, Some(&unlock)), Ok(true));
    assert_eq!(
        tpm.open_by_match(&changed, &unlock, &agent, &AGENT),
        Ok(true)
    );
}

#[test]
fn a_root_key_without_the_match_branch_stays_pin_only() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&PIN).unwrap();
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let unlock = tpm.make_unlock(&PIN, &agent, &AGENT).unwrap();
    assert_eq!(unlock.match_branch, None);
    assert_eq!(tpm.verify_bound(&root, &PIN, Some(&unlock)), Ok(true));
    assert!(tpm.open_by_match(&root, &unlock, &agent, &AGENT).is_err());
}

#[test]
fn a_redefined_unlock_index_does_not_open_the_root_key() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    drop(tpm);
    replace_with_open_index(&soft, unlock.index);
    let mut tpm = soft.open();
    assert_ne!(tpm.open_by_match(&root, &unlock, &agent, &AGENT), Ok(true));
}

#[test]
fn closing_the_window_writes_zero_to_the_unlock_index() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
    // Closing a closed window writes 0 again; it stays closed.
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
}

#[test]
fn another_keys_signature_does_not_close_the_window() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, _, unlock) = made_with_agent(&mut tpm);
    let other = tpm.make_agent_key(&AGENT).unwrap();
    assert!(tpm.close_window(&root, &unlock, &other, &AGENT).is_err());
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_wrong_agent_password_does_not_close_the_window() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert!(tpm.close_window(&root, &unlock, &agent, &WRONG).is_err());
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_root_key_as_the_agents_key_is_refused() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, _, unlock) = made_with_agent(&mut tpm);
    assert!(tpm.close_window(&root, &unlock, &root, &PIN).is_err());
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn closing_an_unwritten_window_writes_nothing() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(false));
    assert_eq!(tpm.window(&unlock), Ok(None));
}

#[test]
fn a_match_opens_the_window_again_after_the_pin() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
    assert_eq!(
        tpm.open_window_by_match(&root, &unlock, &agent, &AGENT),
        Ok(true)
    );
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
    // A lock closes it again.
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
}

#[test]
fn a_match_opens_no_window_before_the_pin() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    assert_eq!(
        tpm.open_window_by_match(&root, &unlock, &agent, &AGENT),
        Ok(false)
    );
    assert_eq!(tpm.window(&unlock), Ok(None));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(
        tpm.open_window_by_match(&root, &unlock, &agent, &AGENT),
        Ok(true)
    );
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn another_keys_signature_does_not_open_the_window() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    let other = tpm.make_agent_key(&AGENT).unwrap();
    assert!(tpm
        .open_window_by_match(&root, &unlock, &other, &AGENT)
        .is_err());
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
}

#[test]
fn the_pin_opens_the_window_again_after_it_was_closed() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    assert_eq!(tpm.open_window(&root, &unlock, &WRONG), Ok(false));
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
    assert_eq!(tpm.window(&unlock), Ok(Some(1)));
}

#[test]
fn a_suspend_after_closing_keeps_the_window_closed() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    assert_eq!(tpm.close_window(&root, &unlock, &agent, &AGENT), Ok(true));
    drop(tpm);
    soft.suspend();
    let mut tpm = soft.open();
    assert_eq!(tpm.window(&unlock), Ok(Some(0)));
}

#[test]
fn a_pin_change_moves_the_window_to_the_new_pin() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, agent, unlock) = made_with_agent(&mut tpm);
    let (new_root, new_unlock) = tpm.change_pin(&root, &unlock, &PIN, &WRONG).unwrap();
    assert_eq!(new_unlock.index, unlock.index);
    assert_eq!(new_unlock.key.public, unlock.key.public, "K keeps its name");
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    let (before, _) = tpm.counters().unwrap();
    assert_eq!(tpm.open_window(&new_root, &new_unlock, &PIN), Ok(false));
    let (after, _) = tpm.counters().unwrap();
    assert_eq!(after, before + 1, "the old PIN counts as a wrong one");
    assert_eq!(tpm.open_window(&new_root, &new_unlock, &WRONG), Ok(true));
    assert_eq!(
        tpm.verify_bound(&new_root, &WRONG, Some(&new_unlock)),
        Ok(true)
    );
    assert_eq!(
        tpm.open_by_match(&new_root, &new_unlock, &agent, &AGENT),
        Ok(true)
    );
}

#[test]
fn a_wrong_current_pin_changes_nothing() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, _, unlock) = made_with_agent(&mut tpm);
    assert!(tpm.change_pin(&root, &unlock, &WRONG, &AGENT).is_err());
    assert_eq!(tpm.verify_bound(&root, &PIN, Some(&unlock)), Ok(true));
    assert_eq!(tpm.open_window(&root, &unlock, &PIN), Ok(true));
}

#[test]
fn a_bound_root_key_is_seen_to_load() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, unlock) = made(&mut tpm);
    assert_eq!(tpm.root_key_loads_bound(&root, Some(&unlock)), Ok(true));
    // Without its binding the policy is one the provider does not know, and is refused.
    assert!(tpm.root_key_loads(&root).is_err());
}

#[test]
fn a_bound_root_key_keeps_its_pin_history() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (root, unlock) = made(&mut tpm);
    let inputs = [zeroize::Zeroizing::new([5; AUTH_BYTES])];
    let (key, macs) = tpm
        .history_macs_bound(&root, Some(&unlock), &PIN, None, &inputs)
        .unwrap()
        .expect("the PIN gets the hashes");
    assert_eq!(macs.len(), 1);
    assert_eq!(
        tpm.history_macs_bound(&root, Some(&unlock), &WRONG, Some(&key), &inputs),
        Ok(None),
        "a wrong PIN gets no hashes"
    );
    let again = tpm
        .history_macs_bound(&root, Some(&unlock), &PIN, Some(&key), &inputs)
        .unwrap()
        .unwrap();
    assert_eq!(again.1, macs, "the kept history key gives the same hash");
}

/// The handles of the owner's range at which an index is defined.
fn indices(soft: &SoftTpm) -> Vec<u32> {
    use tss_esapi::constants::CapabilityType;
    use tss_esapi::structures::CapabilityData;
    let (data, _) = owner(soft)
        .execute_without_session(|c| c.get_capability(CapabilityType::Handles, FIRST, 64))
        .unwrap();
    let CapabilityData::Handles(handles) = data else {
        panic!("another kind of data")
    };
    handles.into_inner().into_iter().map(u32::from).collect()
}

/// P-44: after this the TPM holds nothing of the user's unlock record, and asking twice is no fault.
#[test]
fn a_forgotten_unlock_index_is_gone_from_the_tpm() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (_, mine) = made(&mut tpm);
    let (_, other) = made(&mut tpm);
    assert_eq!(indices(&soft), [mine.index, other.index]);
    assert_eq!(tpm.forget_unlock(&mine), Ok(()));
    assert_eq!(indices(&soft), [other.index]);
    assert_eq!(tpm.window(&other), Ok(Some(1)), "the other user's stays");
    assert_eq!(tpm.forget_unlock(&mine), Ok(()), "gone already");
}

/// P-44: a record names an index by its number only, and another program, or another user's PIN, may
/// have that number by now.
#[test]
fn an_index_that_is_not_the_users_unlock_index_is_never_removed() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let (_, mine) = made(&mut tpm);
    let (_, other) = made(&mut tpm);
    let mut wrong = mine.clone();
    wrong.index = other.index;
    assert!(tpm.forget_unlock(&wrong).is_err(), "another user's index");
    // Outside the owner's range nothing is even looked at.
    for index in [0x0100_0000, FIRST - 1, 0x01C0_0000, 0x8100_0001] {
        wrong.index = index;
        assert!(tpm.forget_unlock(&wrong).is_err(), "{index:#x}");
    }
    replace_with_open_index(&soft, mine.index);
    assert!(tpm.forget_unlock(&mine).is_err(), "another program's index");
    assert_eq!(indices(&soft), [mine.index, other.index]);
}
