//! The unlock index U (ADR-0029, decision 2): the TPM's own record that the PIN was entered since
//! the last reboot. The PIN writes 1 to it, a wrong PIN writes nothing and counts in the TPM's
//! lockout, a reboot leaves it unwritten and a suspend keeps it (P-07, P-15). The Agent's key A
//! writes 0 to it when the session locks, and nothing but the PIN writes 1 again.

use linuxhello_tpm_provider::keys::{Blobs, Tpm, Unlock, AUTH_BYTES};
use linuxhello_tpm_provider::testing::SoftTpm;
use tss_esapi::attributes::NvIndexAttributesBuilder;
use tss_esapi::constants::NvIndexType;
use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::resource_handles::Provision;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::NvPublicBuilder;
use tss_esapi::{Context, TctiNameConf};

const PIN: [u8; AUTH_BYTES] = [0x11; AUTH_BYTES];
const WRONG: [u8; AUTH_BYTES] = [0x22; AUTH_BYTES];
const AGENT: [u8; AUTH_BYTES] = [0x33; AUTH_BYTES];

/// The first handle of the range the unlock index is taken from.
const FIRST: u32 = 0x0180_0000;

/// A root key, the Agent's key and an unlock index made with them.
fn made(tpm: &mut Tpm) -> (Blobs, Unlock) {
    let root = tpm.enrol(&PIN).unwrap();
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let unlock = tpm.make_unlock(&root, &PIN, &agent, &AGENT).unwrap();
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

/// A root key, the Agent's key and an unlock index made with them.
fn made_with_agent(tpm: &mut Tpm) -> (Blobs, Blobs, Unlock) {
    let root = tpm.enrol(&PIN).unwrap();
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let unlock = tpm.make_unlock(&root, &PIN, &agent, &AGENT).unwrap();
    (root, agent, unlock)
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
