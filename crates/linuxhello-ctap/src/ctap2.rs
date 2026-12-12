//! CTAP2 messages: turns the CBOR of a request into a typed request for the Agent, and the Agent's
//! typed answer back into CBOR (ADR-0033, decisions 1 and 4; #557).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: inside a `CTAPHID_CBOR` message, the first byte names a CTAP2 command and the
//! rest is a CBOR map (CBOR is a compact binary form of JSON, RFC 8949) whose keys are small
//! integers. The helper serves three commands: `authenticatorGetInfo` (what the key can do),
//! `authenticatorMakeCredential` (create a passkey) and `authenticatorGetAssertion` (sign in with
//! one). [`decode`] turns such a message into a [`Request`] whose fields are named D-Bus values,
//! which the request loop (#559) passes to the matching `Ctap` member of `Agent1`. The `encode_*`
//! functions turn the Agent's answer back into the bytes the browser expects.
//!
//! This module decides nothing. It checks only what CBOR and the CTAP2 specification fix: types,
//! required fields and lengths. The Agent checks everything again and makes every decision. Any
//! other command, `authenticatorClientPIN` and `authenticatorReset` among them, gets status `0x01`
//! (invalid command) and no call.

use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;

use ciborium::Value as Cbor;
use zbus::{OwnedVariant, Variant};

use crate::ctaphid::MAX_MESSAGE;

/// `authenticatorMakeCredential`.
pub const MAKE_CREDENTIAL: u8 = 0x01;
/// `authenticatorGetAssertion`.
pub const GET_ASSERTION: u8 = 0x02;
/// `authenticatorGetInfo`.
pub const GET_INFO: u8 = 0x04;

/// Status: success.
pub const OK: u8 = 0x00;
/// Status `CTAP1_ERR_INVALID_COMMAND`: a command this helper does not translate.
pub const ERR_INVALID_COMMAND: u8 = 0x01;
/// Status `CTAP1_ERR_INVALID_PARAMETER`: a length rule is broken.
pub const ERR_INVALID_PARAMETER: u8 = 0x02;
/// Status `CTAP1_ERR_INVALID_LENGTH`: no command byte, or bytes where the command takes none.
pub const ERR_INVALID_LENGTH: u8 = 0x03;
/// Status `CTAP2_ERR_CBOR_UNEXPECTED_TYPE`: a known key has a value of the wrong type.
pub const ERR_CBOR_UNEXPECTED_TYPE: u8 = 0x11;
/// Status `CTAP2_ERR_INVALID_CBOR`: not well-formed, not one map, or a key twice.
pub const ERR_INVALID_CBOR: u8 = 0x12;
/// Status `CTAP2_ERR_MISSING_PARAMETER`: a required key is missing.
pub const ERR_MISSING_PARAMETER: u8 = 0x14;
/// Status `CTAP1_ERR_OTHER`: the Agent's answer lacks a required key or has a wrong type.
pub const ERR_OTHER: u8 = 0x7F;

/// The deepest nesting of arrays and maps a request may have, the top-level map included.
const MAX_DEPTH: usize = 8;
/// The length of a client data hash (SHA-256).
const CLIENT_DATA_HASH_LEN: usize = 32;
/// The longest user handle (WebAuthn, section 5.4.3).
const MAX_USER_ID: usize = 64;
/// The length of an AAGUID.
const AAGUID_LEN: usize = 16;
/// The credential type this helper knows.
const PUBLIC_KEY: &str = "public-key";

/// The `a{sv}` dictionary sent to the Agent, built only from the keys in the tables of #557.
pub type Params = HashMap<&'static str, Variant<'static>>;

/// A decoded request: which `Agent1` member to call, with what.
#[derive(Debug, PartialEq)]
pub enum Request {
    /// `CtapGetInfo`, which takes no parameters.
    GetInfo,
    /// `CtapMakeCredential` with these parameters.
    MakeCredential(Params),
    /// `CtapGetAssertion` with these parameters.
    GetAssertion(Params),
}

/// Decodes one `CTAPHID_CBOR` message.
///
/// # Errors
///
/// The one CTAP2 status byte the helper sends back without calling the Agent.
pub fn decode(message: &[u8]) -> Result<Request, u8> {
    if message.len() > MAX_MESSAGE {
        return Err(ERR_INVALID_PARAMETER);
    }
    let (&cmd, body) = message.split_first().ok_or(ERR_INVALID_LENGTH)?;
    match cmd {
        GET_INFO if body.is_empty() => Ok(Request::GetInfo),
        GET_INFO => Err(ERR_INVALID_LENGTH),
        MAKE_CREDENTIAL => make_credential(&top_map(body)?).map(Request::MakeCredential),
        GET_ASSERTION => get_assertion(&top_map(body)?).map(Request::GetAssertion),
        _ => Err(ERR_INVALID_COMMAND),
    }
}

/// Parses `body` as exactly one CBOR map with integer keys, nested at most [`MAX_DEPTH`] deep.
fn top_map(body: &[u8]) -> Result<Cbor, u8> {
    let mut cursor = Cursor::new(body);
    let value: Cbor = ciborium::de::from_reader_with_recursion_limit(&mut cursor, MAX_DEPTH)
        .map_err(|_| ERR_INVALID_CBOR)?;
    if usize::try_from(cursor.position()).ok() != Some(body.len()) {
        return Err(ERR_INVALID_CBOR);
    }
    if !matches!(value, Cbor::Map(_)) {
        return Err(ERR_INVALID_CBOR);
    }
    Ok(value)
}

/// The entries of a map whose keys must be integers.
fn int_map(value: &Cbor) -> Result<BTreeMap<i128, &Cbor>, u8> {
    let Cbor::Map(entries) = value else {
        return Err(ERR_CBOR_UNEXPECTED_TYPE);
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let Cbor::Integer(k) = k else {
            return Err(ERR_CBOR_UNEXPECTED_TYPE);
        };
        if out.insert(i128::from(*k), v).is_some() {
            return Err(ERR_INVALID_CBOR);
        }
    }
    Ok(out)
}

/// The entries of a map whose keys must be text.
fn text_map(value: &Cbor) -> Result<BTreeMap<&str, &Cbor>, u8> {
    let Cbor::Map(entries) = value else {
        return Err(ERR_CBOR_UNEXPECTED_TYPE);
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let Cbor::Text(k) = k else {
            return Err(ERR_CBOR_UNEXPECTED_TYPE);
        };
        if out.insert(k.as_str(), v).is_some() {
            return Err(ERR_INVALID_CBOR);
        }
    }
    Ok(out)
}

/// A required entry.
fn required<'a, K: Ord>(map: &BTreeMap<K, &'a Cbor>, key: &K) -> Result<&'a Cbor, u8> {
    map.get(key).copied().ok_or(ERR_MISSING_PARAMETER)
}

/// A byte string.
fn bytes(value: &Cbor) -> Result<Vec<u8>, u8> {
    match value {
        Cbor::Bytes(b) => Ok(b.clone()),
        _ => Err(ERR_CBOR_UNEXPECTED_TYPE),
    }
}

/// A text string.
fn text(value: &Cbor) -> Result<String, u8> {
    match value {
        Cbor::Text(t) => Ok(t.clone()),
        _ => Err(ERR_CBOR_UNEXPECTED_TYPE),
    }
}

/// An array.
fn array(value: &Cbor) -> Result<&[Cbor], u8> {
    match value {
        Cbor::Array(a) => Ok(a),
        _ => Err(ERR_CBOR_UNEXPECTED_TYPE),
    }
}

/// An integer.
fn integer(value: &Cbor) -> Result<i128, u8> {
    match value {
        Cbor::Integer(i) => Ok(i128::from(*i)),
        _ => Err(ERR_CBOR_UNEXPECTED_TYPE),
    }
}

/// A boolean.
fn boolean(value: &Cbor) -> Result<bool, u8> {
    match value {
        Cbor::Bool(b) => Ok(*b),
        _ => Err(ERR_CBOR_UNEXPECTED_TYPE),
    }
}

/// A byte string of exactly 32 bytes.
fn client_data_hash(value: &Cbor) -> Result<Vec<u8>, u8> {
    let hash = bytes(value)?;
    if hash.len() == CLIENT_DATA_HASH_LEN {
        Ok(hash)
    } else {
        Err(ERR_INVALID_PARAMETER)
    }
}

/// The ids of the `public-key` entries of a list of credential descriptors; empty when absent.
fn descriptors(value: Option<&&Cbor>) -> Result<Vec<Vec<u8>>, u8> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for entry in array(value)? {
        let entry = text_map(entry)?;
        if text(required(&entry, &"type")?)? == PUBLIC_KEY {
            ids.push(bytes(required(&entry, &"id")?)?);
        }
    }
    Ok(ids)
}

/// The names of the requested extensions; empty when absent.
fn extension_names(value: Option<&&Cbor>) -> Result<Vec<String>, u8> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    Ok(text_map(value)?.keys().map(|k| (*k).to_owned()).collect())
}

/// Puts the options `names` into `params`, each with its default when absent.
fn options(
    params: &mut Params,
    value: Option<&&Cbor>,
    names: &[(&'static str, bool)],
) -> Result<(), u8> {
    let given = match value {
        Some(v) => text_map(v)?,
        None => BTreeMap::new(),
    };
    for &(name, default) in names {
        let set = match given.get(name) {
            Some(v) => boolean(v)?,
            None => default,
        };
        params.insert(name, Variant::from(set));
    }
    Ok(())
}

/// The parameters of `authenticatorMakeCredential` (CTAP 2.2, section 6.1).
fn make_credential(body: &Cbor) -> Result<Params, u8> {
    let m = int_map(body)?;
    let mut p = Params::new();
    p.insert(
        "client_data_hash",
        Variant::from(client_data_hash(required(&m, &1)?)?),
    );

    let rp = text_map(required(&m, &2)?)?;
    p.insert("rp_id", Variant::from(text(required(&rp, &"id")?)?));
    if let Some(name) = rp.get("name") {
        p.insert("rp_name", Variant::from(text(name)?));
    }

    let user = text_map(required(&m, &3)?)?;
    let user_id = bytes(required(&user, &"id")?)?;
    if user_id.is_empty() || user_id.len() > MAX_USER_ID {
        return Err(ERR_INVALID_PARAMETER);
    }
    p.insert("user_id", Variant::from(user_id));
    if let Some(name) = user.get("name") {
        p.insert("user_name", Variant::from(text(name)?));
    }
    if let Some(name) = user.get("displayName") {
        p.insert("user_display_name", Variant::from(text(name)?));
    }

    let mut algorithms = Vec::new();
    for entry in array(required(&m, &4)?)? {
        let entry = text_map(entry)?;
        if text(required(&entry, &"type")?)? == PUBLIC_KEY {
            let alg = integer(required(&entry, &"alg")?)?;
            algorithms.push(i64::try_from(alg).map_err(|_| ERR_INVALID_PARAMETER)?);
        }
    }
    p.insert("algorithms", Variant::from(algorithms));
    p.insert("exclude_list", Variant::from(descriptors(m.get(&5))?));
    p.insert("extensions", Variant::from(extension_names(m.get(&6))?));
    options(
        &mut p,
        m.get(&7),
        &[("rk", false), ("up", true), ("uv", false)],
    )?;
    if let Some(param) = m.get(&8) {
        p.insert("pin_uv_auth_param", Variant::from(bytes(param)?));
    }
    if let Some(ea) = m.get(&0x0A) {
        let ea = u32::try_from(integer(ea)?).map_err(|_| ERR_INVALID_PARAMETER)?;
        p.insert("enterprise_attestation", Variant::from(ea));
    }
    Ok(p)
}

/// The parameters of `authenticatorGetAssertion` (CTAP 2.2, section 6.2).
fn get_assertion(body: &Cbor) -> Result<Params, u8> {
    let m = int_map(body)?;
    let mut p = Params::new();
    p.insert("rp_id", Variant::from(text(required(&m, &1)?)?));
    p.insert(
        "client_data_hash",
        Variant::from(client_data_hash(required(&m, &2)?)?),
    );
    p.insert("allow_list", Variant::from(descriptors(m.get(&3))?));
    p.insert("extensions", Variant::from(extension_names(m.get(&4))?));
    options(&mut p, m.get(&5), &[("up", true), ("uv", false)])?;
    if let Some(param) = m.get(&6) {
        p.insert("pin_uv_auth_param", Variant::from(bytes(param)?));
    }
    Ok(p)
}

/// The value of `key` in an answer of the Agent, if present, checked to have D-Bus type `sig`.
fn field<T>(answer: &HashMap<String, OwnedVariant>, key: &str, sig: &str) -> Result<Option<T>, u8>
where
    T: TryFrom<OwnedVariant>,
{
    let Some(v) = answer.get(key) else {
        return Ok(None);
    };
    if v.value_signature().to_string() != sig {
        return Err(ERR_OTHER);
    }
    let owned = v.try_clone().map_err(|_| ERR_OTHER)?;
    T::try_from(owned).map(Some).map_err(|_| ERR_OTHER)
}

/// Like [`field`], for a key the answer must have.
fn must<T>(answer: &HashMap<String, OwnedVariant>, key: &str, sig: &str) -> Result<T, u8>
where
    T: TryFrom<OwnedVariant>,
{
    field(answer, key, sig)?.ok_or(ERR_OTHER)
}

/// A CBOR map with integer keys, written in ascending key order.
fn int_keyed(entries: Vec<(u8, Cbor)>) -> Cbor {
    let mut entries = entries;
    entries.sort_by_key(|(k, _)| *k);
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::from(k), v))
            .collect(),
    )
}

/// A CBOR map with text keys in CTAP2 canonical order: shorter keys first, then bytewise.
fn text_keyed(entries: Vec<(String, Cbor)>) -> Cbor {
    let mut entries = entries;
    entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::Text(k), v))
            .collect(),
    )
}

/// A list of text strings.
fn texts(list: Vec<String>) -> Cbor {
    Cbor::Array(list.into_iter().map(Cbor::Text).collect())
}

/// Status `0x00` followed by `value` as CBOR.
fn success(value: &Cbor) -> Result<Vec<u8>, u8> {
    let mut out = vec![OK];
    ciborium::ser::into_writer(value, &mut out).map_err(|_| ERR_OTHER)?;
    Ok(out)
}

/// Encodes the answer of `CtapGetInfo` (CTAP 2.2, section 6.4).
///
/// # Errors
///
/// [`ERR_OTHER`] when `versions` or a 16-byte `aaguid` is missing, or a key has the wrong type.
pub fn encode_info(info: &HashMap<String, OwnedVariant>) -> Result<Vec<u8>, u8> {
    let mut m = vec![(1, texts(must::<Vec<String>>(info, "versions", "as")?))];
    if let Some(ext) = field::<Vec<String>>(info, "extensions", "as")? {
        if !ext.is_empty() {
            m.push((2, texts(ext)));
        }
    }
    let aaguid: Vec<u8> = must(info, "aaguid", "ay")?;
    if aaguid.len() != AAGUID_LEN {
        return Err(ERR_OTHER);
    }
    m.push((3, Cbor::Bytes(aaguid)));
    if let Some(opts) = field::<HashMap<String, bool>>(info, "options", "a{sb}")? {
        m.push((
            4,
            text_keyed(opts.into_iter().map(|(k, v)| (k, Cbor::Bool(v))).collect()),
        ));
    }
    if let Some(size) = field::<u32>(info, "max_msg_size", "u")? {
        m.push((5, Cbor::from(size)));
    }
    if let Some(transports) = field::<Vec<String>>(info, "transports", "as")? {
        m.push((9, texts(transports)));
    }
    if let Some(algs) = field::<Vec<i64>>(info, "algorithms", "ax")? {
        let list = algs
            .into_iter()
            .map(|a| {
                text_keyed(vec![
                    ("alg".to_owned(), Cbor::from(a)),
                    ("type".to_owned(), Cbor::Text(PUBLIC_KEY.to_owned())),
                ])
            })
            .collect();
        m.push((0x0A, Cbor::Array(list)));
    }
    success(&int_keyed(m))
}

/// Encodes the answer of `CtapMakeCredential` (CTAP 2.2, section 6.1): `status` alone when it is
/// not `0x00`.
///
/// # Errors
///
/// [`ERR_OTHER`] when `fmt` (only `none` or `packed`) or `auth_data` is missing, `packed` lacks
/// `att_alg` or `att_sig`, or a key has the wrong type.
pub fn encode_make_credential(
    status: u8,
    result: &HashMap<String, OwnedVariant>,
) -> Result<Vec<u8>, u8> {
    if status != OK {
        return Ok(vec![status]);
    }
    let fmt: String = must(result, "fmt", "s")?;
    let auth_data: Vec<u8> = must(result, "auth_data", "ay")?;
    let statement = match fmt.as_str() {
        "none" => Cbor::Map(Vec::new()),
        "packed" => text_keyed(vec![
            (
                "alg".to_owned(),
                Cbor::from(must::<i64>(result, "att_alg", "x")?),
            ),
            (
                "sig".to_owned(),
                Cbor::Bytes(must(result, "att_sig", "ay")?),
            ),
        ]),
        _ => return Err(ERR_OTHER),
    };
    success(&int_keyed(vec![
        (1, Cbor::Text(fmt)),
        (2, Cbor::Bytes(auth_data)),
        (3, statement),
    ]))
}

/// Encodes the answer of `CtapGetAssertion` (CTAP 2.2, section 6.2): `status` alone when it is
/// not `0x00`. `numberOfCredentials` is never written: the Agent lets the user choose and returns
/// one assertion (ADR-0020).
///
/// # Errors
///
/// [`ERR_OTHER`] when `credential_id`, `auth_data` or `signature` is missing, or a key has the
/// wrong type.
pub fn encode_get_assertion(
    status: u8,
    result: &HashMap<String, OwnedVariant>,
) -> Result<Vec<u8>, u8> {
    if status != OK {
        return Ok(vec![status]);
    }
    let credential = text_keyed(vec![
        (
            "id".to_owned(),
            Cbor::Bytes(must(result, "credential_id", "ay")?),
        ),
        ("type".to_owned(), Cbor::Text(PUBLIC_KEY.to_owned())),
    ]);
    let mut m = vec![
        (1, credential),
        (2, Cbor::Bytes(must(result, "auth_data", "ay")?)),
        (3, Cbor::Bytes(must(result, "signature", "ay")?)),
    ];
    if let Some(id) = field::<Vec<u8>>(result, "user_id", "ay")? {
        let mut user = vec![("id".to_owned(), Cbor::Bytes(id))];
        if let Some(name) = field::<String>(result, "user_name", "s")? {
            user.push(("name".to_owned(), Cbor::Text(name)));
        }
        if let Some(name) = field::<String>(result, "user_display_name", "s")? {
            user.push(("displayName".to_owned(), Cbor::Text(name)));
        }
        m.push((4, text_keyed(user)));
    }
    success(&int_keyed(m))
}

#[cfg(test)]
mod tests;
