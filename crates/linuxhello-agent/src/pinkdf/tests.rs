//! Tests of the PIN stretching: the function itself against a published vector, what makes two
//! results equal or different, and what is refused.

use super::*;
use unicode_normalization::UnicodeNormalization;

/// A salt of the bytes 0 to 15, made when it is needed. (A written-out array is read by CodeQL as a
/// hard-coded salt in production code; this is a test value, and a known answer needs a fixed one.)
fn salt() -> [u8; SALT_BYTES] {
    std::array::from_fn(|i| u8::try_from(i).expect("a small index"))
}

/// Fast enough for a test: the smallest accepted parameters.
const FAST: Params = Params::MINIMUM;

/// The user the PINs of these tests are stretched for.
const UID: u32 = 1000;

/// The same PIN, salt and parameters give another value for another user, so a record copied
/// over another user's does not open with the copier's PIN (R-19, #449).
#[test]
fn the_same_pin_stretched_for_another_user_is_another_value() {
    let mine = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    for other in [0, UID + 1, u32::from_be_bytes(UID.to_le_bytes()), u32::MAX] {
        let theirs = stretch(b"1234", &salt(), &FAST, other).unwrap();
        assert_ne!(mine.as_bytes(), theirs.as_bytes(), "uid {other}");
    }
}

/// The Argon2 crate computes Argon2id as the standard says: the test vector of RFC 9106, section
/// 5.3 (password, salt, secret and associated data of repeated bytes, 32 KiB, 3 passes, 4 lanes).
#[test]
fn the_crate_matches_rfc_9106() {
    let params = argon2::ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let argon =
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0_u8; 32];
    argon
        .hash_password_into(&[1; 32], &[2; 16], &mut out)
        .unwrap();
    let expected: [u8; 32] = [
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53,
        0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01,
        0xe6, 0x59,
    ];
    assert_eq!(out, expected);
}

#[test]
fn the_stretching_memory_holds_pin_derived_values_until_wiped() {
    // R-28, #370: the library leaves its blocks as they are when it is done. The control shows that
    // they hold values; `stretch` runs in memory of its own that is wiped when it is dropped, and
    // the wipe of a block does clear it.
    let blocks = Argon2Params::new(FAST.memory_kib, FAST.passes, FAST.lanes, Some(OUTPUT_BYTES))
        .unwrap()
        .block_count();
    let mut memory = vec![Block::default(); blocks];
    let inside = stretch_in(b"1234", &salt(), &FAST, UID, &mut memory).unwrap();
    assert!(
        memory.iter().any(|b| b.as_ref().iter().any(|&w| w != 0)),
        "the control: the library leaves its blocks filled"
    );
    assert_eq!(
        inside.as_bytes(),
        stretch(b"1234", &salt(), &FAST, UID).unwrap().as_bytes(),
        "the same result in memory of the caller's"
    );
    memory.zeroize();
    assert!(memory.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
}

#[test]
fn the_same_pin_salt_and_parameters_give_the_same_result() {
    let a = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    let b = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
}

#[test]
fn another_pin_salt_or_parameters_give_another_result() {
    let base = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    let other_pin = stretch(b"1235", &salt(), &FAST, UID).unwrap();
    let mut changed = salt();
    changed[15] ^= 1;
    let other_salt = stretch(b"1234", &changed, &FAST, UID).unwrap();
    let more = Params {
        passes: FAST.passes + 1,
        ..FAST
    };
    let other_params = stretch(b"1234", &salt(), &more, UID).unwrap();
    for other in [other_pin, other_salt, other_params] {
        assert_ne!(base.as_bytes(), other.as_bytes());
    }
}

/// A result that is pinned, so that a change of the normalisation, the algorithm or the way the
/// parameters are used cannot go unnoticed: every record in the field would stop opening.
#[test]
fn the_result_for_a_known_input_does_not_change() {
    let got = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    let hex: String = got.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, EXPECTED_1234, "the stretched PIN changed");
}

/// The result for "1234", a salt of the bytes 0 to 15, [`FAST`] and the uid [`UID`].
const EXPECTED_1234: &str = "77bee1da69640bd9674a13bc48eae9f3a7e7a3e4ec89cae99b234d6148bd1972";

#[test]
fn equivalent_texts_are_the_same_pin() {
    let ascii = stretch(b"1234", &salt(), &FAST, UID).unwrap();
    // Full-width digits.
    let wide = stretch("１２３４".as_bytes(), &salt(), &FAST, UID).unwrap();
    assert_eq!(ascii.as_bytes(), wide.as_bytes());
    // A letter composed, and the same letter as a base letter and a combining accent.
    let composed = stretch("pi\u{e9}ce1".as_bytes(), &salt(), &FAST, UID).unwrap();
    let decomposed = stretch("pie\u{301}ce1".as_bytes(), &salt(), &FAST, UID).unwrap();
    assert_eq!(composed.as_bytes(), decomposed.as_bytes());
}

#[test]
fn an_empty_pin_and_a_pin_that_is_not_text_are_refused() {
    assert_eq!(
        stretch(b"", &salt(), &FAST, UID).err(),
        Some(KdfError::NotText)
    );
    assert_eq!(
        stretch(&[0xff, 0xfe, 0x31], &salt(), &FAST, UID).err(),
        Some(KdfError::NotText)
    );
}

#[test]
fn a_normal_form_that_does_not_fit_is_refused() {
    // U+FDFA becomes eighteen letters of two bytes each: 200 of them are far over the buffer.
    let long = "\u{fdfa}".repeat(200);
    assert_eq!(
        stretch(long.as_bytes(), &salt(), &FAST, UID).err(),
        Some(KdfError::TooLong)
    );
    // And a shorter run of the same character fits.
    let fits = "\u{fdfa}".repeat(10);
    assert!(stretch(fits.as_bytes(), &salt(), &FAST, UID).is_ok());
}

#[test]
fn parameters_outside_the_accepted_range_are_refused_before_any_work() {
    for params in [
        Params {
            memory_kib: Params::MINIMUM.memory_kib - 1,
            ..FAST
        },
        Params { passes: 1, ..FAST },
        Params { lanes: 0, ..FAST },
        Params {
            memory_kib: Params::MAXIMUM.memory_kib + 1,
            ..FAST
        },
        Params {
            passes: Params::MAXIMUM.passes + 1,
            ..FAST
        },
        Params {
            lanes: Params::MAXIMUM.lanes + 1,
            ..FAST
        },
    ] {
        assert!(!params.acceptable(), "{params:?}");
        assert_eq!(
            stretch(b"1234", &salt(), &params, UID).err(),
            Some(KdfError::BadParams)
        );
    }
    assert!(
        Params::DEFAULT.acceptable()
            && Params::MINIMUM.acceptable()
            && Params::MAXIMUM.acceptable()
    );
}

/// Whether `T` implements `Debug`, decided at compile time: an inherent constant wins over the
/// trait's when it exists.
trait NotDebug {
    const IMPLEMENTS: bool = false;
}

impl<T> NotDebug for T {}

/// The probe: its inherent constant exists only for types that implement `Debug`.
struct Probe<T>(std::marker::PhantomData<T>);

impl<T: std::fmt::Debug> Probe<T> {
    const IMPLEMENTS: bool = true;
}

#[test]
fn the_stretched_pin_cannot_be_printed() {
    // The probe works: a type with Debug is seen, and the stretched PIN is not.
    const { assert!(Probe::<u8>::IMPLEMENTS) };
    const { assert!(!Probe::<Stretched>::IMPLEMENTS) };
}

/// Not a test of correctness: prints what the default parameters cost here, for the pull request.
/// Run it with `cargo test --release -p linuxhello-agent --lib pinkdf -- --ignored --nocapture`.
#[test]
#[ignore = "measures the cost; run by hand in release mode"]
fn the_cost_of_the_default_parameters() {
    let started = std::time::Instant::now();
    let runs = 5;
    for _ in 0..runs {
        stretch(b"123456", &salt(), &Params::DEFAULT, UID).unwrap();
    }
    println!("default parameters: {:?} per PIN", started.elapsed() / runs);
}

#[test]
fn at_most_four_stretchings_run_at_once() {
    // R-05, #348: sixteen threads stretch together; no more than MAX_AT_ONCE are ever inside at
    // the same time, and every one of them still gets its answer.
    let threads: Vec<_> = (0..16)
        .map(|n| {
            std::thread::spawn(move || {
                let pin = format!("12345{n}");
                stretch(pin.as_bytes(), &salt(), &FAST, UID).map(|s| *s.as_bytes())
            })
        })
        .collect();
    for thread in threads {
        assert!(thread.join().unwrap().is_ok());
    }
    let most = MOST_AT_ONCE.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (1..=MAX_AT_ONCE).contains(&most),
        "{most} stretchings ran at once"
    );
}

/// R-28, #370: a PIN already in normal form never goes through the normaliser, whose buffer is not
/// wiped; one in another form still does, and both give exactly the normal form.
#[test]
fn a_pin_in_normal_form_skips_the_normaliser() {
    for normal in [
        "1234",
        "0000000000",
        "correct horse",
        "pi\u{e9}ce1",
        "\u{5bc6}\u{7801}",
    ] {
        assert!(already_normal(normal), "{normal:?} is copied as it is");
    }
    for other in ["１２３４", "pie\u{301}ce1", "\u{fdfa}", "\u{2460}"] {
        assert!(
            !already_normal(other),
            "{other:?} goes through the normaliser"
        );
    }
    for text in [
        "1234",
        "１２３４",
        "pi\u{e9}ce1",
        "pie\u{301}ce1",
        "\u{2460}2",
    ] {
        let (buffer, used) = normalise(text.as_bytes()).unwrap();
        let expected: String = text.nfkc().collect();
        assert_eq!(&buffer[..used], expected.as_bytes(), "{text:?}");
    }
}

/// A PIN in normal form that is longer than the buffer is refused like any other, not cut.
#[test]
fn a_pin_in_normal_form_that_does_not_fit_is_refused() {
    let long = "1".repeat(NORMALISED_BYTES + 1);
    assert_eq!(normalise(long.as_bytes()).err(), Some(KdfError::TooLong));
    let fits = "1".repeat(NORMALISED_BYTES);
    assert_eq!(normalise(fits.as_bytes()).unwrap().1, NORMALISED_BYTES);
}

/// The Agent's own NFKC, run on `text`, as a string.
fn own_nfkc(text: &str) -> Result<String, KdfError> {
    let mut chars = Zeroizing::new([0_u32; MAX_DECOMPOSED]);
    let count = nfkc_into(text, &mut chars)?;
    Ok(chars[..count]
        .iter()
        .map(|&c| char::from_u32(c).unwrap())
        .collect())
}

/// R-28, #370: the Agent normalises a PIN itself, in buffers it wipes, and gets exactly the NFKC
/// form that Unicode defines and `unicode-normalization` computes: for every character that is not
/// in normal form on its own,
/// and for many strings mixed from combining marks, Hangul jamo and compatibility characters.
#[test]
fn the_normal_form_is_the_one_unicode_defines() {
    for code in 0..=0x10_FFFF_u32 {
        // Only a PIN that is not already in normal form is normalised by the Agent.
        let Some(c) = char::from_u32(code).filter(|c| !already_normal(&c.to_string())) else {
            continue;
        };
        let text = c.to_string();
        let expected: String = text.nfkc().collect();
        assert_eq!(own_nfkc(&text).unwrap(), expected, "U+{code:04X}");
    }
    let pool: Vec<char> = [
        'a',
        'e',
        'A',
        'o',
        'u',
        '1',
        'i',
        's',
        'k',
        '\u{300}',
        '\u{301}',
        '\u{302}',
        '\u{303}',
        '\u{308}',
        '\u{30a}',
        '\u{323}',
        '\u{327}',
        '\u{328}',
        '\u{331}',
        '\u{344}',
        '\u{345}',
        '\u{35c}',
        '\u{5b0}',
        '\u{5bc}',
        '\u{5c1}',
        '\u{e48}',
        '\u{f71}',
        '\u{f72}',
        '\u{f80}',
        '\u{1100}',
        '\u{1161}',
        '\u{11a8}',
        '\u{ac00}',
        '\u{ac01}',
        '\u{3099}',
        '\u{309a}',
        '\u{304b}',
        '\u{30cf}',
        '\u{ff76}',
        '\u{ff9e}',
        '\u{2460}',
        '\u{fb01}',
        '\u{fdfa}',
        '\u{1e9b}',
        '\u{212b}',
        '\u{2126}',
        '\u{ff11}',
        '\u{3000}',
        '\u{1d400}',
        '\u{1f1}',
        '\u{17f}',
        '\u{1fbe}',
        '\u{385}',
        '\u{2adc}',
        '\u{1d15e}',
        '\u{1d165}',
        '\u{1d16d}',
        '\u{11099}',
        '\u{110ba}',
        '\u{0627}',
        '\u{0653}',
    ]
    .to_vec();
    // A fixed seed: the same strings on every run.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from(state >> 33).unwrap()
    };
    for _ in 0..200_000 {
        let length = 1 + next() % 8;
        let text: String = (0..length).map(|_| pool[next() % pool.len()]).collect();
        let expected: String = text.nfkc().collect();
        assert_eq!(own_nfkc(&text).unwrap(), expected, "{text:?}");
    }
}

/// A decomposition that does not fit the Agent's buffer is refused, not cut.
#[test]
fn a_decomposition_that_does_not_fit_is_refused() {
    let long = "\u{fdfa}".repeat(MAX_DECOMPOSED / 18 + 1);
    assert_eq!(own_nfkc(&long), Err(KdfError::TooLong));
    let fits = "\u{fdfa}".repeat(MAX_DECOMPOSED / 18);
    assert!(own_nfkc(&fits).is_ok());
}
