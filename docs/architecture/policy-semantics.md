---
type: architecture
subject: Semantics of the Linux Hello routing policy (schema, defaults, layering, fail-closed loading, queries)
artifact: policy-semantics
status: draft
owner: "@atterdag"
concepts: [policy, fail-closed, routing-policy]
tags: [architecture, policy]
sources: ["https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/08-crosscutting-concepts.md", "../../policy/policy.example.toml"]
date: 2026-12-06
---

# Policy semantics

This note makes the [Policy concept in Arc42 section 8](https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/08-crosscutting-concepts.md#policy) precise enough to implement and test. The Routing Policy Engine lives in the Agent (`crates/linuxhello-agent`, module `policy`). Every rule below has a security property and a named test in [docs/security/](../security/README.md).

## Schema

A policy file is TOML. Every table and key is optional. Any key, table or value not listed here makes the whole file **unparseable** (strict parsing, no unknown keys).

| Table | Key | Type and range |
| :-- | :-- | :-- |
| `[pin]` | `min_length` | integer, 4–64 |
| | `max_length` | integer, 4–127, and ≥ `min_length` after merging |
| | `digits`, `lowercase`, `uppercase`, `special` | `"required"`, `"allowed" or `"disallowed"` |
| | `history` | integer, 0–50 (0: no history) |
| | `expiry_days` | integer, 1–730 (absent: never expires) |
| | `lockout_attempts` | integer, 1–32 |
| | `lockout_minutes` | integer, 1–1440 |
| `[methods]` | `biometrics_allowed`, `face_requires_ir`, `require_hardware_tpm` | boolean |
| `[context.<name>]` | `<name>` | one of `login`, `unlock`, `sudo`, `session` |
| | `methods` | non-empty array of `"pin"`, `"fingerprint"`, `"face"`, no duplicates |
| | `factors` | integer, 1–2 |
| | `reverify_after` | duration string: integer followed by `s`, `m`, `h` or `d`; 1 s to 30 d |
| `[rp_class.<name>]` | `<name>` | 1–64 characters, `[a-z0-9_-]` |
| | `match` | non-empty array of relying-party patterns (below) |
| | `provider` | `"tpm"`, `"keepassxc"` or `"any"` |
| | `prompt` | `"none"`, `"presence"` or `"reverify"` |
| | `factors` | integer, 1–2 |
| | `require_second_credential` | boolean |

`history` above 0 makes the Agent keep, in the user's PIN record, a fingerprint of each former PIN, at most 24 whatever the policy says, so that a PIN cannot be reused. A fingerprint is a keyed hash made inside the TPM with the user's *history key*, a key the TPM made under the user's PIN key and never gives out, of the former PIN stretched with Argon2id (the slow function that stretches a PIN). The TPM uses the history key only after the current PIN is proved, so a copy of the record file cannot be tested on another computer, and on this one only by someone who already knows the current PIN. A record written before the history key still holds fingerprints of the earlier form, which anyone who can read the file can test offline; the next change checks them once more and drops them. The default 0 keeps nothing and makes no history key ([ADR-0021, amendments of 2026-11-23 and 2026-12-04](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0021-pin-transport.md)).

`lockout_attempts` and `lockout_minutes` configure the Agent's own per-user counter (`PinLock`, P-14), not the TPM's dictionary-attack parameters, which Linux Hello never changes: the TPM keeps one counter for the whole machine, so the Agent stops a user's repeated failures before they reach it.

A relying-party pattern is either an exact domain (`bank.example`) or `*.` followed by a domain (`*.bank.example`), which matches every subdomain but not the domain itself. Domains are compared in lower case, without a trailing dot. Any other pattern, including `*` alone, a `*` anywhere else, or an empty label, makes the file unparseable.

## Built-in defaults

| Setting | Default |
| :-- | :-- |
| PIN | `min_length` 6, `max_length` 127, `digits` required, other classes allowed, `history` 0, no expiry, `lockout_attempts` 5, `lockout_minutes` 15 |
| Methods | `biometrics_allowed` true, `face_requires_ir` true, `require_hardware_tpm` true |
| Every context | `login`, `unlock`: pin, fingerprint, face; `sudo`: pin, fingerprint; `session`: pin, fingerprint, face and `reverify_after` 8h |
| Relying parties | provider `tpm`. Unmatched relying parties get `tpm`, `presence`, 1 factor, and no second credential. |

Face is a convenience factor, not a strong one. The face method is Howdy, the Linux face-recognition program that Linux Hello runs in its face helper, and Howdy has no liveness check: it does not test whether it sees a living person, so a good photograph or mask of the user can pass. With `face_requires_ir` on, which is the default, the face helper refuses a camera that offers no greyscale picture format, the kind an infrared (IR) camera gives, so an ordinary colour webcam is never used for face. Linux Hello cannot check more than that: it cannot see whether the camera's infrared light is on, so any camera that offers a greyscale format is taken to be infrared.

By default a photograph-class attack therefore remains possible in the contexts that list face: `login`, `unlock` and `session`. `sudo` does not list face by default, so it is not open to it until an administrator adds face to that context. An administrator who does not accept that risk removes face from a context's methods, and the PIN or a fingerprint is then needed there.

By default `session` has `reverify_after` 8h: 8 hours after the person last proved who they are, a passkey asks for the face, a finger or the PIN again. Without it, one login would unlock passkey use until logout, however long the machine is left. That is why the default sets it, and why it is the most restrictive setting a user layer can tighten, not loosen (*Layering*).

An unmatched relying party gets `provider = tpm`, so by default a passkey for it is created in the TPM and never as a software key. Until an administrator adds a class (or sets `provider`), a passkey for a relying party no class matches can only be created with the TPM, so a machine without an enrolled TPM key cannot create one.

An administrator can loosen each of these with one key in `/etc/linuxhello/policy.d/`.

## Restrictiveness

Merging uses "most restrictive" per key:

| Key | More restrictive is |
| :-- | :-- |
| `min_length`, `history`, `lockout_minutes`, `factors` | larger |
| `max_length`, `expiry_days`, `lockout_attempts`, `reverify_after` | smaller (an absent `expiry_days` or `reverify_after` is the least restrictive) |
| character classes | `required` and `disallowed` both beat `allowed`; `required` against `disallowed` is a **conflict** |
| `biometrics_allowed` | false |
| `face_requires_ir`, `require_hardware_tpm`, `require_second_credential` | true |
| `methods` | the intersection |
| `provider` | `tpm`, then `keepassxc`, then `any` |
| `prompt` | `reverify`, then `presence`, then `none` |
| `match` (same class name in several files) | the union |

## Layering

1. Merge all admin files (`/etc/linuxhello/policy.d/*.toml`, in name order) into one admin layer, most restrictive per key.
2. For each key outside `[rp_class.*]`: if the admin layer sets it, the admin value is effective and the key is **managed**. Otherwise the effective value is the most restrictive of the default and the user value (the user's layer, kept by the Agent in `/var/lib/linuxhello/users/<uid>/policy.toml` and set over D-Bus, [ADR-0018](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0018-user-policy-layer.md)). The user can tighten the defaults, never loosen them; only an admin can loosen a default.
3. The user's `[rp_class.*]` tables are kept apart from the admin's, also when they have the same name: a user's patterns never join an admin class. For a relying party, the admin's classes give a decision as under *Queries*; if a user class matches too, the answer is the stricter of the two, key by key. A user class therefore cannot lower a default (`prompt = "none"` stays `presence`) or an admin class, even with a more specific pattern.
4. Then apply the invariants below.

The Agent stores a user layer only if it parses with this schema, is at most 64 KiB, merges without contradiction with the defaults and the admin layers on disk at that moment, and leaves no context needing more methods than it allows (a context the admin layers already leave that way is not counted). So the stored file is loadable and cannot lock its user out by itself; a stored file that is later damaged, or contradicts a later admin layer, still fails closed (*Fail closed*). A user reads and sets only their own layer, and there is no home-directory file: nothing is read from `~/.config/linuxhello/`.

## Invariants after merging

- **PIN is always allowed.** `pin` is added to every context's `methods` (invariant 1: the PIN is the root).
- **Biometrics off means PIN only.** If `biometrics_allowed` is false, `fingerprint` and `face` are removed from every context.
- **Two factors need two methods.** A context with `factors` 2 and only `pin` left keeps `factors` 2 and is unsatisfiable until a biometric method is enrolled; the engine reports it, it does not lower the factor count.
- **A passkey that needs two factors is refused for now.** The number of methods for a passkey is the larger `factors` of `[context.session]` and of the relying-party class that matches the website. The Agent can take only one gesture for a request today: one touch of the fingerprint reader, or one PIN. If the policy asks for two, it therefore refuses the request before any window opens, and the website gets no passkey. An administrator who sets `factors = 2` for `bank.example` thus stops passkeys for that site until the Agent can take two gestures; the setting is never lowered to one (`a_passkey_that_needs_two_methods_is_refused_without_a_prompt_or_a_key_call`).
- **`require_second_credential` enforces nothing.** It is a reminder: when a passkey is made for a website it covers, the prompt window asks the person to make a second one on another device, such as a phone, so that a lost or reset computer does not lock them out. The passkey is made whether they do so or not. Linux Hello cannot check it, because a website does not say which other passkeys an account has ([ADR-0018](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0018-user-policy-layer.md), amendment of 2026-12-23; #684, #697; `a_new_passkey_for_a_website_that_needs_a_second_one_shows_the_reminder`).

## Fail closed

The engine enters the **PIN-only state** when any of these hold:

- a policy file exists but cannot be read, is not a regular file (a symbolic link included), is larger than 1 MiB, is not valid UTF-8, does not parse, or breaks the schema, or an existing admin policy directory cannot be enumerated;
- the admin directory, its parent or the user's file cannot be examined for any reason other than not existing;
- an admin file, the admin directory or its parent is not owned by root, or is writable by group or others;
- the merged result is contradictory (`max_length` < `min_length`, `required` against `disallowed`, or all four PIN character classes are `disallowed`).

In the PIN-only state every context allows only `pin`, biometrics are off, relying parties get at least provider `tpm` and prompt `reverify`, and the engine reports why. Which rules it keeps depends on which layer is at fault:

- **The admin directory is at fault** (it or its parent is unsafe or cannot be listed), **or the admin files contradict each other**: nothing in it can be trusted, so PIN rules are the built-in defaults, every context has `factors` 1, and there is no relying-party class.
- **One admin file is at fault** (unreadable, not a regular file, too large, not UTF-8, or it does not parse): the files that can still be read are kept, as for a fault of the user's layer below. A typo in one file therefore cannot lower the minimum length, the lockout or the `factors` that another file asks for (`a_fault_in_one_admin_file_keeps_the_rules_of_the_others`, review finding R-10).
- **Only the user's layer is at fault** (damaged, or contradictory with the other layers): the state is built on the admin layers and the defaults. It keeps their PIN rules, each context's `factors` and the admin's relying-party classes, so a user's file can never lower an admin rule. A context that then needs two factors is unsatisfiable, not lowered.

A missing file is not an error: it contributes nothing. Only "does not exist" counts as missing; a path that cannot be examined is a failure.

## Queries

| Query | Answer |
| :-- | :-- |
| `methods_for(context)` | methods, factors, `reverify_after` |
| `decision_for(rp_id)` | provider, prompt, factors, `require_second_credential`; from the most specific matching admin class (exact domain beats `*.`, longer suffix beats shorter); ties merge most restrictive; then made stricter by the most specific matching user class, if any |
| `pin_rules()` | the PIN settings |
| `effective()` | every effective value with its `managed` flag, the user's relying-party classes under `user.rp_class.<name>`, and the PIN-only reason if any |

## Open points

- The defaults and ranges above are proposals for the maintainer to confirm before implementation starts. The `sudo`, `session` and relying-party defaults were confirmed by the maintainer on 2026-11-10; the other defaults and the ranges are still proposals. Say that ending a session unlock when the screen locks is the unlock state's job (P-15), not a policy default.
