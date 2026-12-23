---
type: security
subject: Threat model of Linux Hello: assets, actors, trust boundaries, entry points and threats
artifact: threat-model
status: draft
owner: "@atterdag"
concepts: [threat-model, trust-boundaries, security-properties, stride]
tags: [security, threat-model]
sources: ["../../SECURITY.md", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/08-crosscutting-concepts.md#threats-to-design-against", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0003-destructive-reset.md", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0007-pam-dbus-method-state.md", "properties.md"]
date: 2026-12-23
---

# Threat model

What Linux Hello protects, from whom, across which boundaries, and which security property answers each threat. The properties and their tests are in [properties.md](properties.md); this note says why each one exists. It starts from the threat list in [Arc42 section 8](https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/08-crosscutting-concepts.md#threats-to-design-against) and the security model in [SECURITY.md](../../SECURITY.md).

**Status: draft, written before any authentication code exists.** It models the architecture as documented, not as built. Where the design has not decided something that a threat depends on, this note says so under [Open questions](#open-questions) instead of assuming an answer. Nothing here has been reviewed by anyone but the author.

## Assets

| Id | Asset | Why it matters | Where it lives |
| :-- | :-- | :-- | :-- |
| A1 | The per-user TPM root key and its PIN authorisation | Every device-bound passkey hangs off it ([ADR-0003](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0003-destructive-reset.md)) | TPM 2.0; used by the TPM provider and the Agent |
| A2 | Device-bound passkey private keys | Signing with one is logging in as the user | TPM, as children of A1 |
| A3 | Portable passkeys | Same, and they sync | A KeePassXC database that holds only passkeys, opened by the KeePassXC bridge under the PIN (the Agent can have the bridge make the file, and keeps its password sealed in the TPM; it does not sign with these passkeys yet) |
| A4 | The PIN | The root secret the user types | The user's head; briefly in the PAM module or a prompt |
| A5 | Biometric templates | Cannot be changed if stolen | Howdy and fprintd; Linux Hello never copies them |
| A6 | The unlock state of a session | Proof that this session may use A2 without asking again | Agent, backed by a TPM policy session |
| A7 | The routing policy (default, user and admin layers) | Decides which methods and providers each context may use | Files under `/etc/linuxhello/policy.d/` (root-owned) and `/var/lib/linuxhello/users/<uid>/policy.toml` (the Agent's state, written only by the Agent over D-Bus, [ADR-0018](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0018-user-policy-layer.md)) |
| A8 | The authentication decision at login, lock screen and `sudo` | A wrong "yes" is a bypass | PAM stack |
| A9 | Which method a person is using, and when | Tells an observer who is authenticating | Agent method-state signals |
| A10 | The audit log | The only evidence after an incident | journald |
| A11 | The source, the CI and the release files | A poisoned build is every other asset lost | GitHub, the release workflow |

## Actors

| Id | Actor | Capability assumed |
| :-- | :-- | :-- |
| U1 | The desktop user | Legitimate. Can also make mistakes: forgets the PIN, approves a prompt they did not read |
| U2 | The administrator | Legitimate. Writes the admin policy layer; authorises a trust-chain reset |
| M1 | Another local user | An unprivileged account on the same machine; can use the system bus, read world-readable files and run processes |
| M2 | A malicious process in the user's session | Same user id as U1, including a sandboxed or Electron app and a compromised browser; can use the session bus, read the user's files and send synthetic input to other windows of the session (spike 0120) |
| M3 | A malicious website or relying party | Controls a web page, its origin claims and the requests the browser forwards |
| M4 | A person with physical access | Holds the machine locked or powered off; may show a photograph, a mask or a fingerprint cast to a sensor |
| M5 | A supply-chain attacker | Publishes a malicious crate, action or release, or submits a pull request |
| M6 | A compromised upstream component | KeePassXC, Howdy, fprintd, libwebauthn or Plasma returns false answers |

**Out of scope**, as in [SECURITY.md](../../SECURITY.md#scope): an attacker with root or a kernel compromise on the running machine, unless Linux Hello claims to resist it; a biometric false match inside the documented error rate of the sensor or Howdy; a user's denial of service against their own session. Not addressed by the design today either, and therefore not claimed: tampering with the firmware or boot chain, and binding the root key to boot measurements (PCRs).

## Trust boundaries

```mermaid
flowchart LR
  subgraph untrusted["Untrusted: any app or site, same or other user"]
    app["Browser, native or Electron app (M2, M3)"]
    other["Another local user (M1)"]
  end

  subgraph session["User session"]
    ctap["Virtual CTAP authenticator (uhid)"]
    agent["Linux Hello Agent"]
    tpmp["TPM provider"]
    kpxcb["KeePassXC bridge"]
    ui["Plasma prompts"]
  end

  subgraph pamctx["PAM contexts: greeter, lock screen, sudo, console (system bus)"]
    pam["pam_linuxhello"]
  end

  subgraph helpers["Separate processes, upstream code (M6)"]
    howdy["Howdy"]
    fprintd["fprintd"]
    kpxc["KeePassXC"]
  end

  subgraph hw["Kernel and hardware"]
    tpm["TPM 2.0 (/dev/tpmrm0)"]
    cam["Camera and fingerprint reader"]
  end

  subgraph files["Policy files"]
    adminpol["Admin layer (root-owned)"]
    userpol["User layer"]
  end

  subgraph supply["Supply chain"]
    ci["Pull requests, CI, release"]
  end

  app -- "TB1 CTAP requests" --> ctap
  ctap -- "TB1 provider interface (pending ADR-0005)" --> tpmp
  ctap --> kpxcb
  app -. "TB2 D-Bus calls" .-> agent
  other -. "TB3 system bus" .-> agent
  pam -- "TB3 system bus" --> agent
  agent -- "TB4 TPM commands" --> tpm
  tpmp -- "TB4" --> tpm
  agent -- "TB5 match requests" --> howdy
  agent --> fprintd
  kpxcb -- "TB5 shared passkey database" --> kpxc
  howdy --> cam
  fprintd --> cam
  agent -- "TB6 parse" --> adminpol
  agent -- "TB6 parse" --> userpol
  agent --> ui
  ci -- "TB7 build and attest" --> agent
```

| Id | Boundary | What crosses it | What the far side must not assume |
| :-- | :-- | :-- | :-- |
| TB1 | Application or browser to the virtual CTAP authenticator ([ADR-0005](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md)), and the authenticator to a provider | CTAP requests with a relying party id and a hash of the client data | That the origin is honest: a CTAP device sees the relying party id and a hash, not a verified origin (open question 4, answered) |
| TB2 | A process in the session to the Agent's D-Bus API | Method calls: unlock state, PIN change, enrolment, reset | That the caller is who it says. Peer credentials are checked on every call |
| TB3 | A PAM context to the Agent over the **system bus** | Method state, session unlock | That the bus is private: any local user can reach the system bus. Spike [0007](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0007-pam-dbus-method-state.md) found the system bus is the only one reachable in every PAM context |
| TB4 | Agent or provider to the TPM | TPM commands, policy sessions, signatures | Nothing: the TPM is the one place that enforces the PIN and holds the keys |
| TB5 | Linux Hello to Howdy, fprintd and KeePassXC | Match requests and results; passkey assertions | That a helper's answer is true. A helper's "match" is a claim that must still satisfy a TPM policy. All three are GPL and sit across a process boundary ([licence boundary](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0002-licence-lgpl-3-or-later.md)) |
| TB6 | Policy files to the parser | TOML text | That the file is well formed, owned by root (admin layer) or written by the owner |
| TB7 | Contributors and dependencies to the release | Source, crates, actions | That a dependency is honest |

There is no network boundary inside Linux Hello: none of its processes needs the network. Remote parties reach it only through a browser and the virtual CTAP authenticator.

## Entry points

| Entry point | Container | Untrusted input | Boundary |
| :-- | :-- | :-- | :-- |
| Agent D-Bus API | Agent | Method arguments, caller identity | TB2, TB3 |
| Virtual CTAP authenticator and the provider interface behind it (not built yet; [ADR-0005](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md)) | TPM provider, KeePassXC bridge | CTAP/CBOR requests, origin, relying party id | TB1 |
| PAM entry points `pam_sm_authenticate`, `pam_sm_open_session` | pam_linuxhello | The PAM conversation, the user name | TB3, TB5 |
| Passkey database | KeePassXC bridge | A KDBX file that KeePassXC, or anything running as the person, can change | TB5 |
| Howdy and fprintd results | Agent (method orchestrator, [ADR-0023](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0023-pam-module-and-login-failure.md)) | Match verdicts, error codes | TB5 |
| Policy files | Agent | TOML | TB6 |
| `linuxhello-ctl` | CLI | Arguments, the invoking user | TB2 |
| Plasma prompts | Plasma integration | Method state from the Agent; the user's PIN, typed | TB2 |
| Pull requests, workflows, dependencies | CI and release | Code and configuration | TB7 |

## Threats

The columns *Actor*, *Entry point* and *Asset* use the ids above. *Answered by* names the properties in [properties.md](properties.md); a property marked **implemented** there has a passing test today, the rest are placeholders.

| Id | Threat | Actor | Entry point | Asset | Answered by |
| :-- | :-- | :-- | :-- | :-- | :-- |
| T1 | **Caller impersonation.** An app on D-Bus claims to be a browser, or asserts another site's origin. Linux Hello cannot tell a browser from a program of the same user that poses as one: such a program can name any website to the virtual security key, as it could to a USB key. What stands in its way is the person's gesture and the website's name in the prompt, not a check of the origin | M2, M3 | Agent API, provider interface | A2, A3 | P-01, P-02 |
| T2 | **Confused deputy.** A request for one relying party is answered with another's credential | M2, M3 | Provider interface | A2, A3 | P-03 |
| T3 | **Unlock bypass.** A biometric match is accepted without a TPM policy being satisfied, or unlock is a flag in a daemon | M2, M4, M6 | PAM, Agent API | A1, A2, A6 | P-06, P-07 |
| T4 | **Key exfiltration.** Private key material leaves the TPM or the KeePassXC bridge, or lands in the Secret Service, a log or an error | M2, M6 | Provider interface, logs | A2, A3 | P-08, P-09, P-10, P-13 |
| T5 | **Silent use.** A passkey signs without the user knowing. A click-only prompt does not stop M2: synthetic input presses it. Presence is a sensor match or a PIN checked by the TPM, and the prompt is confined (not dumpable, own AppArmor profile); a PIN typed under X11 can be observed by an X client of the same user ([ADR-0020](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0020-presence-and-verification.md), [spike 0120](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0120-resident-keys-presence-and-uv.md)) | M2, M3 | Provider interface | A2 | P-11 |
| T6 | **PIN guessing.** Online guessing through the Agent or PAM, or a PIN compared in software instead of by the TPM | M1, M2, M4 | PAM, Agent API | A1, A4 | P-12, P-14 |
| T7 | **Lockout of another user.** One user's failed PIN attempts exhaust a shared TPM lockout counter and block everyone (see [Open questions](#open-questions)) | M1 | Agent API, PAM | A1, A8 | P-14 |
| T8 | **Biometric spoofing.** A photograph, mask or cast passes a sensor | M4 | Howdy, fprintd | A5, A6 | P-06 limits the damage: a match releases a key only between PIN entry and the next lock, logout or reboot. Resisting the spoof itself is Howdy's and fprintd's job (out of scope above, except a bypass of IR anti-spoofing) |
| T9 | **Policy weakening.** A user loosens an admin setting; a malformed, unreadable or other-user-writable file is accepted | M1, M2 | Policy files | A7 | **Implemented**: the policy table in [README](README.md#routing-policy) |
| T10 | **Method-state disclosure.** Method state broadcast on the system bus tells every local user who is authenticating and how. A process of the same user (M2) can still read, change or close that user's own prompts, so the lock screen's indicator can be wrong or missing; it is not a security signal and no decision depends on it ([ADR-0014](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0014-agent-bus.md), amendment 2026-11-16) | M1 | System bus | A9 | P-04, P-05 |
| T11 | **PAM fails open.** The Agent is down or answers with an error, and the module reports success; or success is reported for another user | M1, M2 | PAM entry points | A8 | P-20, P-21 |
| T12 | **Stale unlock.** An unlock outlives its timeout or the screen lock | M4 | Agent | A6 | P-15 |
| T13 | **Reset abuse.** The account password unlocks keys, or a reset runs without authentication | M1, M2, M4 | Agent API, `linuxhello-ctl` | A1, A2 | P-17, P-18, P-19 |
| T14 | **PIN change loses keys.** Changing the PIN re-creates the root key, or leaves the old PIN working | U1 | Agent API | A1, A2 | P-16 |
| T15 | **Parser exploit.** A malformed CTAP/CBOR request, passkey database, D-Bus message or policy file | M2, M3, M6 | Every parser | All | P-22, P-23; the policy parser is **implemented** (fuzz target `policy_parse`); no `unsafe` outside three audited modules (the PAM entry points, the Agent Link's cxx-qt bridge and the face helper's camera query) is **implemented** |
| T16 | **Process snooping.** Another process reads the Agent's or a provider's memory, or opens the TPM | M2 | The kernel's process interfaces | A1, A2, A4 | P-25 |
| T17 | **Exfiltration over the network.** A compromised daemon sends material out | M2, M6 | Sockets | All | P-26 |
| T18 | **Unconfined daemon.** A daemon runs without its AppArmor profile | M2 | Start-up | All | P-24 |
| T19 | **No evidence.** An unlock, signature, PIN change or reset leaves no record, or the record holds a secret | All | journald | A10 | P-27, P-13 |
| T20 | **Supply chain.** A malicious crate, workflow or release file | M5 | CI, release | A11 | **Implemented**: the quality gate, `cargo-deny`, `cargo-audit` and release provenance ([README](README.md#properties)) |
| T21 | **A helper lies.** Howdy, fprintd or KeePassXC returns a false match or assertion | M6 | Match results, passkey database | A3, A6 | P-06, P-07 limit it to the window between PIN entry and the next lock, logout or reboot; inside that window a false match from fprintd or Howdy is acted on ([ADR-0029](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0029-biometric-unlock-tpm-policy.md)) |
| T22 | **TPM bus interposer.** A device clipped onto the wires between the processor and a discrete TPM chip records the traffic, or answers in the TPM's place, to learn the value derived from the PIN. Recording alone learns nothing: every value travels in an encrypted session. An active interposer could answer the command that makes the storage primary with a key of its own and open a session salted to it; checks and changes of a PIN are therefore salted to the user's root key, whose public half comes from the record on disk and not from the TPM's answer. Enrolment, made once and before any record exists, still trusts the TPM's answer (review finding R-25, #367) | M4 | The TPM interface | A1, A4 | P-33 |
| T23 | **A helper is taken over.** A crafted camera picture, or a flaw in Howdy's Python libraries, makes Howdy run code of the attacker's before anyone has signed in. Howdy therefore runs in a service of its own, the face helper (`linuxhello-face@.service`, started per check from a socket only the Agent's group may use), with the camera and no capability, network, bus, or access to the Agent's state and sockets, and the Agent starts no program at all. The service that checks a face at sign-in may not write Howdy's face models either: recording and deleting a model run in a second service (`linuxhello-face-enrol@.service`, from a second socket) that alone may write them, so code reached through a picture at sign-in cannot add the attacker's face to anyone's model (#315). The face check runs as an account of its own, `linuxhello-face`, not root: its group may read Howdy's face models and nothing else of root's, so ordinary file permissions stop such code from reading root-only files such as `/etc/shadow` or writing any file root owns, even where the profile had a gap. It can still read every user's face model, as root could, because it learns whose face to check only after it starts (#525). Before, as the Agent's child, it could have replaced a user's PIN record and signed in as that user ([ADR-0023](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0023-pam-module-and-login-failure.md), amendments of 2026-12-01, 2026-12-02 and 2026-12-07; review finding R-08, #272, #315) | M4, M6 | The camera, Howdy | A1, A4, A6 | Tested in the `confinement` job with a stand-in for Howdy: `howdy_runs_in_the_face_unit_under_the_helpers_profile`, `howdy_cannot_reach_the_agents_state_its_sockets_the_bus_or_the_network`, `the_face_check_cannot_write_a_face_model`, `the_face_check_cannot_read_a_root_only_file`, `a_recording_runs_in_the_recording_unit_and_writes_the_users_model`, `the_check_socket_refuses_to_record`; in the unit tests `a_verb_of_the_other_role_is_refused`, `the_check_profile_writes_no_face_model`, `the_face_check_runs_as_its_own_account`, `the_face_models_are_readable_by_the_face_checks_group_and_written_by_root_only`, `the_model_permission_fix_does_not_follow_symlinks`; with the real Howdy in `face-real.sh` (the maintainer's VM run), `the_real_howdy_runs_as_the_face_checks_own_account`. Not yet tested: a real camera (#273) |
| T24 | **Another user on the same computer uses the virtual security key.** With fast user switching, Alice's session stays alive while Bob is in front on the seat. With the stock udev rules a security-key file is given to whoever is in front, so Bob could open the virtual key Alice unlocked and sign in to her accounts, with only a prompt in the way that might even appear in Alice's session. The kernel does not tell the uhid helper which program opened the file, so the answer is who may open it and when it exists: a udev rule gives each virtual key's file to the one user named in its `uniq` field, and the Agent creates the key only while that user's session is in front and unlocked ([ADR-0025](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0025-virtual-key-per-user-session.md), spike 0138) | M1 | The virtual key's hidraw file | A2, A6 | P-57. The rule is tested with a stand-in for the uhid helper (#532); the Agent's decision of who holds a key is tested against a fake logind (#533) and is turned on in #567; the helper (#531) is merged |
| T25 | **Portable passkeys are copied for good.** A portable passkey is one the person can copy to another computer, so its private key is in a file and not in the TPM. The TPM keeps the file's password and gives it to the Agent for one request. An attacker who has taken over the Agent can therefore read the password during an open unlock window, the time between typing the PIN and the next lock, logout or restart. Together with a copy of the file, that gives them every portable passkey for good. With a passkey in the TPM the same attacker can only use it while they are there. Someone who takes over the KeePassXC bridge while it signs gets the same. This is the price of passkeys that can be copied, accepted in [ADR-0035](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0035-portable-passkeys-in-a-separate-database.md) | M2, M6 | The Agent, the KeePassXC bridge, the passkey file | A3 | Limited, not prevented: the password comes back only with the PIN or in the window (P-83), the bridge runs for one request, confined, and gives out neither a key nor the password (P-10, P-84, P-85), and the file never holds anything but passkeys (P-79) |

## Open questions

These are things a threat above depends on and the design has not settled. Each blocks the property named, not the whole list.

1. **How does a biometric match satisfy a TPM policy?** *Answered* by [ADR-0029](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0029-biometric-unlock-tpm-policy.md), accepted on 2026-12-06 before a run on a hardware TPM. The root key keeps the PIN as its password and gets a second branch: a match opens it only while the user's unlock index in the TPM holds 1, which only proof of the PIN can write, and only with a fresh signature by the Agent's own TPM key. Lock, logout and suspend make the Agent write 0, and a reboot empties the index. The TPM does not stop a compromised Agent, fprintd or Howdy from approving uses while the window is open, nor a lock the Agent misses. The run on a hardware TPM must pass before the code is released; if it fails, a match unlocks the screen only (option C). P-06, P-07 and P-15 state the answer.
2. **Is the TPM's dictionary-attack lockout shared across users?** *Answered.* Yes in effect: the TPM has one `TPM2_PT_LOCKOUT_COUNTER` for the whole machine, and a wrong PIN raised it in [spike 0094](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0094-virtual-ctap-end-to-end.md) (the software TPM locks after three). The Agent therefore keeps its own per-user counter and refuses a locked user before the attempt reaches the TPM (`PinLock`, P-14; `lockout_attempts` and `lockout_minutes` configure that counter). The text below is the question as first written.
   > My understanding of the TPM 2.0 design is that the lockout counter is global to the TPM, so many failed authorisations by one user could lock out all. I have not checked this against the specification or the TPM in use, so it is an assumption. If it holds, the Agent must stop a user's repeated failures before they reach the TPM (the policy already has `lockout_attempts` and `lockout_minutes`). Blocks P-14.
3. **Which bus does the Agent serve the PAM module on, and under what bus policy?** *Answered* by [ADR-0014](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0014-agent-bus.md): the system bus, with a bus policy that lets any user call the interface and only the Agent's user own the name and send its signals. P-04 and P-05 are tested at the store layer and on a private bus.
4. **How is the origin of a browser request verified?** *Answered on 2026-12-22 ([#628](https://github.com/LinuxHello/linux-hello/issues/628)): by the browser, not by Linux Hello.* Browsers reach Linux Hello as a security key ([ADR-0005](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md)). A security key gets the website's id and a hash, never an origin, so there is nothing to compare. P-01 states what is enforced instead: who may ask the Agent for a passkey. A program of the user that poses as a browser can name any website; threat T1 says what limits it.
5. **Is the root key bound to boot measurements?** Not in the design. A stolen powered-off machine with a modified boot chain is not modelled.

## Review

This model is a draft by the lead agent. The maintainer owns it ([GOVERNANCE.md](../../GOVERNANCE.md)); the threats and the out-of-scope list need his review, and an outside reviewer should see it before anyone relies on Linux Hello ([Arc42 section 8, control 6](https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/08-crosscutting-concepts.md#controls)).

See [index](README.md).
