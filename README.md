<p align="center">
  <img src="docs/assets/linuxhello-logo.svg" alt="Linux Hello logo" width="240">
</p>

# Linux Hello

[![Quality gate status](https://sonarcloud.io/api/project_badges/measure?project=LinuxHello_linux-hello&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=LinuxHello_linux-hello)
[![AI Code Assurance](https://sonarcloud.io/api/project_badges/ai_code_assurance?project=LinuxHello_linux-hello)](https://sonarcloud.io/summary/new_code?id=LinuxHello_linux-hello)

PIN-rooted, biometric-unlocked passkeys and secrets for the Linux desktop: a Windows Hello equivalent built as an integration layer on a virtual CTAP authenticator (a `uhid` device that browsers see as a security key), fprintd, Howdy, KeePassXC and TPM 2.0 ([ADR-0005](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md)).

Homepage: [linuxhello.github.io](https://linuxhello.github.io/).

**Status:** pre-alpha. There are no releases and no external audit, so do not use it to protect real accounts. It is no longer only a design: a prototype signs you in at the login screen, the lock screen and `sudo` with a PIN, a fingerprint or your face, and makes and uses passkeys. All of it has been tested in virtual machines with a software TPM. Its passkeys work there in Firefox and Chromium. It has not been tried with a hardware TPM.

- **Built and tested:**
  - the Agent, the system service at the centre: the state API on the system bus ([ADR-0014](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0014-agent-bus.md)) with its bus policy, systemd unit and AppArmor profile, checked on a real bus under an enforcing profile on Ubuntu 24.04 and 26.04; the routing policy engine and each user's policy layer ([ADR-0018](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0018-user-policy-layer.md)); the PIN, stretched with Argon2id and checked by the TPM, with a lockout per user ([ADR-0021](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0021-pin-transport.md)); the fingerprint method through fprintd and the face method through Howdy, which runs in a service of its own under the account `linuxhello-face`, with the camera and nothing of the Agent's; the status interface ([ADR-0024](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0024-agent-status-interface.md)); audit records; and the reset after a forgotten PIN ([ADR-0027](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0027-settings-page-calls.md));
  - the TPM provider, the one program that talks to the TPM: it makes a user's root key, checks a PIN against it, changes the PIN in place, and makes and uses passkeys. It also keeps the unlock window of [ADR-0029](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0029-biometric-unlock-tpm-policy.md): the TPM itself records that the PIN was entered since the machine started and the session has not locked since; the Agent opens the window with a PIN and closes it on lock, logout and suspend. While it is open, a fingerprint can approve a passkey instead of the PIN. It is tested on a software TPM; a hardware TPM is not tested yet;
  - the PAM module, which asks the Agent in `sudo`, at the login screen, at the lock screen and when a session is unlocked, and leaves the account password in charge when Linux Hello is not there ([ADR-0023](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0023-pam-module-and-login-failure.md)), and `linuxhello-ctl`, which sets and changes the PIN and shows the state;
  - the Plasma parts: the Agent Link, the Auth Prompt and Linux Hello's own login screen for greetd, tested in a desktop test VM, Linux Hello's page in Plasma's System Settings, which shows the state and sets the PIN, fingers, face and where each method works, and a setup wizard that leads a person through their first PIN, a finger and their face.
  - passkeys: the virtual security key that browsers see, made by a small helper that holds no keys and decides nothing ([ADR-0033](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0033-ctap2-requests-reach-the-agent.md)); the window in which you confirm each request; passkeys kept in the TPM, and portable ones in a [KeePassXC file](docs/passkey-file.md). In a virtual machine Firefox and Chromium, as Ubuntu ships them, make passkeys and sign in with them on Ubuntu 24.04 and 26.04; the website there was a small one made for the test.
- **Try it:** [docs/prototype.md](docs/prototype.md) says how to install the prototype, try it and remove it. [docs/packages.md](docs/packages.md) says how to build Debian packages for your own machine and install them with `apt`; nothing is published yet.
- **Not built yet:** Linux Hello's own prompt on the Plasma lock screen, which needs a change in KDE (until then the lock screen shows Linux Hello's question as text).
- **Reviewed, not audited:** an AI-assisted review of the architecture and the code on 22 November 2026 found one high, twelve medium and nineteen low findings. Most of the fixes are merged, and [the status of each finding](https://linuxhello.github.io/security-review.html#fixes) is public. It is not an independent audit; none has been done.
- **Next:** runs on a hardware TPM, and passkeys on real websites. The [spikes](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/README.md) of Milestone 0 are mostly answered; the open ones are listed in the backlog.

## What it is

- One session credential broker: unlock once with face, fingerprint or PIN, and passkeys work in browsers, native apps and Electron apps.
- PIN as the root of trust (TPM2 authorisation on a per-user root key), biometrics as a shortcut, account password as a destructive reset.
- Per relying party custody: device-bound (TPM) or portable (KeePassXC), set by policy.
- KDE Plasma first: one prompt that shows which method is active, the same on the login manager, lock screen and in-session.

### Websites see Linux Hello as a security key

A website that offers passkeys can ask for one of two kinds of authenticator, the thing that keeps the key and signs with it:

- a **security key**, a separate device such as a USB key, which the website calls a *roaming* authenticator;
- a **built-in authenticator**, part of the computer itself, such as Windows Hello or Touch ID, which the website calls a *platform* authenticator.

Linux Hello appears to websites as a security key, even though it lives inside your computer. This is a decision, not a fault: it lets passkeys work in the browsers people install today, unchanged, with nothing to add to them ([ADR-0005, amendment of 2026-12-08](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0005-provider-path.md)).

What it means for you: a website that accepts either kind, as the test websites tried so far do, works with Linux Hello. How many real websites accept only a built-in authenticator is not known. A website that asks only for a built-in authenticator will not use Linux Hello. It may not offer you a passkey at all, or the browser may say that your device cannot be used with this site. Use your password or another sign-in method there.

Linux Hello's passkeys have not been tried with a browser yet (see *Status* above). Tests of an earlier prototype in Chrome, Chromium and Firefox showed this behaviour ([spike 0118](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0118-real-sites-and-installed-browsers.md)).

## Layout

| Path | Container |
| :-- | :-- |
| `crates/linuxhello-dbus` | Shared D-Bus interface names and types |
| `crates/linuxhello-agent` | Agent: unlock state, auth state, routing policy, PIN, enrolment, reset |
| `crates/pam-linuxhello` | PAM module: parallel face, fingerprint and PIN |
| `crates/linuxhello-face-helper` | Face helper: runs Howdy for the Agent in a service of its own, with the camera and nothing of the Agent's |
| `crates/linuxhello-ctap` | Virtual CTAP authenticator: the helper that creates each user's virtual security key through `uhid` and passes a browser's requests to the Agent |
| `crates/linuxhello-tpm-provider` | Device-bound passkeys: TPM keys behind the virtual CTAP authenticator |
| `crates/linuxhello-kpxc-bridge` | Portable passkeys from KeePassXC, behind the virtual CTAP authenticator |
| `crates/linuxhello-ctl` | CLI |
| `plasma/` | Prompts, greeter integration, enrolment, settings |
| `security/` | Bus policies, systemd units, AppArmor profiles, polkit rules and udev rules; Tetragon policies and alert rules later |
| `policy/` | Policy schema and examples |
| `docs/` | Obsidian vault (open `docs/` as a vault); renders on GitHub. Start at [docs/index.md](docs/index.md) |
| `architecture/` | Submodule: [`LinuxHello/linux-hello-architecture`](https://github.com/LinuxHello/linux-hello-architecture), the Arc42 sections, the C4 model (`workspace.dsl`), the architecture decision records and the Milestone 0 spikes |
| `docs/security/`, `docs/architecture/policy-semantics.md` | Threat model and security properties; policy semantics |

## Build

### Prerequisites

On Ubuntu or Kubuntu 24.04 and later, install a C toolchain and rustup from the distribution, then the stable Rust toolchain:

```sh
sudo apt install curl build-essential rustup   # system packages: C compiler and linker, rustup
rustup default stable                          # a default toolchain for cargo tools outside this repository
```

Inside the repository, `rust-toolchain.toml` pins the Rust version and components; rustup installs them on the first `cargo` command. The minimum supported Rust version is in `Cargo.toml` (`rust-version`). For the supply-chain checks that CI runs, install the two cargo tools once:

```sh
cargo install --locked cargo-deny cargo-audit   # into ~/.cargo/bin
```

### Build and test

Clone with the architecture submodule, which the `docs` gate checks the code against:

```sh
git clone --recurse-submodules https://github.com/LinuxHello/linux-hello.git
```

In an existing clone, run `git submodule update --init`.

```sh
cargo build --workspace
cargo test --workspace
```

Before opening a pull request, run every gate CI runs; the list is in [AGENTS.md](AGENTS.md#gates).

## Licence

LGPL-3.0-or-later. See [COPYING.LESSER](COPYING.LESSER) and [COPYING](COPYING).

## Contributing and security

To find something to work on, run `make next` or read [the backlog](docs/project/backlog.md). See [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md). Report vulnerabilities privately, never in a public issue.
