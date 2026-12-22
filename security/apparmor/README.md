# AppArmor profiles

One profile per daemon and for linuxhello-ctl, shipped in enforce mode. Units refuse to start unconfined. CI fails on any DENIED line.

## Profiles

| Profile | Confines | Grants |
| :-- | :-- | :-- |
| [`linuxhello-agent`](linuxhello-agent) | the Agent ([ADR-0014](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0014-agent-bus.md)) | the system bus over a unix socket and its name, `/dev/tpmrm0`, `/var/lib/linuxhello`, the admin policy read-only; no network, no capability, no ptrace, no home directories |
| [`linuxhello-ctap`](linuxhello-ctap) | the uhid helper, which creates each user's virtual security key ([ADR-0030](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0030-uhid-helper-names-and-agent-link.md), [spike 0121](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0121-uhid-helper-privilege.md)) | `/dev/uhid`, the system bus for its own name `io.github.LinuxHello.Ctap1` (#555) and `/etc/passwd`; no other network, no capability, no ptrace, no TPM, no home directories |
| [`linuxhello-prompt`](linuxhello-prompt) | the passkey prompt, the window in which a person confirms that a website may use a passkey, a key that signs in instead of a password ([ADR-0020](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0020-presence-and-verification.md), [ADR-0034](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0034-prompt-ui-program.md)) | the person's compositor (the program that draws the desktop), four calls on the Agent, the Agent's PIN socket, and Qt's and the system's own files to read; no session bus, no other network, no capability, no ptrace, no device, no home directories, no program to start |

The Agent's systemd unit, sysusers entry and bus policy are in [`../systemd/`](../systemd/) and [`../dbus/`](../dbus/). Install paths are in the header of each file. The tests are `crates/linuxhello-agent/tests/profiles.rs` (what the files grant and refuse, and the real parsers) and `bus_policy.rs` (the bus policy on a real private bus). The profile was loaded in enforce mode and the unit started in the test VM (Ubuntu 24.04, kernel 6.8) on 2026-11-08, which found that it needs `flags=(attach_disconnected)`: under systemd's mount namespace AppArmor sees the bus socket path without its leading slash and denied the connect. Repeat that run after every change to the profile, the unit or the bus policy.

The uhid helper's unit is [`../systemd/linuxhello-ctap.service`](../systemd/linuxhello-ctap.service) and its account is in [`../systemd/linuxhello.sysusers`](../systemd/linuxhello.sysusers). The unit refuses to start the helper unless the profile is loaded in enforce mode. The tests are `crates/linuxhello-ctap/tests/profiles.rs` (what the files grant and refuse, and the real parsers). Not yet run in the test VM: that needs the program (#543) and the udev rule that lets its account open `/dev/uhid` (#550).

The prompt's unit is [`../systemd/linuxhello-prompt@.service`](../systemd/linuxhello-prompt@.service). The tests are `crates/linuxhello-agent/tests/prompt_unit.rs`. On 2026-12-22 the real window ran under this profile in enforce mode in the desktop test VM (Ubuntu 26.04, Plasma), with a stand-in for the Agent: nothing it asked for was denied, and a program of the same person could not read its memory, trace it or load a library into it. It has not run on Ubuntu 24.04.

A rule that names another Linux Hello program by its label must also name the stack `<profile>//&unconfined`. Ubuntu 26.04 starts every unit under such a stack, and a rule for the profile alone does not match it (#663).
