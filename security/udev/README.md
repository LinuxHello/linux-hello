# udev rules

Rules that decide who may open the device files Linux Hello creates. Install paths are in the header of each file.

| Rule | Does | Decided in |
| :-- | :-- | :-- |
| [`71-linuxhello-session-key.rules`](71-linuxhello-session-key.rules) | Gives the hidraw file of each virtual security key to the one user named in its `uniq` field (`linuxhello-uid-<uid>`): owner that user, group root, mode `0600`, no `uaccess` tag | [ADR-0025](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0025-virtual-key-per-user-session.md), property P-57 |

**Why the rule is needed.** Linux shows a security key to whoever is in front on the screen: the stock rule `70-uaccess.rules` tags the file `uaccess`, and logind then lets the user in front open it. When two people are signed in at once (fast user switching), the second could open the virtual key the first one unlocked. The kernel does not tell the uhid helper which program opened the file, so the protection has to be who may open it.

**Why the number is 71.** The rule must run after `70-uaccess.rules`, which adds the `uaccess` tag, so that it can remove it, and before `73-seat-late.rules`, which acts on the tag. A rule that ran earlier would have to clear `ID_SECURITY_TOKEN` instead, and that also removes the tags the snap packages of Firefox and Chromium need to open a security key. This rule keeps `ID_SECURITY_TOKEN`.

**What it refuses.** It matches only devices that `/dev/uhid` created, so a real USB key whose serial number reads `linuxhello-uid-…` keeps the stock treatment. A virtual key whose `uniq` starts with `linuxhello-uid-` but does not end in a number loses the `uaccess` tag and is closed to everyone but root.

**Tests.** `scripts/ci/session-key-rule.sh` creates virtual keys with a stand-in for the uhid helper and checks who can open them, including a second user in front on the seat. It runs in the `session-key-rule` CI job and passed in the test VMs on Ubuntu 24.04 and 26.04 on 2026-12-08. The helper that sets the `uniq` field (#531) and the Agent that creates the key only while its owner's session is in front and unlocked (#533) are not built yet.
