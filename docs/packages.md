---
type: guide
subject: How to build Linux Hello's Debian packages on your own machine, install them, turn Linux Hello on and remove it again
artifact: guide
status: draft
owner: "@atterdag"
concepts: [package, apt, install, pam, passkey]
tags: [guide, packaging]
sources: ["../packaging/deb/build-debs.sh", "../packaging/deb/linuxhello-pam", "prototype.md"]
date: 2026-12-24
---

# Building and installing the packages

This guide is for someone who wants to try Linux Hello on Ubuntu 24.04 or 26.04 and to install, upgrade and remove it with `apt`, Ubuntu's package tool. After reading it you can build the packages, turn Linux Hello on for `sudo`, the lock screen or the text console, and take it off again. [Trying the first prototype](prototype.md) says what Linux Hello can do today, what it cannot do yet, and what to do when something goes wrong; read its warnings first.

**There is nothing to download.** Linux Hello has no releases. You build the packages from the source, for your own machine. They are not signed, and their names can still change until the first release.

| Package | What it holds |
| :-- | :-- |
| `linuxhello` | The services in the background and the command `linuxhello-ctl` |
| `libpam-linuxhello` | The part that `sudo`, the lock screen and the text console ask, and the command `linuxhello-pam` that turns it on |
| `linuxhello-passkeys` | The virtual security key that browsers see, and the window that asks you to confirm a passkey |

The Linux Hello login screen and its page in System Settings are not in a package yet; the [prototype installer](prototype.md) has both.

## Before you start

- You need a TPM 2.0 (the chip that keeps your keys): `ls /dev/tpmrm0` must show it.
- If you installed the prototype with `scripts/prototype/install.sh`, remove it first with `scripts/prototype/uninstall.sh`. Your PIN and your passkeys stay, as long as you do not add `--purge`.
- Install the build tools and Rust as [the prototype guide](prototype.md#before-you-install) says, and `jq` and `dpkg-dev`.

## Build and install

```sh
make debs
sudo apt install ./dist/deb/*.deb
```

Build on the Ubuntu release you install on. Installing starts the services and changes nothing about how you sign in.

## Turn it on

```sh
linuxhello-ctl pin set
sudo linuxhello-pam enable sudo
```

Keep a second terminal open with `sudo -s` while you try `sudo -k; sudo true` in the first. Your account password keeps working: press Enter at the PIN. Then add `unlock` for the Plasma lock screen or `login` for the text console the same way. `linuxhello-pam status` shows what is on, and `sudo linuxhello-pam disable sudo` turns it off.

Passkeys work as soon as a PIN is set: [Try a passkey](prototype.md#try-a-passkey).

## Upgrade and remove

Build again after `git pull` and install the new files; your PIN and passkeys stay.

```sh
sudo apt remove linuxhello
```

This removes all three packages and takes Linux Hello out of every sign-in file first. Your PIN record and your passkeys stay on the disk, so that installing again brings them back. `sudo apt purge linuxhello linuxhello-passkeys libpam-linuxhello` **deletes them for good**. A KeePassXC file with portable passkeys is yours and stays.

See [index](index.md).
