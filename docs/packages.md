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
| `linuxhello-greeter` | Linux Hello's own login screen, and the command `linuxhello-greetd` that turns it on |
| `linuxhello-settings` | Linux Hello's page in KDE's System Settings. Ubuntu 26.04 only: it needs Plasma 6 |
| `linuxhello-setup` | A setup wizard: it opens once by itself at your next login, if you have no PIN, and leads you through the PIN, a finger and your face |
| `linuxhello-qml` | A part that the four above share. It is installed with them |

## Before you start

- You need a TPM 2.0 (the chip that keeps your keys): `ls /dev/tpmrm0` must show it.
- If you installed the prototype with `scripts/prototype/install.sh`, remove it first with `scripts/prototype/uninstall.sh`. Your PIN and your passkeys stay, as long as you do not add `--purge`.
- Install the build tools and Rust as [the prototype guide](prototype.md#before-you-install) says, and `jq`, `dpkg-dev`, `qt6-base-dev`, `qt6-base-dev-tools` and `qt6-declarative-dev`. On Ubuntu 26.04 also install `libkf6kcmutils-dev` and `libkf6coreaddons-dev`, for the page in System Settings.

## Build and install

```sh
make debs
sudo apt install ./dist/deb/*.deb
```

Build on the Ubuntu release you install on. Installing starts the services and changes nothing about how you sign in.

## Turn it on

Set a PIN first. Open **Set up Linux Hello** from the application menu, or run `linuxhello-ctl pin set`. Then turn Linux Hello on for `sudo`:

```sh
sudo linuxhello-pam enable sudo
```

Keep a second terminal open with `sudo -s` while you try `sudo -k; sudo true` in the first. Your account password keeps working: press Enter at the PIN. Then add `unlock` for the Plasma lock screen or `login` for the text console the same way. `linuxhello-pam status` shows what is on, and `sudo linuxhello-pam disable sudo` turns it off.

Passkeys work as soon as a PIN is set: [Try a passkey](prototype.md#try-a-passkey). The page is in System Settings under *System*, *Linux Hello*.

## Use the login screen

The login screen runs under greetd, a small login service that is installed with it. Two commands put it in the place of the login screen you have today, such as SDDM on Kubuntu:

```sh
sudo linuxhello-pam enable login
sudo linuxhello-greetd switch
```

Nothing changes until you restart the computer.

**Know another way in before you restart.** If the login screen does not work, press Ctrl+Alt+F3 for a text console and type your user name. It asks for your PIN; press Enter without one, and it asks for your account password. From there, or whenever you want your old login screen back:

```sh
sudo linuxhello-greetd disable
```

and restart. Removing the package `linuxhello-greeter` does the same. `linuxhello-greetd status` says which program shows the login screen.

While the packages are installed you may see `Failed to preset unit` from greetd. It means that your login screen stays as it is, which is what you want at that point.

## Upgrade and remove

Build again after `git pull` and install the new files; your PIN and passkeys stay.

```sh
sudo apt remove linuxhello
```

This removes all the packages and takes Linux Hello out of every sign-in file first. Your PIN record and your passkeys stay on the disk, so that installing again brings them back. `sudo apt purge 'linuxhello*' libpam-linuxhello` **deletes them for good**. A KeePassXC file with portable passkeys is yours and stays.

See [index](index.md).
