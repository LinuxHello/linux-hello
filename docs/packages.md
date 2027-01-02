---
type: guide
subject: How to build Eggkeep's Debian packages on your own machine, install them, turn Eggkeep on and remove it again
artifact: guide
status: draft
owner: "@atterdag"
concepts: [package, apt, install, pam, passkey]
tags: [guide, packaging]
sources: ["../packaging/deb/build-debs.sh", "../packaging/deb/build-apt-repo.sh", "../packaging/deb/build-keyring-deb.sh", "../packaging/install.sh", "../packaging/deb/eggkeep-pam", "../packaging/deb/eggkeep-chrome", "prototype.md", "https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/policy/resources/templates/policy_definitions/PasswordManager/PasswordManagerPasskeysEnabled.yaml"]
date: 2026-12-26
---

# Building and installing the packages

This guide is for someone who wants to try Eggkeep on Ubuntu 24.04 or 26.04 and to install, upgrade and remove it with `apt`, Ubuntu's package tool. After reading it you can build the packages, turn Eggkeep on for `sudo`, the lock screen, the login screen or the text console, and take it off again. [Trying the first prototype](prototype.md) says what Eggkeep can do today, what it cannot do yet, and what to do when something goes wrong; read its warnings first.

**To try a release** you do not have to build anything: [Trying an alpha of Eggkeep](testers.md) is the guide for that, and the [releases page](https://github.com/Eggkeep/eggkeep/releases) shows what is out. This guide builds the packages from the source, for your own machine and for a version that is newer than the last release. They are not signed.

**What is planned.** Later `apt` is to fetch the packages from a package repository, a folder on a website that also holds a list of the packages. The list is signed with a key, a number only the maintainer has, so that `apt` refuses a package that somebody changed on the way. This is decided, and there is no such address yet. The parts exist and are tested, but nothing is published. `packaging/deb/build-apt-repo.sh` makes the folder. `packaging/deb/build-keyring-deb.sh` makes a small package, `eggkeep-archive-keyring`, that tells a computer the address of the folder and which key to accept for it. Their test uses keys made for the test: `apt` downloads a package from such a folder, and refuses the folder after something in it was changed or when another key signed it. A third script, `packaging/install.sh`, is for one line that people can copy from the project's site: it checks that the computer is supported, asks, and then does with `apt` what the other two prepare. Its test uses stand-ins for `apt` and `sudo`, so it has not installed anything yet. The real key, the address and the publishing are still to come ([issue 781](https://github.com/Eggkeep/eggkeep/issues/781)). You do not need the scripts to try Eggkeep.

| Package | What it holds |
| :-- | :-- |
| `eggkeep-desktop` | Everything below, **turned on** for `sudo`, the lock screen and SDDM, the login screen of Kubuntu. It offers Eggkeep's own login screen and works without it |
| `eggkeep` | The services in the background and the command `eggkeep-ctl` |
| `libpam-eggkeep` | The part that `sudo`, the lock screen, SDDM and the text console ask, and the command `eggkeep-pam` that turns it on |
| `eggkeep-passkeys` | The virtual security key that browsers see, the window that asks you to confirm a passkey, and the command `eggkeep-chrome`, [for people who use Google Chrome](#if-you-use-google-chrome) |
| `eggkeep-greeter` | Eggkeep's own login screen, and the command `eggkeep-greetd` that turns it on |
| `eggkeep-settings` | Eggkeep's pages in KDE's System Settings. Ubuntu 26.04 only: it needs Plasma 6 |
| `eggkeep-setup` | A setup wizard: it opens once by itself at your next login, if you have no PIN, and leads you through the PIN, a finger and your face |
| `eggkeep-qml` | A part that the four above share. It is installed with them |

## Before you start

- You need a TPM 2.0 (the chip that keeps your keys): `ls /dev/tpmrm0` must show it.
- If you installed the prototype with `scripts/prototype/install.sh`, remove it first with `scripts/prototype/uninstall.sh`. Your PIN and your passkeys stay, as long as you do not add `--purge`.
- Install the build tools and Rust as [the prototype guide](prototype.md#before-you-install) says, and `jq`, `dpkg-dev`, `qt6-base-dev`, `qt6-base-dev-tools` and `qt6-declarative-dev`. On Ubuntu 26.04 also install `libkf6kcmutils-dev` and `libkf6coreaddons-dev`, for the pages in System Settings.

## Build and install

```sh
make debs
sudo apt install ./dist/deb/*.deb
```

Build on the Ubuntu release you install on.

At the end a box asks where to use Eggkeep: for `sudo`, the lock screen and the login screen. All are ticked. `sudo dpkg-reconfigure eggkeep-desktop` asks again. An installation without a person to ask turns all of them on.

A second box offers [Eggkeep's own login screen](#use-the-login-screen) in the place of the one you have. Yes is marked, because a finger and your face then work there without a key press first, and the screen says what it waits for. It comes with the next restart. An upgrade never asks this, and an installation without a person to ask leaves your login screen alone.

The setup wizard opens at your next login and leads you through the PIN, a finger and your face; you can also open **Set up Eggkeep** from the application menu at once. From then on:

- `sudo` and the Plasma lock screen ask for your PIN. Both also take your finger, and the lock screen your face. On Ubuntu 26.04 a finger or your face opens the lock screen by itself, without Enter. **Your account password still works: type the word `password`, press Enter, and then type your password.** While the PIN is locked, they ask for your password by themselves, and still take your finger, and the lock screen your face.
- On Ubuntu 26.04 KDE's window *Authentication Required*, which opens when you install an update or change a system setting, takes your PIN too, or your finger: touch the reader and press Enter. Its field says "Password", and a message says what it takes. **Two things there still need your account password:** resetting a PIN you forgot, and ending a locked or paused PIN early. While Eggkeep waits for one of them, the window takes no PIN, because whoever knows your PIN could otherwise delete it and your passkeys with it. It also takes only the password while you are signed in over the network (SSH). On Ubuntu 24.04 the window takes your account password as before.
- The field on the lock screen still says "Password", because KDE's lock screen before Plasma 6.8 has no other text there. Type your PIN in it; a message above or below it says what else it takes. **On Ubuntu 26.04,** wake the screen with a key or the mouse and touch the reader or look at the camera: the screen opens. The PIN still needs Enter. The camera looks once, and the reader waits for two minutes; after that, lock the screen again or type your PIN. A touch while the screen is dark does nothing, because KDE's lock screen starts the check only when a key or the mouse wakes it. **On Ubuntu 24.04,** touch the reader and press Enter; if the screen woke more than a minute ago, press Enter first and then touch it. KDE's lock screen there has no separate place for a reader. If your administrator asks for two methods at the lock screen, it works as on Ubuntu 24.04 on both. For your account password, type the word `password` and press Enter, clear the field, and type your password.
- **After each start of the computer, type your PIN once.** Until then no finger and no face counts, not at the login screen, not at the lock screen and not for `sudo`. The security chip (TPM) that checks your PIN forgets at every start that you typed it, so a stolen computer that was switched off gives nothing to a copied fingerprint. After the PIN, a finger or your face at the lock screen is enough until the next start, also after the computer has slept, and your finger then works for passkeys too. The PIN typed in the passkey window counts as well; the one for `sudo` does not. The lock screen and `sudo` say when the PIN is needed first. So does SDDM on Ubuntu 26.04, in a box below the password field; on Ubuntu 24.04 it has no place for it.
- SDDM, the login screen of Kubuntu, takes your account password, your PIN or, once you have typed the PIN since the last start, your finger in the one field it has. For the finger, press Enter in the empty field and then touch the reader. [What to know about SDDM](#what-to-know-about-sddm) has the details.
- In a terminal that you open from Plasma's menu, `sudo` takes no finger while you are also signed in over the network (SSH), because Eggkeep cannot tell which of the two started it. The PIN works.
- The setup wizard, the settings page and the passkey window have the colours of your desktop.
- Passkeys work in your browser: [Try a passkey](prototype.md#try-a-passkey).
- On Ubuntu 26.04 System Settings has an entry *Eggkeep* under *System*, with a page each for the PIN, the fingerprint, the face, the passkeys, where each method works and the login page. The page *Passkeys* shows which passkeys this computer has: the websites at once, the accounts after your PIN, with a button to delete one.

Keep a terminal open with `sudo -s` until you have seen `sudo -k; sudo true` work in another one.

## Turn parts on and off

`eggkeep-pam status` shows where Eggkeep is on. `sudo eggkeep-pam disable sudo` turns it off for `sudo`, for `sudo -i` and, on Ubuntu 26.04, for KDE's window *Authentication Required*; `unlock` is the lock screen, `sddm` the login screen SDDM and `login` the text console, and `enable` turns them on. An upgrade does not turn on again what you turned off. An upgrade from a version of before 1 January 2027 adds `sudo -i` and that window if Eggkeep is on for `sudo`, because the first versions left them out. If you remove Eggkeep and install it again, it asks again where to use it. An upgrade also lets a finger or your face open the lock screen without Enter where the lock screen already uses Eggkeep and Plasma can do it; after an upgrade from Ubuntu 24.04 to 26.04, `sudo eggkeep-pam complete` does the same. An upgrade from a version that did not know SDDM turns Eggkeep on there if it is on for `sudo` or the lock screen.

If you install the packages without `eggkeep-desktop`, nothing about how you sign in changes until you turn it on this way.

## Use your face

Eggkeep recognises a face with [Howdy](https://github.com/boltgolt/howdy), a separate program, and an infrared camera, the kind that laptops made for Windows Hello have. Howdy does not come with Ubuntu, and Eggkeep installs it only when you ask for it.

1. Run `sudo eggkeep-face install`. It looks for an infrared camera first and stops if there is none. Then it downloads version 3.0.2 of Howdy, the one that Eggkeep was tested with, from [Howdy's releases](https://github.com/boltgolt/howdy/releases), compares the file's checksum (a number that changes when the file does) with the one it knows, and installs it. This takes several minutes, because Howdy downloads its face-recognition library and builds it on your computer.
2. Open *Eggkeep*, *Face* in System Settings, or **Set up Eggkeep**, and record your face.

**What you decide with it.** Howdy is another project's program. While it installs, its scripts run as root and download more, such as the library dlib, and Eggkeep checks only Howdy's own file, not those downloads. If you do not want that, leave the command out: the PIN and the finger work without Howdy.

**If it stops.** The command says why. When Howdy's own installation fails, the reason is near the end of `/var/log/eggkeep-howdy-install.log`; run the command again afterwards. An older `python3-dlib` from another source is in the way of Howdy, so the command asks you to remove it first.

You can also install Howdy's package yourself, before or after Eggkeep, with `sudo apt install ./howdy_<version>_amd64.deb`.

Eggkeep does the rest. It chooses the infrared camera, unless Howdy's settings already name one, and switches on its own face service. If Howdy has no face-recognition data yet, it runs Howdy's own script for them, which downloads them from the [dlib project](https://github.com/davisking/dlib-models); without a network connection, run `sudo eggkeep-face enable` later. It also takes Howdy's own entry out of the sign-in files: with it, Howdy would sign you in by itself everywhere, also where Eggkeep's rules do not allow the face, such as `sudo`. Removing Eggkeep puts that entry back.

**When that entry cannot be taken out.** This happens when somebody changed the sign-in files in `/etc/pam.d` by hand. Howdy would then go on signing people in by itself, so Eggkeep keeps its own face sign-in off, and the command names the file. Take the line with `howdy` out of that file, then run `sudo eggkeep-face enable`. An update of Howdy adds its entry again, and Eggkeep takes it out again, also when you have switched the face off. To sign in with Howdy alone, without Eggkeep's rules, remove Eggkeep.

**A camera that comes later.** When you connect an infrared camera after installing Howdy, run `sudo eggkeep-face enable` once, so that Howdy gets to know it. Until then the settings page says that the face needs a camera.

`eggkeep-face status` shows what is there and what is missing. `sudo eggkeep-face disable` switches the face off, and it stays off until `enable`.

**The face for `sudo`** is off, and a person cannot turn it on for themselves: their own settings only make the rules stricter. An administrator can, with a file such as `/etc/eggkeep/policy.d/50-sudo-face.toml` that holds:

```toml
[context.sudo]
methods = ["pin", "fingerprint", "face"]
```

[Rules for everybody on a computer](policy-files.md) says how to check such a file before you place it. Delete the file to undo it. Whoever holds a picture of you in front of the camera may then become root; the next paragraph says why.

**What a face is worth.** Howdy does not check that it sees a living person. An infrared camera should be harder to fool with a photograph than an ordinary one, but nobody has tested that for Eggkeep. A passkey therefore never accepts a face alone.

## If you use Google Chrome

A passkey is a key that signs you in to a website instead of a password. Eggkeep keeps yours on this computer. Google Chrome can keep passkeys too, in Google Password Manager, the store that belongs to your Google account.

When you are signed in to Chrome with a Google account and a website offers you a passkey, both ask at the same time: Chrome's window says that the passkey will be saved to Google Password Manager, and Eggkeep's window asks for your finger or PIN. It is then easy to end up with two passkeys for one account. If you cancel Chrome's window, Eggkeep can be left with a passkey that the website does not know and that never signs you in.

If Google Chrome is installed, the installation of `eggkeep-desktop` asks whether only Eggkeep should save new passkeys. The answer is no unless you choose yes. To change it later, run this and restart Chrome:

```sh
sudo eggkeep-chrome enable
```

It sets one of Chrome's policies, the settings that Chrome takes from the administrator of a computer. The policy is called `PasswordManagerPasskeysEnabled`, and the file is `/etc/opt/chrome/policies/managed/eggkeep-passkeys.json`. Nothing sets it unless you said yes or run the command.

**What changes with it:**

- Chrome no longer offers to save a *new* passkey itself. This holds for everybody who uses this computer.
- Chrome says that it is managed by your organisation, even if there is none. It says so wherever an administrator has set a policy.
- Chrome's window "Passkeys & Security Keys", with a QR code for a phone, still opens next to Eggkeep's. Answer in Eggkeep's window, and do not press **Cancel** in Chrome's: that stops the making of the passkey.

**What stays:** the passwords in Chrome, and the passkeys that are already there. Google's description of the policy says that those still work. Do not delete them because of Eggkeep: for some website such a passkey may be the only one you have.

`eggkeep-chrome status` says which it is, and `sudo eggkeep-chrome disable` lets Chrome save passkeys again. Removing the package `eggkeep-passkeys` does that too. The command changes nothing if another file on the computer sets the same policy, because somebody has then decided it already. It is for Google Chrome only; nobody has tried this policy with Chromium or other browsers.

## What changes in the security chip

Your computer's security chip, the TPM, counts wrong PINs, and only time brings the count down. Some chips take two hours to forget one wrong PIN, so a day of typing errors could stop your right PIN for hours. When Eggkeep starts and finds that the chip takes longer than ten minutes, it sets ten minutes, as Windows does. It does this only if nobody has set the chip's administration password, and it sets no such password itself.

**Do you unlock an encrypted disk with a PIN?** If that PIN is checked by the same chip, the ten minutes apply to it too, and somebody who has your computer can guess faster. Use at least six digits, better more: trying all PINs of six digits takes about 19 years, of four digits about 70 days. A disk that you unlock with a normal password is not affected.

To keep the chip's own time, write this file. Do it before you install Eggkeep if the time must never change:

```sh
sudo mkdir -p /etc/systemd/system/eggkeep-tpm-provider.service.d
printf '[Service]\nEnvironment=EGGKEEP_KEEP_TPM_LOCKOUT_TIME=yes\n' | sudo tee /etc/systemd/system/eggkeep-tpm-provider.service.d/keep-time.conf
```

If the time was already changed, `journalctl -u eggkeep-tpm-provider` says what it was, in seconds. Removing Eggkeep does not bring it back. `sudo tpm2_getcap properties-variable`, from the package `tpm2-tools`, shows the three settings. This sets the time to two hours again; replace 32 and 86400 with your chip's `MAX_AUTH_FAIL` and `LOCKOUT_RECOVERY`, because the command always sets all three:

```sh
sudo tpm2_dictionarylockout --setup-parameters --max-tries=32 --recovery-time=7200 --lockout-recovery-time=86400
```

## What to know about SDDM

SDDM has one field and never shows what Eggkeep asks or answers. Eggkeep therefore first tries what you typed as your account password, and only then as your PIN.

- **Your account password always works,** also when you have forgotten the PIN or it is locked.
- **The PIN is locked. What now?** After five wrong PINs Eggkeep takes no PIN for 3 minutes, then for 5, 10 and 15, and longer after that. Nothing is lost, and it also happens when somebody else types wrong PINs.
  - Your finger, your face and your account password work meanwhile. The lock screen and `sudo` ask for the password by themselves.
  - To use the PIN at once, open *Eggkeep*, *PIN* in System Settings and press **Unlock the PIN now**. It asks for your account password and deletes nothing. It works once, until you have used the right PIN: the account password must not give somebody endless guesses at your PIN. This page exists on Ubuntu 26.04 only.
  - Do not use **I forgot my PIN** for this. It deletes your passkeys.
- **SDDM only ever says "Login Failed",** whatever the reason. A mistyped account password also counts as a wrong PIN; after several of them the PIN is locked for a while. The password still works then.
- **After a sign-in with the PIN or a finger, KDE Wallet stays closed.** It opens with your account password, which nobody typed, so it asks for it when a program first needs the wallet.
- An account that does not come from this computer's own user list, such as one from a company directory, signs in with its password only.

To see Eggkeep's own questions and messages when you sign in, use its login screen instead.
- **On Ubuntu 26.04 Eggkeep lays one line over your login screen after a restart:** "This computer was restarted. Use your PIN to log in." It is there until somebody has typed the right PIN, and only when a finger or a face is set up. When too many wrong PINs were typed on this computer, Eggkeep takes no PIN for a while; the line then says "The PIN is paused. Use your account password to log in.", and it changes by itself when the pause ends. SDDM draws its login screen from a *theme*, a directory of files. The line comes from a small theme named `eggkeep`, which loads the theme you chose and draws the box on top of it. When you choose another theme in System Settings, the box is on top of that one. If your theme cannot be loaded, SDDM's plain login screen comes up and the login works. The file `/etc/sddm.conf.d/zz-eggkeep.conf` switches the line on: delete it, and SDDM looks as before. `sudo eggkeep-pam disable sddm` deletes it too. A theme named in `/etc/sddm.conf` wins over that file, and then there is no line.

## Use the login screen

Eggkeep's own login screen is in the package `eggkeep-greeter`. It runs under greetd, a small login service that is installed with it. The installation offers it. If you said no there, or the box did not come, two commands put it in the place of the login screen you have today, such as SDDM on Kubuntu:

```sh
sudo eggkeep-pam enable login
sudo eggkeep-greetd switch
```

Nothing changes until you restart the computer. The login screen uses the keyboard layout of the computer, the one in `/etc/default/keyboard`, which Ubuntu asked for when it was installed. A layout that you chose only in your desktop's own settings does not count here. The screen says at the bottom left which layout is in use. If the file names several, the keys that it sets change between them, or Alt+Shift if it sets none.

On Ubuntu 26.04 you can do the same without a terminal: System Settings, *Eggkeep*, **Login page**. There you also choose a wallpaper for the login screen and your own picture. Everybody who uses the computer sees the login screen, so an administrator has to agree to a change; your own picture is yours alone. The wallpaper is a PNG or JPEG picture of at most 20 MB.

**Know another way in before you restart.** If the login screen does not work, press Ctrl+Alt+F3 for a text console and type your user name. It asks for your PIN; type the word `password` instead, and it asks for your account password. From there, or whenever you want your old login screen back:

```sh
sudo eggkeep-greetd disable
```

and restart. Removing the package `eggkeep-greeter` does the same. `eggkeep-greetd status` says which program shows the login screen.

While the packages are installed you may see `Failed to preset unit` from greetd. It means that your login screen stays as it is, which is what you want at that point.

## Upgrade and remove

Build again after `git pull` and install the new files; your PIN and passkeys stay.

```sh
sudo apt remove eggkeep
```

This removes all the packages and takes Eggkeep out of every sign-in file first. Your PIN record and your passkeys stay on the disk, so that installing again brings them back. `sudo apt purge 'eggkeep*' libpam-eggkeep` **deletes them for good**. A KeePassXC file with portable passkeys is yours and stays.

See [index](index.md).
