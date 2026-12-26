---
type: guide
subject: How to install the first Linux Hello prototype on your own machine, try it with sudo and the lock screen, and remove it again
artifact: guide
status: draft
owner: "@atterdag"
concepts: [prototype, pam, pin, tpm, fingerprint, install]
tags: [guide, prototype]
sources: ["../scripts/prototype/install.sh", "../scripts/prototype/uninstall.sh", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0023-pam-module-and-login-failure.md"]
date: 2026-12-23
---

# Trying the first prototype

This guide is for someone who wants to try Linux Hello on their own computer before it is finished. It says what the prototype can do, how to install it with one script, how to try it, what to do when something goes wrong, and how to remove it. After reading it you can unlock `sudo` with a PIN or a fingerprint, make a passkey, and know which parts are not there yet.

## What the prototype is

Linux Hello lets you prove who you are on a Linux desktop with a PIN, a fingerprint or your face instead of your account password. The PIN is not stored as text anywhere: it opens a key kept by the Trusted Platform Module (TPM), a chip in the computer that keeps keys so that no program can copy them. The fingerprint and the face are read by the usual Linux services, fprintd (the service that reads fingerprint sensors) and Howdy (a face-recognition program).

The prototype has these parts, all built and tested in a virtual machine:

- **The Agent**, a system service that runs the PIN, fingerprint and face checks and keeps the rules about which ones count. It runs as its own user, confined by an AppArmor profile (a set of kernel rules that limits what a program may touch); it refuses to start if that profile is not enforced.
- **The TPM provider**, a second small service, the only one that talks to the TPM.
- **`linuxhello-ctl`**, a command to set and change your PIN and to see what Linux Hello thinks of your account.
- **The KeePassXC bridge**, a small program that opens the file in which you can keep passkeys that may be copied to another computer. It runs only while it answers a request. [Your passkey file](passkey-file.md) says how to set that file up.
- **The PAM module**, `pam_linuxhello.so`. PAM (Pluggable Authentication Modules) is the library that `sudo`, the login screen and the lock screen use to ask "is this the user?". The module asks the Agent and passes its answer on.

Three more parts are options of the installer, described below: a login screen of Linux Hello's own (`--greeter`), a page in Plasma's System Settings (`--settings`), and passkeys (`--passkeys`).

What it does **not** do yet: show its own prompt on the lock screen, which shows Linux Hello's question as text. The [packages](packages.md) have a setup wizard; this installer does not. If you forget your PIN, the page in System Settings resets it. Without that page, uninstall with `--purge` and set a new PIN. Both ways delete the passkeys kept in the TPM.

## What happens at `sudo`

When you run `sudo`, the module asks the Agent to start the checks your policy allows. If the PIN is one of them you see:

```text
PIN (or touch the fingerprint sensor and press Enter):
```

`sudo` puts a label of its own in square brackets in front of a question it does not recognise as a password question, so the line starts with `[sudo: ...]`.

Type your PIN and press Enter, or touch the sensor and then press Enter on an empty line. If you press Enter on an empty line and no sensor or camera is in use, `sudo` asks for your account password as before.

The account password always stays available: whenever Linux Hello cannot answer (the Agent is stopped, no PIN is set, the TPM is locked), the module says "unavailable" and `sudo` asks for the password. A wrong PIN is different: it counts as a failed attempt and does not fall through to the password, so that guessing the PIN and then the password are not one attempt. `sudo` itself gives you three attempts and then says `sudo: maximum 3 incorrect authentication attempts`. After too many wrong PINs Linux Hello locks for some minutes; your password still works then. `sudo` hides the messages a PAM module shows (its `pam_silent` setting is on by default), so it says only "Authentication failed" after a wrong PIN, and `linuxhello-ctl status` tells you about a lockout.

Where a screen does show a module's messages, as the lock screen and a console login do, Linux Hello first says what may stop it from signing you in. For example, "The TPM no longer holds the key that your PIN opens…" or "login cannot be unlocked with the configured methods." appear above the question. When the TPM no longer holds your key, a PIN cannot work, so Linux Hello does not ask for it: the fingerprint and the face still run where they are set up, and otherwise the account password is asked. After you sign in, it says whether your PIN expires soon or has expired. In `sudo` these lines are hidden like the others; `linuxhello-ctl status` shows the same sentences.

## Before you install

You need Ubuntu 24.04 or 26.04 with AppArmor (Ubuntu's default), a TPM 2.0 chip (`ls /dev/tpmrm0` shows it), Rust with the static target (`rustup target add x86_64-unknown-linux-musl`), and the TSS2 runtime libraries the TPM provider links to (the installer names any that are missing).

The fingerprint works on both releases, with a difference. fprintd, the Linux service that reads fingerprint sensors, asks polkit (the service that decides which program may do which privileged action) whether its caller may check a finger. On Ubuntu 26.04 Linux Hello's polkit rule says yes only to the Agent's own systemd service, so that no other program running as the Agent's user can check fingers (#372). polkit can tell which service a program runs in only from version 125; Ubuntu 24.04 has 124. There the installer uses a rule that asks for the Agent's account alone (#666), so any program that gets into that account could check fingers too. Nothing but the Agent runs under it.

**Keep a root shell open while you try it.** Open a second terminal and run `sudo -s` there before you install. If something in the PAM stack goes wrong, that shell can still run the uninstaller.

## Install

From a clone of this repository:

```sh
scripts/prototype/install.sh
```

It builds the programs, installs them where a package would (`/usr/libexec/linuxhello/`, `/usr/bin/linuxhello-ctl`, `/usr/lib/x86_64-linux-gnu/security/pam_linuxhello.so`), installs the bus policy, the AppArmor profiles, the polkit rule (which lets the Agent use the fingerprint sensor for you) and the two systemd units, starts the services and adds one line to `/etc/pam.d/sudo`. A copy of the original file is kept as `/etc/pam.d/sudo.linuxhello-orig`. Every step asks `sudo` for itself; nothing runs as root that you cannot see in the script.

To also use Linux Hello on the Plasma lock screen, add `--lock-screen`; it adds the same line to `/etc/pam.d/kde`, the PAM file of the lock screen, and keeps Plasma's own fingerprint and face checks away from the reader and the camera, so that only Linux Hello uses them (step 4 of "Try it with a fingerprint reader and a camera" says how). To use it when you log in on a text console (the screen you reach with Ctrl+Alt+F3), add `--console`; it adds the line to `/etc/pam.d/login`, with the context `login`. Both keep the account password working after the PIN, exactly as for `sudo`.

To see Linux Hello in System Settings, add `--settings`. It installs Linux Hello's page, next to Users in the System group. It says whether Linux Hello runs and what may stop it from signing you in, lets you set or change your PIN, and lets you choose where each method works; a padlock marks what your administrator decides. It also records fingers and your face, sets up the [file for portable passkeys](passkey-file.md), and resets a forgotten PIN. It needs Qt 6 and KDE's KCMUtils for building, and names the Ubuntu packages if one is missing. `kcmshell6 kcm_linuxhello` opens the page on its own.

To log in to the desktop with Linux Hello, add `--greeter`. It installs the Linux Hello Greeter, Linux Hello's own login screen. The greeter works with greetd, a small login service that runs PAM and starts the desktop you choose (Plasma, GNOME or any other installed one), so it replaces SDDM or GDM as the login screen. The installer needs greetd, cage (a compositor that shows one program full screen, in which greetd runs the greeter) and Qt 6, and names the Ubuntu packages if one is missing. It builds the greeter and its QML plugin in `plasma/`, installs the program as `/usr/bin/linuxhello-greeter` and its QML files under `/usr/lib/linuxhello/qml` and `/usr/share/linuxhello/greeter`, sets greetd's command in `/etc/greetd/config.toml` to `cage -s -- linuxhello-greeter` (keeping the original as `config.toml.linuxhello-orig`), and adds the Linux Hello line to `/etc/pam.d/login`, which greetd's own PAM file includes. It also lets the account greetd runs the greeter as (`_greetd` on Ubuntu) follow the login attempts that root starts, so that the greeter can show which method is running: the Agent's unit gets a small file, `/etc/systemd/system/linuxhello-agent.service.d/50-greeter-prompt-host.conf`, that names that account. The greeter's account is told only about logins, never about `sudo` or the lock screen. It does not switch your login screen by itself while another one is enabled; at the end it prints the commands that do (for SDDM: `sudo systemctl disable sddm && sudo systemctl enable greetd`, then reboot). The greeter shows PAM's question above the field and every line Linux Hello sends in a coloured card, and warns when the Agent does not run; see [plasma/linuxhello-greeter](../plasma/linuxhello-greeter/README.md).

To make and use passkeys, add `--passkeys`. A passkey is a key that signs you in to a website without a password. The option installs two programs, each confined by an AppArmor profile of its own:

- **The virtual security key.** A small helper creates a security key in software through `/dev/uhid`, the kernel's way to make such a device without hardware. Browsers see it as they would see a USB key. It appears only while your session is in front and unlocked, and only your account can open it. The helper holds no keys: it passes each request to the Agent.
- **The passkey window.** It opens for each request, names the website, and asks for your fingerprint or your PIN. Only the Agent can start it. It needs a Wayland session, the kind Plasma starts by default.

The option also installs three udev rules (udev decides who may open a device file) and loads the kernel module `uhid`. It needs Qt 6 for building; on Ubuntu's cloud images the module is in the package `linux-modules-extra`. The installer names what is missing before it changes anything. Running the installer again without `--passkeys` switches the virtual key off.

## Try it

1. Set your PIN. It must follow the PIN rules of the policy (by default at least six characters):

   ```sh
   linuxhello-ctl pin set
   ```

2. Forget sudo's cached login and try it:

   ```sh
   sudo -k
   sudo true
   ```

   Type the PIN. Then try a wrong PIN, an empty answer, and, if you have a fingerprint enrolled with fprintd (`fprintd-enroll`), the sensor.

3. See what Linux Hello says about your account:

   ```sh
   linuxhello-ctl status
   ```

4. Change the PIN with `linuxhello-ctl pin change`.

## Try a passkey

This section needs `--passkeys` and a PIN. In a virtual machine Firefox 162 and Chromium 159, installed as Ubuntu ships them (as Snaps), made passkeys and signed in with them, on a small website made for the test. **No real website and no hardware TPM has been tried yet**, so yours may be the first, and a failure is a finding. Use a website made for testing passkeys or a throwaway account, never an account you cannot lose: the prototype may lose your passkeys.

1. Look for the key. `linuxhello-ctl status` must report nothing severe, and `systemctl is-active linuxhello-ctap` must say `active`.
2. On the website, choose to create a passkey. When the browser asks where to keep it, choose **security key**, not "this device" and not a phone.
3. A Linux Hello window opens and names the website. Touch the fingerprint reader, or type your PIN and press Enter. **Refuse** or the Escape key makes nothing.
4. Sign out of the website and sign in again with the passkey. The same window opens. If the website did not ask for your user name, Chromium shows the account afterwards and wants you to press **Continue**.

Chromium also shows a box of its own, "Use your security key". It can cover the Linux Hello window for a moment; the window then comes back by itself. Type your PIN only while you see the Linux Hello window.

If you made several passkeys for the website, the window asks first which account you mean. The passkey is kept in the TPM and cannot leave this computer. A website that your policy sends to KeePassXC gets a portable one instead; [Your passkey file](passkey-file.md) says how to set that up.

If no window opens, look at `journalctl -u linuxhello-agent -u linuxhello-ctap -b`. The virtual key offers to check who you are only once a PIN is set.

## Try it with a fingerprint reader and a camera

This section is for a computer that has a fingerprint reader and a camera for face recognition, and it tests all three ways of signing in: the PIN, the fingerprint and the face. Linux Hello does not read the sensor or the camera itself. It asks fprintd (the Linux service that reads fingerprint readers) and Howdy (a face-recognition program for Linux), so both must work on their own before Linux Hello can use them.

This is what to expect today. The first run on real hardware was in an Ubuntu 26.04 desktop test machine (a virtual machine), with a USB fingerprint reader and an infrared webcam passed through to it:

| Method | State in the prototype |
| :-- | :-- |
| PIN | Built, and tested on a software TPM in the test machines. In the hardware run it signed in at the Linux Hello login screen. |
| Fingerprint | Built, and tested against the real fprintd (1.94.5) with libfprint's virtual fingerprint device in an Ubuntu 26.04 test VM (`make vm-test-fingerprint` in the workstation repository): a match signs in, a finger that does not match is refused, a cancel frees the reader, and the Agent answers within 0.02 s of the touch (the budget is 1 s). Ubuntu 26.04 only; see [Before you install](#before-you-install). In the hardware run it unlocked the lock screen. That run found that after a finger that did not match, the reader stayed taken for every later attempt until the Agent restarted; that is fixed in `main` (#421) and waits for a new run on the reader. |
| Face | Built, and tested against a stand-in for Howdy. In the hardware run, with Howdy 3.0.2, it signed in at the login screen and unlocked the lock screen, once a system call filter was relaxed: on Ubuntu 26.04 the Agent's service had killed Howdy before it could look, which is fixed in `main` (#420). It needs `--face` when you install. Howdy now runs in a service of its own, the face helper (#272). That is tested in CI with a stand-in for Howdy, and against the real Howdy 3.0.2 in an Ubuntu 26.04 test VM, which has no camera, so a virtual one (the kernel's `v4l2loopback` module, shown one still photograph) plays it (`make vm-test-face` in the workstation repository, #273): a face is recorded through the face helper, a matching face signs in, a picture without a face is refused as not recognised, a camera that offers only colour is refused without starting Howdy, and the face services' AppArmor profiles deny nothing Howdy needs. That run found that the face helper looked for face models in Howdy 2's folder and could not record one with Howdy 3; that is fixed (#522). A run with a real infrared camera is still open: a still photograph passes in the VM, because Howdy has no liveness check, and only a real camera shows what its infrared light changes. |

Each run on another computer can still find something the test machine did not, so a failure is a finding, not a mistake on your part.

### 1. Build tools

```sh
sudo apt install build-essential pkg-config clang libclang-dev libtss2-dev libpam0g-dev git acl
rustup target add --toolchain 1.99.1 x86_64-unknown-linux-musl
```

The first line installs the compilers and the development files of the TSS2 library (the library that talks to the TPM) and of PAM (Pluggable Authentication Modules, the system that `sudo` and the login screens use to check a person). `acl` gives `setfacl`, which the installer uses to take away an access entry that earlier versions put on Howdy's face models. The second line adds the target for static programs to the Rust version this repository uses (`rust-toolchain.toml`). Install Rust itself with [rustup](https://rustup.rs) if you do not have it.

### 2. The fingerprint, on its own

```sh
sudo apt install fprintd
fprintd-enroll
fprintd-verify
```

`fprintd-enroll` asks you to touch the reader several times; `fprintd-verify` must then say `verify-match`. If it does not, Linux Hello cannot do better: the reader or its driver is the problem.

Ubuntu's package `libpam-fprintd` may also add fprintd's own PAM module to every sign-in. Turn it off, so that what you see is Linux Hello and not fprintd asking a second time: run `sudo pam-auth-update` and clear "Fingerprint authentication".

### 3. The face, on its own

Howdy is not in Ubuntu's archive. Version 3 (3.0.2 at the time of writing) is released as a `.deb` package on the releases page of the Howdy project on GitHub; installing it is your decision, because it is software from outside Ubuntu. These are the steps that worked in the test machine:

1. Install the package with `sudo apt install ./howdy_<version>.deb`.
2. Fetch the face-recognition model files (dlib's data) if the package did not: `cd /etc/howdy/dlib-data && sudo ./install.sh`.
3. Tell Howdy which camera to use. After installing, `device_path` in `/etc/howdy/config.ini` is `none`. Set it to the camera's infrared stream: `v4l2-ctl --list-devices` lists the cameras (package `v4l-utils`), and `v4l2-ctl -d /dev/videoN --list-formats-ext` shows the infrared one as an 8-bit grey format (`GREY`).

Then add your face and check it:

```sh
sudo howdy add
sudo howdy test
```

Howdy also adds its own module to PAM when it is installed. Howdy 3 puts it into `/etc/pam.d/common-auth`, which every service includes, not into each service's file. Remove that line, as for fprintd, so that what you see is Linux Hello and not Howdy asking a second time: `grep -rn howdy /etc/pam.d/` shows where it is.

Linux Hello runs Howdy's own compare script, `/lib/security/howdy/compare.py`, and needs nothing else of Howdy's. Howdy 3 keeps it there, but keeps the face models (what Howdy learned from `howdy add`) in `/etc/howdy/models`, next to its settings; Howdy 2 kept both next to its scripts. The face helper looks for the models next to whichever of the two settings files exists, so it reads and records them where the installed Howdy keeps them (#522).

A camera with an infrared light is what Howdy is made for. The policy setting `methods.face_requires_ir` (default: true) is checked: before a face check or a recording, the face helper asks the camera named in Howdy's `config.ini` (`device_path`) for its picture formats, and when it offers no greyscale format, the kind an infrared camera delivers, the face is not tried and Howdy is not started (#141). A sign-in then goes on with the other methods, and the settings page says that the camera is not an infrared one. An administrator who wants an ordinary webcam to count sets `face_requires_ir = false` in a file in `/etc/linuxhello/policy.d/`. Howdy itself also refuses pictures that are too dark.

### 4. Install

```sh
git clone --recurse-submodules https://github.com/LinuxHello/linux-hello
cd linux-hello
scripts/prototype/install.sh --lock-screen --console --face
linuxhello-ctl pin set
```

`--lock-screen` adds Linux Hello to the Plasma lock screen, `--console` to the login on a text console, and `--face` switches on the face helper. The face helper is a small service that runs Howdy for the Agent: for each face check, systemd (the service manager) starts it in a service of its own, `linuxhello-face@.service`, which may use the camera and read Howdy's face models and nothing else. The Agent only connects to its socket, `/run/linuxhello-face/face.sock`, sends the name of the account, and reads Howdy's answer. Recording a face model and deleting one go through a second socket, `/run/linuxhello-face/enrol.sock`, and a second service, `linuxhello-face-enrol@.service`, the only one that may write Howdy's models. The Agent offers them to the settings page as `HasFace`, `EnrolFace` (which asks for the PIN first), `TestFace` and `DeleteFace` (#315); the settings page has a face section that uses them (#323). So Howdy, which looks at pictures before anyone has signed in, cannot reach the Agent's PIN records, the TPM or the system bus (#272). Without `--face` both sockets are off and the face method is unavailable. An earlier version of the installer let Howdy run inside the Agent's own service instead, through a file `/etc/systemd/system/linuxhello-agent.service.d/50-face-prototype.conf` and an access entry on Howdy's models; installing again removes both.

What `--lock-screen` changes, in detail. KDE's lock screen asks up to three PAM services at the same time: `kde` for the password, `kde-fingerprint` for a finger, and from Plasma 6.8 `kde-face` for the face. Each service is a file that lists the PAM modules to run. Plasma's own `kde-fingerprint` runs `pam_fprintd`, which takes the fingerprint reader for as long as the screen is locked, so the Agent, which runs the fingerprint for Linux Hello, could not use it. The installer therefore does four things:

- It adds the Linux Hello line to `/etc/pam.d/kde`. On Ubuntu 26.04 Plasma ships that file only as `/usr/lib/pam.d/kde`; the installer then copies it to `/etc/pam.d/kde` first, because a file in `/etc/pam.d/` takes the place of the one in `/usr/lib/pam.d/`.
- It installs `/etc/pam.d/kde-fingerprint` and `/etc/pam.d/kde-face` with a single line, `auth required pam_linuxhello.so`. Without a context (the word `context=` that tells the module where it runs, such as `unlock` in the `kde` file), the module answers "unavailable" at once and asks the Agent nothing. KDE's lock screen then treats that method as unavailable for the rest of the lock and does not ask it again. A file of the same name you had there before is kept as `<file>.linuxhello-orig`.
- It makes the lock screen show Linux Hello's question. From Plasma 6.8, KDE's lock screen hides the question that the PAM modules of the password method ask, and shows only a field named "Password", so you would not see "PIN (or use the fingerprint sensor or the camera, then press Enter):". The installer sets `ShowPromptInRegularAuthenticator=true` in group `[UI]` of `/etc/xdg/kscreenlockerrc`, the lock screen's settings file for every user, with a marker line above it. Older Plasma versions ignore the setting. If the file already sets it, the installer leaves your value as it is and says so when it is not `true`. A user's own `~/.config/kscreenlockerrc` takes precedence over this file (#482).
- `uninstall.sh` puts all of this back: it removes the two files (or restores your own), removes the copy of `kde` when it equals Plasma's file again, and removes the setting it wrote, with the `[UI]` group or the whole file when nothing else is left in them.

The fingers you enrolled with fprintd keep working: the Agent reads the same enrolled fingers and runs them through the `kde` service, next to the PIN and the face.

### 5. Which method each sign-in offers

The built-in policy offers the PIN, the fingerprint and the face at the login screen, at the lock screen and on the console, and only the PIN and the fingerprint for `sudo`. To try the face with `sudo` too, add an administrator policy file:

```sh
sudo install -d -m755 /etc/linuxhello/policy.d
printf '[context.sudo]\nmethods = ["pin", "fingerprint", "face"]\n' | sudo tee /etc/linuxhello/policy.d/50-face-sudo.toml
```

`linuxhello-ctl status` says if a policy file cannot be used; then the PIN is the only method everywhere.

### 6. What to try

The question names the methods that run. While it waits for your PIN, the fingerprint reader and the camera are already working. This is how the prototype behaves:

- **A finger or a face that matches** signs you in once you press Enter.
- **A finger or a face that does not match** ends only that method. The question comes back without it, and the other methods, the PIN among them, still work. The attempt fails only when every method has failed.
- **An empty Enter** with only the PIN left gives you the password. While the reader or the camera is still working, it waits 3 seconds for them and then asks again; a second empty Enter gives you the password.
- **A question that stays open for more than a minute**, as on a lock screen that woke long ago, still takes your PIN. The reader has stopped by then: press Enter first, and touch it within 3 seconds.
- **A wrong PIN** ends the attempt at once with "Wrong PIN.", also when the reader or the camera is still working. `sudo` and the lock screen then ask again. You are not given the password in its place.

| Where | How | The question you should see |
| :-- | :-- | :-- |
| `sudo` | `sudo -k; sudo true` in a terminal | `PIN (or touch the fingerprint sensor and press Enter):` |
| Text console | Ctrl+Alt+F3, then your user name | `PIN (or use the fingerprint sensor or the camera, then press Enter):` |
| Lock screen | Meta+L, then the password field | the same, or Plasma's own text for it |

For each place, try a finger that is enrolled, a finger that is not, your face, someone else's face or a covered camera, a wrong PIN, and an empty Enter. Note anything that feels wrong, even when it does what the list above says: this is the first time anyone uses these flows.

**After you sign in to Plasma**, a desktop notification tells you when your PIN expires within 14 days, has expired, or when something severe is wrong, such as a TPM that no longer holds your key. It comes from `linuxhello-ctl notify`, which the desktop starts once at login (`/etc/xdg/autostart/linuxhello-notify.desktop`). With nothing to report, nothing appears.

One thing to watch on the lock screen: it should show no fingerprint row of Plasma's own, only Linux Hello's question. If Plasma's row is there, or a finger is refused with "device busy", check that `/etc/pam.d/kde-fingerprint` holds the Linux Hello line, and write it down.

### 7. What to send back

```sh
linuxhello-ctl status
journalctl -u linuxhello-agent -u linuxhello-tpm-provider -u 'linuxhello-face@*' -u 'linuxhello-face-enrol@*' -b --no-pager > lh-journal.txt
sudo journalctl -k -b --no-pager | grep 'apparmor="DENIED"' | grep linuxhello > lh-denials.txt
```

The first shows what Linux Hello says about your account. The two files hold the services' log and every denial by the AppArmor profiles since the computer started.

With the change for #426 (in review), the Agent's log says for every attempt which methods ran and how each one ended, and for a method that could not run, what fprintd or Howdy answered. For example:

```text
linuxhello-agent: attempt: methods [Face, Fingerprint, Pin] can run, 1 needed
linuxhello-agent: face: the face helper answered 11
linuxhello-agent: method Face ended Failure(NotRecognised) after 5118 ms
linuxhello-agent: method Fingerprint ended Success after 14272 ms
linuxhello-agent: attempt ended Success (reason None, retry after 0 s)
```

Answer 11 is Howdy's exit status for "no face matched in time"; answer 255 means Howdy could not run or was stopped, for example by the system call filter above. The face helper's own log is in its service: `journalctl -u 'linuxhello-face@*' -b`. A denial is the most likely finding: the profile rules for fprintd and Howdy were written without a real reader and camera. The log files name your computer and your user name, so share them privately, not in a public issue.

## When something goes wrong

- **The question does not name the fingerprint or the camera.** The method is not available: `fprintd-verify` or `sudo howdy test` fails on its own, `--face` was not given, or the policy does not offer it there (section 5 above). The Agent's log says which.
- **The face never works, though `sudo howdy test` does.** On Ubuntu 26.04, with an Agent built before the fix of #420, the Agent's system call filter stops Howdy's Python. `sudo journalctl -k -b | grep 'syscall=237'` shows the kernel stopping it for `mbind`; install again from a current `main`.
- **The fingerprint worked once and then is never offered again.** With an Agent built before the fix of #421, a finger that did not match left the reader taken. `sudo systemctl restart linuxhello-agent` frees it; install again from a current `main`.
- **`sudo` asks only for the password.** Linux Hello was unavailable. On the text console and the lock screen the module says so first: "Linux Hello is not available. Use your account password." (`sudo` hides the module's messages.) `systemctl status linuxhello-agent linuxhello-tpm-provider` shows whether the services run; `journalctl -u linuxhello-agent -b` shows why not. No PIN set is also a reason.
- **The installer stops with "already loads pam_linuxhello.so from a line this script did not write".** That PAM file already holds Linux Hello's module, put there by something else, usually the `linuxhello` packages (`dpkg -l | grep linuxhello` shows them). With a second line the module would run twice: pressing Enter at "PIN:" would ask for the PIN again instead of the password. The installer stops before it changes anything. Remove the packages with `sudo apt remove libpam-linuxhello linuxhello`, or take the named line out of the file, and run the installer again.
- **The Agent does not start.** Its unit checks that its AppArmor profile is in enforce mode: `sudo grep linuxhello /sys/kernel/security/apparmor/profiles`. Denials are in `sudo journalctl -k | grep DENIED`.
- **Anything else.** Write down the command, what you saw, and the last lines of `journalctl -u linuxhello-agent -u linuxhello-tpm-provider -b`, and open an issue. Leave your PIN out of it.

## Remove it

```sh
scripts/prototype/uninstall.sh
```

It removes the Linux Hello lines from the PAM files first, then the services and their files. Your PIN record stays in `/var/lib/linuxhello`, so a reinstall keeps your PIN; `--purge` deletes it too. Your [passkey file](passkey-file.md), if you made one, stays in your home directory in both cases.
