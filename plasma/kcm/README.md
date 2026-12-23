# Linux Hello's page in System Settings

This folder holds Linux Hello's page in KDE's System Settings, where a person will see whether Linux Hello runs, set or change their PIN, and choose where each sign-in method works ([#322](https://github.com/LinuxHello/linux-hello/issues/322)). Linux Hello is a program that lets a person sign in on a Linux desktop with their face, a finger or a PIN; the *Agent* is its system service that runs those checks.

**State:** built and tested in the desktop test VM. The page lists in System Settings next to Users and has four parts:

- whether Linux Hello runs;
- the conditions the Agent reports, such as a TPM that no longer holds the PIN's key, in the page's own words;
- the PIN: the rules, the first-run steps and a first PIN when none is set, and a change when one is;
- where each method works: a switch for the PIN, the fingerprint and the face in each place (logging in, unlocking, `sudo`, passkeys in apps), with a padlock where the administrator decides.

A fifth part, the face, is built and tested against a stand-in for the Agent, but not yet in the test VM with a camera (#323). Howdy is the program that recognises a face with an infrared camera. The face section says whether the person's face is set up and lets them do three things:

- **Record** their face, after typing their PIN. The PIN proves that the person at the keyboard is the account's owner, so someone who finds the session unlocked cannot add their own face.
- **Test** it once. This signs nobody in.
- **Delete** it.

The section is hidden on a machine where the Agent cannot reach Howdy. It shows no camera picture, because Howdy offers none.

Two more parts are built and tested in the same way (#323):

- **Fingers.** It lists the fingers the person recorded, each with Delete, and records another after the PIN. fprintd, the Linux service that reads fingerprint sensors, asks for several touches; the page shows each one as it happens ("Lift your finger and touch again"). The part is hidden where the Agent cannot reach a fingerprint sensor.
- **I forgot my PIN.** Starting over deletes the PIN and every passkey kept in this computer's TPM, the chip that keeps the keys so that no program can copy them. Websites that use those passkeys will no longer recognise the computer. The fingers, the face and the settings stay, and work again once a new PIN is set. The page says this before it starts and asks the person to confirm. polkit, the Linux service that decides who may do a privileged action, then asks for the account password in its own window, so the page never sees the password. Afterwards the PIN part offers a new PIN.

One more part, **Passkeys you can copy**, sets up the file that holds the passkeys a person can take to another computer ([#704](https://github.com/LinuxHello/linux-hello/issues/704)). The file belongs to KeePassXC, a password manager, and has a password of its own. The part asks for the PIN and that password, for a new file twice, and the TPM then keeps the password. It shows only when a PIN is set. It is tested against a stand-in for the Agent, not yet in the test VM. Linux Hello does not sign in to websites with these passkeys yet ([#580](https://github.com/LinuxHello/linux-hello/issues/580)); [Your passkey file](../../docs/passkey-file.md) explains the file.

## How it is built

A page in System Settings is a *KCM*, a KDE Configuration Module. System Settings loads every page as a plugin, a shared library, through KDE's plugin factory, and reads the page's QML (the language Plasma's screens are made of) only from inside that library. So the page has two parts:

- `kcm_linuxhello.cpp`: the plugin. A class of a few lines that only registers the page, and KDE's `K_PLUGIN_CLASS_WITH_JSON`, which makes the plugin factory. It holds no logic, by decision: everything the page does is QML ([ADR-0028](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0028-plasma-agent-backend.md), amendment of 2026-11-29; [spike 0450](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0450-settings-page-kcm.md)).
- `ui/main.qml` and its sections, `StatusSection.qml`, `PinSection.qml`, `ResetSection.qml`, `PasskeyFileSection.qml`, `FingerprintSection.qml`, `FaceSection.qml` and `MethodsSection.qml`: the page. It reaches the Agent only through the [Agent Link](../linuxhello-plasma/)'s `AgentLink` and `AgentSettings`, and starts no program: no `linuxhello-ctl`, no shell. A PIN goes to the Agent over its PIN socket, never as a D-Bus message.
- `ui/status.js`, `ui/pin.js`, `ui/reset.js`, `ui/passkeyfile.js`, `ui/fingers.js`, `ui/face.js` and `ui/methods.js`: what the sections decide, kept apart so that `tests/run.sh` can test it without a screen or an Agent: the words for each condition, the checks of a new PIN (the same as `linuxhello-ctl`'s), when the finger and face sections show, the words for each touch and for how recording, testing, deleting and starting over ended, and the table with its padlocks. A change to where a method works writes only the person's own policy layer; the person can only take methods away, and the Agent refuses anything the defaults or the administrator do not allow.

`kcm_linuxhello.json` gives the page's name, icon, search words and its place next to Users, in System Settings' "System" group (`system-administration`, the category of KDE's Users page). `build-kcm.sh` builds it without CMake: Qt's `moc` writes the code Qt needs for the plugin class, `rcc` compiles the QML into the library, and `g++` links it. On Ubuntu 26.04:

```sh
sudo apt install g++ pkg-config qt6-base-dev qt6-base-dev-tools qt6-declarative-dev \
  libkf6kcmutils-dev libkf6coreaddons-dev
bash plasma/kcm/build-kcm.sh
# prints plasma/target/kcm; the plugin is plasma/target/kcm/plasma/kcms/systemsettings/kcm_linuxhello.so
```

`tests/run.sh` runs the sections' tests with `qmltestrunner`. `tests/kcm-loads.sh` builds the page and the Agent Link and checks, without a display, that `kcmshell6 --list` names the page, that its metadata states no `Id`, and that the page opens and stays up. CI runs it in the `plasma` job. `scripts/prototype/install.sh --settings` installs the page and the Agent Link where System Settings finds them.
