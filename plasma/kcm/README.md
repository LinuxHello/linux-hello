# Linux Hello's page in System Settings

This folder holds Linux Hello's page in KDE's System Settings, where a person will see whether Linux Hello runs, set or change their PIN, and choose where each sign-in method works ([#322](https://github.com/LinuxHello/linux-hello/issues/322)). Linux Hello is a program that lets a person sign in on a Linux desktop with their face, a finger or a PIN; the *Agent* is its system service that runs those checks.

**State:** built and tested. The page lists in System Settings next to Users and opens; for now it says only whether the Agent answers. The status, PIN and methods sections follow (#454, #455, #456).

## How it is built

A page in System Settings is a *KCM*, a KDE Configuration Module. System Settings loads every page as a plugin, a shared library, through KDE's plugin factory, and reads the page's QML (the language Plasma's screens are made of) only from inside that library. So the page has two parts:

- `kcm_linuxhello.cpp`: the plugin. A class of a few lines that only registers the page, and KDE's `K_PLUGIN_CLASS_WITH_JSON`, which makes the plugin factory. It holds no logic, by decision: everything the page does is QML ([ADR-0028](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0028-plasma-agent-backend.md), amendment of 2026-11-29; [spike 0450](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0450-settings-page-kcm.md)).
- `ui/main.qml`: the page. It reaches the Agent only through the [Agent Link](../linuxhello-plasma/), the QML plugin over D-Bus, and starts no program: no `linuxhello-ctl`, no shell.

`kcm_linuxhello.json` gives the page's name, icon, search words and its place next to Users, in System Settings' "System" group (`system-administration`, the category of KDE's Users page). `build-kcm.sh` builds it without CMake: Qt's `moc` writes the code Qt needs for the plugin class, `rcc` compiles the QML into the library, and `g++` links it. On Ubuntu 26.04:

```sh
sudo apt install g++ pkg-config qt6-base-dev qt6-base-dev-tools qt6-declarative-dev \
  libkf6kcmutils-dev libkf6coreaddons-dev
bash plasma/kcm/build-kcm.sh
# prints plasma/target/kcm; the plugin is plasma/target/kcm/plasma/kcms/systemsettings/kcm_linuxhello.so
```

`tests/kcm-loads.sh` builds the page and the Agent Link and checks, without a display, that `kcmshell6 --list` names the page, that its metadata states no `Id`, and that the page opens and stays up. CI runs it in the `plasma` job. `scripts/prototype/install.sh --settings` installs the page and the Agent Link where System Settings finds them.
