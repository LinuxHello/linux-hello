# The Agent Link

The Agent Link is the small part through which Linux Hello's screens on KDE Plasma, such as its login screen and its part in KDE's lock screen, reach the Linux Hello Agent. The Agent is the system service that runs the fingerprint, the face and the PIN. The screens are written in QML, the language Plasma's screens are made of, and QML cannot talk to the Agent on its own: the Agent answers on D-Bus, the message service desktop programs use to call each other, and a screen may not start a program to do it for it ([ADR-0026](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0026-clients-reach-the-agent-directly.md)). So the Agent Link is a *QML plugin*, a library QML can import, written in Rust ([ADR-0028](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0028-plasma-agent-backend.md)).

It also holds the link to greetd that Linux Hello's own login screen, the [Linux Hello Greeter](../linuxhello-greeter/), needs: greetd is the login service that runs PAM (Pluggable Authentication Modules, the Linux system that asks a module such as Linux Hello's whether a person may sign in) and starts the chosen desktop, and it talks to the greeter over a socket that QML cannot open either ([ADR-0028, amendment of 2026-11-22](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0028-plasma-agent-backend.md)).

**State:** built and tested in the desktop test VM. The greeter uses it. KDE's lock screen can load it (checked with `kscreenlocker_greet --testing` and a test lock screen), but no Linux Hello lock screen uses it yet.

## What it gives QML

```qml
import io.github.LinuxHello.AgentLink
import io.github.LinuxHello.AuthPrompt

AgentLink { id: link; Component.onCompleted: watch() }
AuthPrompt { agentState: JSON.parse(link.stateJson) }
```

It gives QML four objects. `AgentLink` has three calls and two properties:

| | What it does |
| :-- | :-- |
| `ping()` | Asks whether the Agent answers, and sets `reachable` |
| `watch()` | Follows every sign-in attempt the Agent says has started for this screen: the screen's own user's, and for a login screen's account the logins root started |
| `follow(id)` | Follows one attempt, by its id |
| `stateJson` | The attempt's state as JSON, in exactly the form the [Auth Prompt](../auth-prompt/) reads: which methods run, how each ended, the result |
| `reachable` | Whether the Agent answered |

It listens on a thread of its own and reads only signals whose sender is the Agent itself, so another program cannot feed the screen a state.

`AgentSettings` is for Linux Hello's page in System Settings ([`../kcm/`](../kcm/)). It reads and changes only the caller's own settings; the Agent answers every call for the calling user alone:

| | What it does |
| :-- | :-- |
| `refresh()` | Reads the conditions (`GetStatus`), whether a PIN is set (`GetPinState`), the PIN rules (`GetPinRules`), the policy in force with what the administrator manages (`GetEffectivePolicy`) the user's own layer (`GetUserPolicy`), and the websites for which the person has a passkey in the TPM (`ListPasskeyWebsites`) |
| `statusJson`, `pinJson`, `rulesJson`, `policyJson`, `userPolicy` | What `refresh()` read, as JSON for QML (`null` when one could not be read) and the user's layer as TOML text |
| `websitesJson` | The names of those websites, which the page shows because a reset deletes their passkeys; `null` when the Agent could not say, which is not the same as none |
| `setUserPolicyText(text)` | Writes the user's own layer (`SetUserPolicy`); the Agent refuses what the administrator forbids |
| `setPin(newPin)`, `changePin(currentPin, newPin)` | Sets or changes the PIN as `linuxhello-ctl pin` does: the PIN goes over the Agent's PIN socket, never as a D-Bus message (ADR-0021), and is wiped from Linux Hello's own memory after it is sent |
| `pinResult` | How the last PIN change ended: `running`, `success`, or why not |
| `error` | The name of the last error the Agent gave, such as `Denied` or `InvalidPolicy` |

`PasskeyRequest` is for the prompt window, the small window that asks a person to confirm a *passkey*, the key with which they sign in to a website instead of a password. The Agent starts that window when a website asks for a passkey, and it answers these calls only to the window it started ([ADR-0034](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0034-prompt-ui-program.md)). The object is built and tested with a fake Agent. The window that uses it is in [`../linuxhello-prompt/`](../linuxhello-prompt/), and the Agent starts it for each request.

| | What it does |
| :-- | :-- |
| `load()` | Asks the Agent which request waits, and sets `website` to the site's name as the Agent gives it, such as `bank.example` |
| `accountsJson` | The accounts to pick from when several passkeys fit, as a JSON list with `name`, `displayName` and `createdAt`; empty when there is nothing to pick |
| `choose(number)` | Tells the Agent which account the person picked, by its place in the list. It counts once; `chosen` then holds the number, and before that it is `-1`. No touch and no PIN counts before the choice ([ADR-0020](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0020-presence-and-verification.md)) |
| `secondPasskey` | Whether to remind the person to make a second passkey for the website on another device, because its rules ask for one ([ADR-0018](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0018-user-policy-layer.md)). It stops nothing |
| `askMethods()` | Asks the Agent what can answer the request at this moment. `fingerprint` is then true only while the fingerprint reader runs for it, and `pin` when the request takes a PIN, so the window does not ask for a touch that nothing reads |
| `refuse()` | Tells the Agent that the person refused the request that is shown |
| `sendPin(pin)` | Tells the Agent that a PIN follows for the request that is shown, and then sends it on the Agent's PIN socket, never as a D-Bus message ([ADR-0021](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0021-pin-transport.md)) |
| `phase` | How far the request is: empty, `waiting`, `sending`, `sent`, `refused`, or `failed` when nothing waits or the Agent did not take the answer |

`sent` does not mean that the PIN was right. The window decides nothing: the Agent has the TPM check the PIN, and it closes the window when the request ends. Each answer names the request that was shown, so a late answer never reaches the next one.

`Greetd` runs one sign-in through greetd for the greeter, following greetd's protocol ([greetd-ipc(7)](https://man.archlinux.org/man/greetd-ipc.7.en)): greetd passes on each of PAM's questions and lines with its kind, and the greeter answers.

| | What it does |
| :-- | :-- |
| `load()` | Reads the installed desktops (the session files in `/usr/share/wayland-sessions` and `/usr/share/xsessions`, which GDM and SDDM read too) and the people who can sign in (`/etc/passwd`) into `desktopsJson` and `peopleJson` |
| `begin(account)` | Starts a sign-in for an account |
| `answer(text)` | Answers PAM's question, such as the PIN |
| `start(index)` | Asks greetd to start the desktop at `index` once the greeter closes |
| `cancel()` | Ends the sign-in, to start another |
| `phase` | Where the sign-in stands: `idle`, `waiting` (greetd has not replied yet, for example while Linux Hello waits for a finger), `asking`, `refused`, `signed-in`, `started`, `failed` or `no-greetd` |
| `question`, `secret` | PAM's question while `phase` is `asking`, and whether the answer is hidden while typed |
| `linesJson` | PAM's info and error lines of the attempt, such as "Wrong PIN.", as JSON |

It answers PAM's info and error lines itself and stops at each question, so the screen only shows lines and asks questions. The conversation runs on a thread of its own, because PAM may take seconds to reply. It starts no program: greetd starts the desktop.

## How it is built

It uses cxx-qt, a library that lets Rust define objects QML can use. cxx-qt generates glue between Rust and C++ that needs `unsafe` code, so one module, `src/bridge.rs`, holds only the bridge declaration and is allowed `unsafe` code (invariant 4 in [AGENTS.md](../../AGENTS.md), `scripts/ci/unsafe-allowlist.txt`). Everything else is safe Rust: `src/fold.rs` turns what the Agent says into the Auth Prompt's state, `src/link.rs` talks to the Agent, `src/greetd.rs` speaks greetd's protocol, `src/sessions.rs` reads the desktops and the people, and `src/greeter.rs` runs the conversation for `Greetd`. The protocol, the desktops and the people are unit-tested, the protocol against a fake greetd on a socket pair.

Because it needs Qt to build, it is in a Cargo workspace of its own with the greeter (`plasma/Cargo.toml`), outside the main one, and CI builds it in its own jobs (`plasma`, `plasma-deny`). On Ubuntu 26.04:

```sh
sudo apt install cargo rustc g++ qt6-base-dev qt6-base-dev-tools qt6-declarative-dev
cd plasma && QMAKE=/usr/lib/qt6/bin/qmake cargo test
```

`cargo build` makes a static library, not yet a plugin. A QML plugin is a shared library that Qt opens when a screen writes `import io.github.LinuxHello.AgentLink`. Qt finds the module through its `qmldir`, a small text file that names the library, and then calls the library's entry point, a C function named `qt_plugin_instance`. Rust hides every function of a shared library it links that is not Rust's own, so a plugin built by Cargo alone lacks that entry point, and every program that finds the module through Qt's import path fails with "Could not resolve 'qt_plugin_instance' function". KDE's lock screen is one of those programs. (A program that adds the directory itself, as the greeter does with `--import`, takes another path in Qt that happens not to need the entry point, which is why the greeter worked before.)

So `build-plugin.sh` links the plugin from the static library with `g++`, exporting exactly the two entry points listed in `exports.map`, and puts it together with its `qmldir` and type description (`plugin.qmltypes`) into a directory any Qt program can import:

```sh
QMAKE=/usr/lib/qt6/bin/qmake bash plasma/linuxhello-plasma/build-plugin.sh
# prints plasma/target/release/qml/io/github/LinuxHello/AgentLink
```

It refuses a plugin that exports anything else. `tests/plugin-loads.sh` runs it and then loads the module the way the lock screen does, through the `QML_IMPORT_PATH` environment variable alone; CI runs that test in the `plasma` job. `scripts/prototype/install.sh --greeter` installs the module into `/usr/lib/linuxhello/qml`.
