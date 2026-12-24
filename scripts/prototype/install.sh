#!/usr/bin/env bash
# Installs the Linux Hello prototype on this machine: the Agent, the TPM provider, the CLI and the
# PAM module, and adds Linux Hello to the PAM stack of sudo (and, with --lock-screen, of the Plasma
# lock screen; with --console, of the text console's login; with --greeter, Linux Hello's own login
# screen for greetd). Read docs/prototype.md first.
#
#   scripts/prototype/install.sh                 build, install, enable for sudo
#   scripts/prototype/install.sh --lock-screen   also enable for the Plasma lock screen (/etc/pam.d/kde),
#                                                and keep KDE's own fingerprint and face services off
#                                                the reader and the camera (kde-fingerprint, kde-face)
#   scripts/prototype/install.sh --console       also enable for login on a text console (/etc/pam.d/login)
#   scripts/prototype/install.sh --greeter       also install the Linux Hello Greeter, the login screen
#                                                for greetd, and enable for greetd's login (/etc/pam.d/login)
#   scripts/prototype/install.sh --face          switch on the face helper, which runs Howdy with the camera
#   scripts/prototype/install.sh --settings      also install Linux Hello's page in System Settings
#   scripts/prototype/install.sh --passkeys      also install the virtual security key that browsers see and
#                                                the window that asks you to confirm a passkey (#723)
#   scripts/prototype/install.sh --no-build      install what target/ already holds
#
# It changes the machine: it creates two system users, installs files under /usr, /etc and /var,
# loads AppArmor profiles, enables and starts systemd units, and edits /etc/pam.d/sudo (and kde, login,
# and with --greeter /etc/greetd/config.toml), keeping a copy of each original next to it.
# scripts/prototype/uninstall.sh undoes all of it.
# Keep a root shell open while you try it: `sudo -s` in another terminal.
#
# Needs: Ubuntu 24.04 or 26.04 with AppArmor, systemd and a TPM 2.0 (/dev/tpmrm0); cargo with the
# x86_64-unknown-linux-musl target; the TSS2 runtime libraries (the script names the packages if
# they are missing); for --greeter, greetd, cage and Qt 6; for --settings, Qt 6 and KDE's KCMUtils;
# for --passkeys, Qt 6 and the kernel module uhid (the script names the packages).
# Idempotent: running it again reinstalls and leaves one Linux Hello line per PAM file.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD

lock=no
console=no
greeter=no
face=no
settings=no
passkeys=no
build=yes
for arg in "$@"; do
  case "$arg" in
    --lock-screen) lock=yes ;;
    --console) console=yes ;;
    --greeter) greeter=yes ;;
    --face) face=yes ;;
    --settings) settings=yes ;;
    --passkeys) passkeys=yes ;;
    --no-build) build=no ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

die() { echo "install: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

# The line every PAM file gets, and the marker that finds it again.
MARK="# linux-hello prototype"
# module_unknown=ignore: a module that cannot be loaded (a library upgrade that broke it) must not end
# the stack, or nobody could sign in to sudo or the console (#359).
# The lock screen's PAM files: lock_screen_prepare_kde and lock_screen_block_kde_services.
# shellcheck source=scripts/prototype/lock-screen-pam.sh
source "$root/scripts/prototype/lock-screen-pam.sh"
pam_line() { printf 'auth [success=done authinfo_unavail=ignore module_unknown=ignore default=die] pam_linuxhello.so context=%s %s\n' "$1" "$MARK"; }

# What to tell a person whose PAM file already loads the module from a line this script did not
# write: in practice the linuxhello packages' (#445).
foreign_pam_line_message() {
  printf '%s already loads pam_linuxhello.so from a line this script did not write:\n  %s\n' "$1" \
    "$(grep -E '^[[:space:]]*[^#[:space:]].*pam_linuxhello\.so' "$1" | grep -vF "$MARK" | head -1)"
  printf 'With a second line the module would ask for the PIN twice. If the linuxhello packages are installed,\n'
  printf 'remove them first (sudo apt remove libpam-linuxhello linuxhello); otherwise take that line out, then run this again.'
}

[[ $EUID -ne 0 ]] || die "run as your own user, not root; the script asks sudo for each change"
[[ -c /dev/tpmrm0 ]] || die "no TPM (/dev/tpmrm0): Linux Hello keeps the PIN key in the TPM"
[[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]] || die "AppArmor is not enabled; the Agent refuses to start without its profile in enforce mode"
command -v systemctl >/dev/null || die "systemd is needed"
[[ -f /etc/pam.d/sudo ]] || die "/etc/pam.d/sudo not found"
if [[ $lock == yes ]]; then [[ -f /etc/pam.d/kde || -f /usr/lib/pam.d/kde ]] || die "no PAM service kde in /etc/pam.d or /usr/lib/pam.d: is Plasma's lock screen installed?"; fi
if [[ $console == yes ]]; then [[ -f /etc/pam.d/login ]] || die "/etc/pam.d/login not found"; fi
# Before anything changes: no PAM file this run touches may already load the module from a line
# another installer wrote, or the module would run twice there (#445).
pam_files=(/etc/pam.d/sudo)
[[ $lock == yes ]] && pam_files+=(/etc/pam.d/kde)
[[ $console == yes || $greeter == yes ]] && pam_files+=(/etc/pam.d/login /etc/pam.d/greetd)
for f in "${pam_files[@]}"; do
  [[ -f "$f" ]] || continue
  status=0
  awk -v line=x -v mark="$MARK" -f "$root/scripts/prototype/pam-insert.awk" "$f" >/dev/null || status=$?
  [[ $status -ne 4 ]] || die "$(foreign_pam_line_message "$f")"
done
greeter_packages="greetd cage qt6-base-dev qt6-base-dev-tools qt6-declarative-dev qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-templates qml6-module-qtquick-window"
if [[ $greeter == yes ]]; then
  [[ -f /etc/greetd/config.toml ]] && command -v cage >/dev/null && [[ -x /usr/lib/qt6/bin/qmake ]] \
    || die "--greeter needs greetd, cage and Qt 6: sudo apt install $greeter_packages"
  [[ -f /etc/pam.d/greetd ]] || die "/etc/pam.d/greetd not found"
fi

passkeys_packages="qt6-base-dev qt6-base-dev-tools qt6-declarative-dev qt6-wayland qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-templates qml6-module-qtquick-window"
if [[ $passkeys == yes ]]; then
  [[ -x /usr/lib/qt6/bin/qmake ]] || die "--passkeys needs Qt 6: sudo apt install $passkeys_packages"
  modinfo uhid >/dev/null 2>&1 \
    || die "--passkeys needs the kernel module uhid: sudo apt install linux-modules-extra-$(uname -r)"
fi

musl=$root/target/x86_64-unknown-linux-musl/release
rel=$root/target/release
if [[ $build == yes ]]; then
  step "building (release): the Agent and the CLI static, the provider and the PAM module for this system"
  cargo build --release --target x86_64-unknown-linux-musl -p linuxhello-agent -p linuxhello-ctl -p linuxhello-face-helper -p linuxhello-kpxc-bridge
  cargo build --release -p linuxhello-tpm-provider -p pam-linuxhello
fi
plasma=$root/plasma/target/release
settings_packages="g++ pkg-config qt6-base-dev qt6-base-dev-tools qt6-declarative-dev libkf6kcmutils-dev libkf6coreaddons-dev qml6-module-org-kde-kcmutils qml6-module-org-kde-kirigami"
if [[ $settings == yes ]]; then
  [[ -x /usr/lib/qt6/libexec/moc && -f /usr/include/KF6/KCMUtilsQuick/KQuickConfigModule ]] \
    || die "--settings needs Qt 6 and KDE's KCMUtils: sudo apt install $settings_packages"
fi
if [[ $settings == yes && $build == yes ]]; then
  step "building (release): Linux Hello's System Settings page and the Agent Link plugin"
  bash "$root/plasma/kcm/build-kcm.sh" >/dev/null
  QMAKE=/usr/lib/qt6/bin/qmake bash "$root/plasma/linuxhello-plasma/build-plugin.sh" >/dev/null
fi
if [[ $greeter == yes && $build == yes ]]; then
  step "building (release): the greeter and the Agent Link plugin, against this system's Qt"
  (cd "$root/plasma" && QMAKE=/usr/lib/qt6/bin/qmake cargo build --release)
  QMAKE=/usr/lib/qt6/bin/qmake bash "$root/plasma/linuxhello-plasma/build-plugin.sh" >/dev/null
fi
if [[ $passkeys == yes && $build == yes ]]; then
  step "building (release): the virtual security key, the passkey window and the Agent Link plugin"
  cargo build --release --target x86_64-unknown-linux-musl -p linuxhello-ctap
  (cd "$root/plasma" && QMAKE=/usr/lib/qt6/bin/qmake cargo build --release -p linuxhello-prompt)
  QMAKE=/usr/lib/qt6/bin/qmake bash "$root/plasma/linuxhello-plasma/build-plugin.sh" >/dev/null
fi
if [[ $passkeys == yes ]]; then
  for f in "$musl/linuxhello-ctap" "$plasma/linuxhello-prompt" "$plasma/qml/io/github/LinuxHello/AgentLink/qmldir"; do
    [[ -f "$f" ]] || die "$f not found (run without --no-build)"
  done
fi
for f in "$musl/linuxhello-agent" "$musl/linuxhello-ctl" "$musl/linuxhello-face-helper" "$musl/linuxhello-kpxc-bridge" "$rel/linuxhello-tpm-provider" "$rel/libpam_linuxhello.so"; do
  [[ -f "$f" ]] || die "$f not found (run without --no-build)"
done
if ldd "$rel/linuxhello-tpm-provider" | grep -q "not found"; then
  ldd "$rel/linuxhello-tpm-provider" | grep "not found" >&2
  die "the TPM provider needs the TSS2 runtime libraries named above (apt search libtss2 finds their packages)"
fi

step "installing the services (the same files and places a package would use)"
sec=$root/security
sudo systemd-sysusers "$sec/systemd/linuxhello.sysusers"
# An earlier install put the Agent's user in the group of the TPM device; sysusers never removes a
# member. The Agent reaches the TPM only through the provider's socket (R-09, #351).
if id -nG linuxhello 2>/dev/null | tr ' ' '\n' | grep -qx tss; then sudo gpasswd -d linuxhello tss >/dev/null; fi
sudo install -D -m755 "$musl/linuxhello-agent" /usr/libexec/linuxhello/linuxhello-agent
sudo install -D -m755 "$rel/linuxhello-tpm-provider" /usr/libexec/linuxhello/linuxhello-tpm-provider
sudo install -D -m755 "$musl/linuxhello-face-helper" /usr/libexec/linuxhello/linuxhello-face-helper
sudo install -D -m755 "$musl/linuxhello-kpxc-bridge" /usr/libexec/linuxhello/linuxhello-kpxc-bridge
sudo install -D -m755 "$musl/linuxhello-ctl" /usr/bin/linuxhello-ctl
sudo install -D -m644 "$root/plasma/autostart/linuxhello-notify.desktop" /etc/xdg/autostart/linuxhello-notify.desktop
sudo install -D -m644 "$sec/dbus/io.github.LinuxHello.Agent1.conf" /usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf
sudo install -D -m644 "$sec/dbus/io.github.LinuxHello.Agent1.service" /usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service
sudo install -m644 "$sec/apparmor/linuxhello-agent" /etc/apparmor.d/linuxhello-agent
sudo install -m644 "$sec/apparmor/linuxhello-tpm-provider" /etc/apparmor.d/linuxhello-tpm-provider
sudo install -m644 "$sec/apparmor/linuxhello-kpxc-bridge" /etc/apparmor.d/linuxhello-kpxc-bridge
sudo install -m644 "$sec/apparmor/linuxhello-face-helper" /etc/apparmor.d/linuxhello-face-helper
sudo install -m644 "$sec/apparmor/linuxhello-face-enrol" /etc/apparmor.d/linuxhello-face-enrol
# Ubuntu 24.04 has polkit 124, which cannot name the caller's unit: it has rules of its own (#666).
rules=$sec/polkit
if [[ "$(. /etc/os-release && echo "$ID $VERSION_ID")" == "ubuntu 24.04" ]]; then rules=$rules/ubuntu-24.04; fi
sudo install -D -m644 "$rules/50-linuxhello-agent.rules" /etc/polkit-1/rules.d/50-linuxhello-agent.rules
# Only the Agent may start the KeePassXC bridge, which opens the person's passkey file (#674).
sudo install -D -m644 "$rules/52-linuxhello-kpxc-bridge.rules" /etc/polkit-1/rules.d/52-linuxhello-kpxc-bridge.rules
sudo install -D -m644 "$sec/polkit/io.github.LinuxHello.policy" /usr/share/polkit-1/actions/io.github.LinuxHello.policy
sudo install -m644 "$sec/systemd/linuxhello-agent.service" /usr/lib/systemd/system/linuxhello-agent.service
sudo install -m644 "$sec/systemd/linuxhello-tpm-provider.service" /usr/lib/systemd/system/linuxhello-tpm-provider.service
sudo install -m644 "$sec/systemd/linuxhello-kpxc-bridge@.socket" "/usr/lib/systemd/system/linuxhello-kpxc-bridge@.socket"
sudo install -m644 "$sec/systemd/linuxhello-kpxc-bridge@.service" "/usr/lib/systemd/system/linuxhello-kpxc-bridge@.service"
sudo install -m644 "$sec/systemd/linuxhello-face.socket" /usr/lib/systemd/system/linuxhello-face.socket
sudo install -m644 "$sec/systemd/linuxhello-face@.service" "/usr/lib/systemd/system/linuxhello-face@.service"
sudo install -m644 "$sec/systemd/linuxhello-face-enrol.socket" /usr/lib/systemd/system/linuxhello-face-enrol.socket
sudo install -m644 "$sec/systemd/linuxhello-face-enrol@.service" "/usr/lib/systemd/system/linuxhello-face-enrol@.service"
security_dir=/usr/lib/x86_64-linux-gnu/security
sudo install -D -m644 "$rel/libpam_linuxhello.so" "$security_dir/pam_linuxhello.so"

# The face method: the Agent asks the face helper over its sockets, and systemd runs the helper and
# Howdy in units of their own, with the camera and Howdy's models (#272): one that checks a face and
# writes nothing, one that records and deletes face models (#315). --face switches both sockets on;
# without it the face method is unavailable. An earlier install let Howdy run inside the
# Agent's unit, with a drop-in and an ACL on the models for the Agent's user: both are taken away.
face_dropin=/etc/systemd/system/linuxhello-agent.service.d/50-face-prototype.conf
howdy=/lib/security/howdy
sudo rm -f "$face_dropin"
for models in "$howdy/models" /etc/howdy/models; do
  if [[ -d $models ]] && command -v setfacl >/dev/null; then
    sudo setfacl -R -x u:linuxhello "$models" 2>/dev/null || true
  fi
done
if [[ $face == yes ]]; then
  step "switching the face helper on (--face)"
  [[ -f $howdy/compare.py ]] || echo "   warning: $howdy/compare.py not found: install Howdy first, or the face method stays unavailable"
fi

# --greeter: the account greetd runs the greeter as (`user` of [default_session], `_greetd` on
# Ubuntu) becomes a prompt host, so that the greeter may follow the login attempts root starts
# (ADR-0016, amendment of 2026-11-29). The Agent reads it at start. A later run without --greeter
# keeps it, as it keeps greetd's command; uninstall.sh removes both.
host_dropin=/etc/systemd/system/linuxhello-agent.service.d/50-greeter-prompt-host.conf
if [[ $greeter == yes ]]; then
  greeter_user=$(awk -F= '/^\[/ { section = $0 } section == "[default_session]" && $1 ~ /^[[:space:]]*user[[:space:]]*$/ {
      gsub(/[[:space:]"]/, "", $2); print $2; exit }' /etc/greetd/config.toml)
  [[ -n $greeter_user ]] || greeter_user=_greetd
  printf '%s\n' "$MARK: the greeter's account may follow login attempts" '[Service]' \
    "Environment=LINUXHELLO_PROMPT_HOSTS=$greeter_user" \
    | sudo install -D -m644 /dev/stdin "$host_dropin"
  echo "   $host_dropin: $greeter_user is a prompt host"
fi

# --passkeys: the helper that shows browsers a virtual security key (ADR-0030) and the window in which
# a person confirms a passkey, which only the Agent starts (ADR-0034). The udev rules go in before the
# helper starts: they let its group, and nobody else, open /dev/uhid, and give each key to its owner.
if [[ $passkeys == yes ]]; then
  step "installing the virtual security key and the passkey window (--passkeys)"
  sudo install -D -m755 "$musl/linuxhello-ctap" /usr/libexec/linuxhello/linuxhello-ctap
  sudo install -D -m755 "$plasma/linuxhello-prompt" /usr/libexec/linuxhello/linuxhello-prompt
  sudo install -D -m644 -t /usr/share/linuxhello/prompt "$root"/plasma/linuxhello-prompt/qml/*.qml
  sudo install -D -m644 "$root/plasma/linuxhello-prompt/linuxhello-prompt.desktop" /usr/share/applications/linuxhello-prompt.desktop
  sudo install -D -m644 "$root/plasma/linuxhello-prompt/linuxhello.svg" /usr/share/icons/hicolor/scalable/apps/linuxhello.svg
  sudo install -D -m644 -t /usr/lib/linuxhello/qml/io/github/LinuxHello/AgentLink \
    "$plasma"/qml/io/github/LinuxHello/AgentLink/{libio_github_LinuxHello_AgentLink.so,qmldir,plugin.qmltypes}
  sudo install -m644 "$sec/dbus/io.github.LinuxHello.Ctap1.conf" /usr/share/dbus-1/system.d/io.github.LinuxHello.Ctap1.conf
  sudo install -m644 "$rules/51-linuxhello-prompt.rules" /etc/polkit-1/rules.d/51-linuxhello-prompt.rules
  sudo install -m644 "$sec/apparmor/linuxhello-ctap" /etc/apparmor.d/linuxhello-ctap
  sudo install -m644 "$sec/apparmor/linuxhello-prompt" /etc/apparmor.d/linuxhello-prompt
  sudo install -m644 "$sec/systemd/linuxhello-ctap.service" /usr/lib/systemd/system/linuxhello-ctap.service
  sudo install -m644 "$sec/systemd/linuxhello-prompt@.service" "/usr/lib/systemd/system/linuxhello-prompt@.service"
  sudo install -D -m644 -t /usr/lib/udev/rules.d "$sec"/udev/7[012]-linuxhello-*.rules
  sudo apparmor_parser -r /etc/apparmor.d/linuxhello-ctap /etc/apparmor.d/linuxhello-prompt
  sudo modprobe uhid
  sudo udevadm control --reload
  sudo udevadm trigger --action=add /sys/devices/virtual/misc/uhid
  sudo udevadm settle
fi

step "loading the profiles and starting the services"
sudo apparmor_parser -r /etc/apparmor.d/linuxhello-agent /etc/apparmor.d/linuxhello-tpm-provider /etc/apparmor.d/linuxhello-kpxc-bridge /etc/apparmor.d/linuxhello-face-helper /etc/apparmor.d/linuxhello-face-enrol
sudo systemctl reload dbus
sudo systemctl try-restart polkit || true
sudo systemctl daemon-reload
sudo systemctl enable linuxhello-tpm-provider linuxhello-agent >/dev/null 2>&1
sudo systemctl restart linuxhello-tpm-provider
if [[ $face == yes ]]; then
  sudo systemctl enable --now linuxhello-face.socket linuxhello-face-enrol.socket >/dev/null 2>&1
else
  sudo systemctl disable --now linuxhello-face.socket linuxhello-face-enrol.socket >/dev/null 2>&1 || true
fi
sleep 1
sudo systemctl restart linuxhello-agent
for _ in $(seq 10); do
  busctl --system list --no-pager 2>/dev/null | grep -q '^io.github.LinuxHello.Agent1 ' && break
  sleep 1
done
busctl --system list --no-pager 2>/dev/null | grep -q '^io.github.LinuxHello.Agent1 ' \
  || die "the Agent did not start: journalctl -u linuxhello-agent -u linuxhello-tpm-provider -b"
# Like the face helper: a run without --passkeys switches the virtual key off, and no key stays.
if [[ $passkeys == yes ]]; then
  sudo systemctl enable linuxhello-ctap >/dev/null 2>&1
  sudo systemctl restart linuxhello-ctap || die "the virtual security key did not start: journalctl -u linuxhello-ctap -b"
else
  sudo systemctl disable --now linuxhello-ctap >/dev/null 2>&1 || true
fi

# Adds the Linux Hello line to a PAM file, once, keeping the original as <file>.linuxhello-orig the
# first time. Where it goes is pam-insert.awk's rule: directly before "@include common-auth", so that
# /etc/nologin and the delay after a failure still apply to a Linux Hello sign-in.
add_to_pam() { # file, context
  local file=$1 context=$2
  [[ -f "$file.linuxhello-orig" ]] || sudo cp -p "$file" "$file.linuxhello-orig"
  local line tmp; line=$(pam_line "$context"); tmp=$(mktemp)
  local status=0
  awk -v line="$line" -v mark="$MARK" -f "$root/scripts/prototype/pam-insert.awk" "$file" > "$tmp" || status=$?
  if [[ $status -ne 0 ]]; then
    rm -f "$tmp"
    [[ $status -eq 4 ]] && die "$(foreign_pam_line_message "$file")"
    die "$file has no auth line to put Linux Hello before"
  fi
  sudo install -m644 "$tmp" "$file"
  rm -f "$tmp"
  echo "   $file: $(grep -F "$MARK" "$file")"
}

step "adding Linux Hello to PAM (the account password keeps working after it)"
add_to_pam /etc/pam.d/sudo sudo
if [[ $lock == yes ]]; then
  lock_screen_prepare_kde || die "no PAM service kde to add Linux Hello to"
  add_to_pam /etc/pam.d/kde unlock
  lock_screen_block_kde_services "$root/crates/pam-linuxhello/pam.d/kde-unavailable"
  lock_screen_show_prompt
fi
if [[ $console == yes ]]; then add_to_pam /etc/pam.d/login login; fi
# greetd's PAM file includes login on Ubuntu; then the line goes there, once, as for --console.
if [[ $greeter == yes ]]; then
  if grep -qE '^[[:space:]]*(@include|auth[[:space:]]+(include|substack))[[:space:]]+login([[:space:]]|$)' /etc/pam.d/greetd; then
    add_to_pam /etc/pam.d/login login
  else
    add_to_pam /etc/pam.d/greetd login
  fi
fi

# The Linux Hello Greeter: the program, the Agent Link plugin and the Auth Prompt under
# /usr/lib/linuxhello/qml, the window's QML files, and greetd told to run it under cage as its own
# user. greetd starts the chosen desktop; the greeter starts no program (ADR-0028, amendment of
# 2026-11-22).
if [[ $greeter == yes ]]; then
  step "installing the Linux Hello Greeter for greetd"
  # build-plugin.sh put the Agent Link's plugin, qmldir and type description together here.
  module=$plasma/qml/io/github/LinuxHello/AgentLink
  [[ -f "$plasma/linuxhello-greeter" && -f "$module/libio_github_LinuxHello_AgentLink.so" && -f "$module/qmldir" ]] \
    || die "the greeter or the Agent Link is not built (run without --no-build)"
  qml=/usr/lib/linuxhello/qml/io/github/LinuxHello
  sudo install -D -m755 "$plasma/linuxhello-greeter" /usr/bin/linuxhello-greeter
  sudo install -D -m644 -t "$qml/AgentLink" "$module/libio_github_LinuxHello_AgentLink.so" "$module/qmldir" "$module/plugin.qmltypes"
  sudo install -D -m644 -t "$qml/AuthPrompt" "$root"/plasma/auth-prompt/io/github/LinuxHello/AuthPrompt/*
  sudo install -D -m644 -t /usr/share/linuxhello/greeter "$root"/plasma/linuxhello-greeter/qml/*
  config=/etc/greetd/config.toml
  [[ -f "$config.linuxhello-orig" ]] || sudo cp -p "$config" "$config.linuxhello-orig"
  tmp=$(mktemp)
  awk -v mark="$MARK" '
    /^\[/ { section = $0 }
    section == "[default_session]" && $1 == "command" && !done {
      # greetd reads no comment after a value, so the marker has a line of its own.
      print mark ": greetd runs the Linux Hello Greeter"
      print "command = \"cage -s -- linuxhello-greeter\""; done = 1; next
    }
    index($0, mark) { next }
    { print }
    END { if (!done) exit 3 }' "$config" > "$tmp" \
    || { rm -f "$tmp"; die "$config has no command in [default_session]"; }
  sudo install -m644 "$tmp" "$config"
  rm -f "$tmp"
  echo "   $config: $(grep -A1 -F "$MARK" "$config" | tail -1)"
  if systemctl is-enabled --quiet greetd 2>/dev/null; then
    greeter_next="  sudo systemctl restart greetd     show the new login screen (ends the sessions greetd runs)"
  elif [[ -e /etc/systemd/system/display-manager.service ]]; then
    dm=$(basename "$(readlink -f /etc/systemd/system/display-manager.service)")
    greeter_next="  sudo systemctl disable $dm && sudo systemctl enable greetd && sudo reboot
                                    make greetd the login screen instead of $dm"
  else
    sudo systemctl enable greetd >/dev/null 2>&1
    greeter_next="  sudo systemctl start greetd       show the new login screen"
  fi
fi

# --settings: the page's plugin where System Settings looks for pages, and the Agent Link in Qt's
# own QML folder: System Settings sets no QML import path of its own (spike 0450).
if [[ $settings == yes ]]; then
  step "installing Linux Hello's page in System Settings"
  page=$root/plasma/target/kcm/plasma/kcms/systemsettings/kcm_linuxhello.so
  module=$plasma/qml/io/github/LinuxHello/AgentLink
  [[ -f $page && -f "$module/qmldir" ]] || die "the page or the Agent Link is not built (run without --no-build)"
  sudo install -D -m644 -t "$(/usr/lib/qt6/bin/qtpaths --query QT_INSTALL_PLUGINS)/plasma/kcms/systemsettings" "$page"
  sudo install -D -m644 -t "$(/usr/lib/qt6/bin/qtpaths --query QT_INSTALL_QML)/io/github/LinuxHello/AgentLink" \
    "$module/libio_github_LinuxHello_AgentLink.so" "$module/qmldir" "$module/plugin.qmltypes"
  echo "   System Settings > System > Linux Hello (or: kcmshell6 kcm_linuxhello)"
fi

cat <<'EOF'

Installed. Next:

  linuxhello-ctl pin set        set your PIN (it is kept by the TPM)
  sudo -k; sudo true            try it: type the PIN, or press Enter for your password
  linuxhello-ctl status         what Linux Hello says about your account

Undo everything with scripts/prototype/uninstall.sh. See docs/prototype.md.
EOF
if [[ $passkeys == yes ]]; then
  printf '\nPasskeys: set a PIN first, then choose "security key" when a website offers to make a passkey.\n'
fi
if [[ $greeter == yes ]]; then printf '\nThe greeter is installed. To use it:\n\n%s\n' "$greeter_next"; fi
