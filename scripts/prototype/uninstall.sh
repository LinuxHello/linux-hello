#!/usr/bin/env bash
# Removes the Linux Hello prototype that scripts/prototype/install.sh installed: the Linux Hello
# lines in /etc/pam.d/sudo, kde, login and greetd first, then greetd's own command, then the
# services, the greeter and their files. The lock screen's kde-fingerprint and kde-face files and a
# copy of kde that install.sh made go too (scripts/prototype/lock-screen-pam.sh).
#
#   scripts/prototype/uninstall.sh            remove; keep the PIN records in /var/lib/linuxhello
#   scripts/prototype/uninstall.sh --purge    also delete /var/lib/linuxhello (the PIN key blobs
#                                             and the lockout record; a PIN set later starts afresh)
#
# The PAM lines go first, so that sudo never points at a module that is gone. Each PAM file keeps
# everything else as it is now; the copy install.sh made (<file>.linuxhello-orig) is removed only
# when the file then equals it again.
set -euo pipefail

purge=no
for arg in "$@"; do
  case "$arg" in
    --purge) purge=yes ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
[[ $EUID -ne 0 ]] || { echo "run as your own user, not root" >&2; exit 1; }

MARK="# linux-hello prototype"
# shellcheck source=scripts/prototype/lock-screen-pam.sh
source "$(dirname "$0")/lock-screen-pam.sh"
for file in /etc/pam.d/sudo /etc/pam.d/kde /etc/pam.d/login /etc/pam.d/greetd; do
  [[ -f "$file" ]] || continue
  if grep -qF "$MARK" "$file"; then
    tmp=$(mktemp)
    grep -vF "$MARK" "$file" > "$tmp"
    sudo install -m644 "$tmp" "$file"
    rm -f "$tmp"
    echo "removed the Linux Hello line from $file"
  fi
  if [[ -f "$file.linuxhello-orig" ]] && sudo cmp -s "$file" "$file.linuxhello-orig"; then
    sudo rm -f "$file.linuxhello-orig"
  fi
done
lock_screen_uninstall

# greetd gets its own command back (what install.sh --greeter replaced); a running greetd keeps the
# greeter on screen until it restarts.
config=/etc/greetd/config.toml
if [[ -f "$config.linuxhello-orig" ]] && grep -qF "$MARK" "$config"; then
  sudo cp -p "$config.linuxhello-orig" "$config"
  sudo rm -f "$config.linuxhello-orig"
  echo "gave greetd its own command back in $config (sudo systemctl restart greetd shows it)"
fi
# What install.sh --passkeys added. The helper stops first, and every virtual key goes with it; a
# profile is never unloaded while its program still runs.
sudo systemctl disable --now linuxhello-ctap >/dev/null 2>&1 || true
sudo systemctl stop 'linuxhello-prompt@*.service' >/dev/null 2>&1 || true
if [[ -n $(systemctl list-units --state=active,activating,deactivating --no-legend --plain linuxhello-ctap.service 'linuxhello-prompt@*.service') ]]; then
  echo "the virtual security key or its window is still running; stopped before unloading its AppArmor profile. Run this script again." >&2
  exit 1
fi
sudo apparmor_parser -R /etc/apparmor.d/linuxhello-ctap 2>/dev/null || true
sudo apparmor_parser -R /etc/apparmor.d/linuxhello-prompt 2>/dev/null || true
sudo rm -f /usr/libexec/linuxhello/linuxhello-ctap /usr/libexec/linuxhello/linuxhello-prompt \
  /etc/apparmor.d/linuxhello-ctap /etc/apparmor.d/linuxhello-prompt \
  /etc/polkit-1/rules.d/51-linuxhello-prompt.rules \
  /usr/share/applications/linuxhello-prompt.desktop /usr/share/icons/hicolor/scalable/apps/linuxhello.svg \
  /usr/share/dbus-1/system.d/io.github.LinuxHello.Ctap1.conf \
  /usr/lib/systemd/system/linuxhello-ctap.service /usr/lib/systemd/system/linuxhello-prompt@.service
if compgen -G '/usr/lib/udev/rules.d/7[012]-linuxhello-*.rules' >/dev/null; then
  sudo rm -f /usr/lib/udev/rules.d/7[012]-linuxhello-*.rules
  # Without the rule udev leaves /dev/uhid as it is, so it is given back to root here.
  sudo udevadm control --reload
  if [[ -c /dev/uhid ]]; then sudo chown root:root /dev/uhid; sudo chmod 600 /dev/uhid; fi
fi
sudo rm -rf /usr/lib/linuxhello/qml /usr/share/linuxhello/greeter /usr/share/linuxhello/prompt
# What install.sh --settings added: the System Settings page and the Agent Link in Qt's own folders.
if [[ -x /usr/lib/qt6/bin/qtpaths ]]; then
  sudo rm -f "$(/usr/lib/qt6/bin/qtpaths --query QT_INSTALL_PLUGINS)/plasma/kcms/systemsettings/kcm_linuxhello.so"
  sudo rm -rf "$(/usr/lib/qt6/bin/qtpaths --query QT_INSTALL_QML)/io/github/LinuxHello"
fi
sudo rm -f /usr/bin/linuxhello-greeter
sudo rmdir /usr/lib/linuxhello /usr/share/linuxhello 2>/dev/null || true

sudo systemctl disable --now linuxhello-agent linuxhello-tpm-provider linuxhello-face.socket linuxhello-face-enrol.socket >/dev/null 2>&1 || true
# Stopping the sockets does not end a face check or recording that is already running. Stop every
# instance of the face units too, and leave the profiles loaded if one is still active: unloading
# them would leave a root helper and Howdy running unconfined.
# The bridge's sockets and a bridge that is answering; the person's passkey file stays where it is.
sudo systemctl stop 'linuxhello-kpxc-bridge@*.socket' 'linuxhello-kpxc-bridge@*.service' >/dev/null 2>&1 || true
sudo systemctl stop 'linuxhello-face@*.service' 'linuxhello-face-enrol@*.service' >/dev/null 2>&1 || true
if [[ -n $(systemctl list-units --state=active,activating,deactivating --no-legend --plain 'linuxhello-face@*.service' 'linuxhello-face-enrol@*.service') ]]; then
  echo "a face check is still running; stopped before unloading the AppArmor profiles. Run this script again." >&2
  exit 1
fi
# What install.sh --face added: the unit's drop-in and the ACL on Howdy's models.
sudo rm -f /etc/systemd/system/linuxhello-agent.service.d/50-face-prototype.conf
# What install.sh --greeter added: the greeter's account as a prompt host.
sudo rm -f /etc/systemd/system/linuxhello-agent.service.d/50-greeter-prompt-host.conf
sudo rmdir /etc/systemd/system/linuxhello-agent.service.d 2>/dev/null || true
for models in /lib/security/howdy/models /etc/howdy/models; do
  if [[ -d $models ]] && command -v setfacl >/dev/null; then
    sudo setfacl -R -x u:linuxhello "$models" 2>/dev/null || true
  fi
done
sudo apparmor_parser -R /etc/apparmor.d/linuxhello-agent /etc/apparmor.d/linuxhello-tpm-provider /etc/apparmor.d/linuxhello-kpxc-bridge /etc/apparmor.d/linuxhello-face-helper /etc/apparmor.d/linuxhello-face-enrol 2>/dev/null || true
sudo rm -f /usr/lib/x86_64-linux-gnu/security/pam_linuxhello.so \
  /usr/libexec/linuxhello/linuxhello-agent /usr/libexec/linuxhello/linuxhello-tpm-provider \
  /usr/libexec/linuxhello/linuxhello-face-helper /etc/apparmor.d/linuxhello-face-helper \
  /usr/libexec/linuxhello/linuxhello-kpxc-bridge /etc/apparmor.d/linuxhello-kpxc-bridge \
  /etc/polkit-1/rules.d/52-linuxhello-kpxc-bridge.rules \
  /usr/lib/systemd/system/linuxhello-kpxc-bridge@.socket /usr/lib/systemd/system/linuxhello-kpxc-bridge@.service \
  /etc/apparmor.d/linuxhello-face-enrol \
  /usr/lib/systemd/system/linuxhello-face.socket /usr/lib/systemd/system/linuxhello-face@.service \
  /usr/lib/systemd/system/linuxhello-face-enrol.socket /usr/lib/systemd/system/linuxhello-face-enrol@.service \
  /usr/bin/linuxhello-ctl /etc/xdg/autostart/linuxhello-notify.desktop \
  /usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf \
  /usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service \
  /etc/apparmor.d/linuxhello-agent /etc/apparmor.d/linuxhello-tpm-provider \
  /etc/polkit-1/rules.d/50-linuxhello-agent.rules \
  /usr/share/polkit-1/actions/io.github.LinuxHello.policy \
  /usr/lib/systemd/system/linuxhello-agent.service /usr/lib/systemd/system/linuxhello-tpm-provider.service
sudo rmdir /usr/libexec/linuxhello 2>/dev/null || true
sudo systemctl daemon-reload
sudo systemctl reload dbus
if [[ $purge == yes ]]; then
  sudo rm -rf /var/lib/linuxhello
  echo "deleted /var/lib/linuxhello"
fi
echo "Linux Hello is removed. The system users linuxhello and linuxhello-tpm stay; userdel removes them."
