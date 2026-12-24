#!/usr/bin/env bash
# Checks the packages that build-debs.sh made, without installing them: each holds the files it
# must, every file under /etc is a conffile, the programs are executable and nothing else is,
# nothing is owned by anyone but root, the versions agree, and the PAM module's package depends on
# the services' package of the same version. Needs dpkg-deb.
#
#   packaging/deb/test-debs.sh <dir with the .deb files>
# shellcheck disable=SC2015 # ok and bad always succeed, so "A && ok || bad" is an if-then-else here
set -uo pipefail
dir="${1:?usage: test-debs.sh <dir>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }

one() { # package: the only .deb of that package in dir
  local f=("$dir/$1"_*_amd64.deb)
  [[ ${#f[@]} -eq 1 && -f "${f[0]}" ]] && echo "${f[0]}"
}

lib=usr/libexec/linuxhello
units=usr/lib/systemd/system
polkit=usr/share/polkit-1
qml=usr/lib/x86_64-linux-gnu/qt6/qml/io/github/LinuxHello
declare -A must=(
  [linuxhello-desktop]="usr/share/doc/linuxhello-desktop/copyright"
  [linuxhello]="$lib/linuxhello-agent $lib/linuxhello-tpm-provider $lib/linuxhello-face-helper $lib/linuxhello-kpxc-bridge usr/bin/linuxhello-ctl $units/linuxhello-agent.service $units/linuxhello-tpm-provider.service $units/linuxhello-kpxc-bridge@.socket $units/linuxhello-kpxc-bridge@.service $units/linuxhello-face.socket $units/linuxhello-face@.service $units/linuxhello-face-enrol.socket $units/linuxhello-face-enrol@.service usr/lib/sysusers.d/linuxhello.conf etc/apparmor.d/linuxhello-agent etc/apparmor.d/linuxhello-tpm-provider etc/apparmor.d/linuxhello-kpxc-bridge etc/apparmor.d/linuxhello-face-helper etc/apparmor.d/linuxhello-face-enrol usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service $polkit/rules.d/50-linuxhello-agent.rules $polkit/rules.d/52-linuxhello-kpxc-bridge.rules $polkit/actions/io.github.LinuxHello.policy etc/xdg/autostart/linuxhello-notify.desktop usr/share/doc/linuxhello/copyright"
  [libpam-linuxhello]="usr/lib/x86_64-linux-gnu/security/pam_linuxhello.so usr/sbin/linuxhello-pam usr/share/linuxhello/pam/pam-insert.awk usr/share/linuxhello/pam/lock-screen-pam.sh usr/share/linuxhello/pam/kde-unavailable usr/share/doc/libpam-linuxhello/copyright"
  [linuxhello-passkeys]="$lib/linuxhello-ctap $lib/linuxhello-prompt usr/share/linuxhello/prompt/Main.qml usr/share/linuxhello/prompt/Prompt.qml usr/share/linuxhello/prompt/KeepsKeyboard.qml usr/share/dbus-1/system.d/io.github.LinuxHello.Ctap1.conf $polkit/rules.d/51-linuxhello-prompt.rules etc/apparmor.d/linuxhello-ctap etc/apparmor.d/linuxhello-prompt $units/linuxhello-ctap.service $units/linuxhello-prompt@.service usr/lib/udev/rules.d/70-linuxhello-uhid.rules usr/lib/udev/rules.d/71-linuxhello-session-key.rules usr/lib/udev/rules.d/72-linuxhello-uhid-input.rules usr/share/applications/linuxhello-prompt.desktop usr/share/doc/linuxhello-passkeys/copyright"
  [linuxhello-qml]="$qml/AgentLink/qmldir $qml/AgentLink/plugin.qmltypes $qml/AgentLink/libio_github_LinuxHello_AgentLink.so usr/share/icons/hicolor/scalable/apps/linuxhello.svg usr/share/doc/linuxhello-qml/copyright"
  [linuxhello-setup]="usr/bin/linuxhello-setup usr/share/linuxhello/setup/Main.qml usr/share/linuxhello/setup/FirstRun.qml usr/share/linuxhello/setup/Setup.qml usr/share/linuxhello/setup/KeepsKeyboard.qml usr/share/linuxhello/setup/setup.js usr/share/linuxhello/setup/pin.js usr/share/linuxhello/setup/fingers.js usr/share/linuxhello/setup/face.js usr/share/applications/linuxhello-setup.desktop etc/xdg/autostart/linuxhello-setup-first-run.desktop usr/share/doc/linuxhello-setup/copyright"
  [linuxhello-greeter]="usr/bin/linuxhello-greeter usr/sbin/linuxhello-greetd usr/lib/linuxhello/qml/io/github/LinuxHello/AuthPrompt/qmldir usr/lib/linuxhello/qml/io/github/LinuxHello/AuthPrompt/AuthPrompt.qml usr/share/linuxhello/greeter/Main.qml usr/share/linuxhello/greeter/Greeter.qml usr/share/linuxhello/greeter/greeter.js usr/share/doc/linuxhello-greeter/copyright"
  [linuxhello-settings]="usr/lib/x86_64-linux-gnu/qt6/plugins/plasma/kcms/systemsettings/kcm_linuxhello.so usr/share/doc/linuxhello-settings/copyright"
)
executables="$lib/linuxhello-agent $lib/linuxhello-tpm-provider $lib/linuxhello-face-helper $lib/linuxhello-kpxc-bridge $lib/linuxhello-ctap $lib/linuxhello-prompt usr/bin/linuxhello-ctl usr/bin/linuxhello-greeter usr/bin/linuxhello-setup usr/sbin/linuxhello-pam usr/sbin/linuxhello-greetd"

services="$(one linuxhello)" || { bad "the services package is there" "no single linuxhello_*.deb in $dir"; echo "$pass passed, $fail failed"; exit 1; }
version="$(dpkg-deb --field "$services" Version)"

# The settings page needs Plasma 6, which Ubuntu 24.04 does not have.
packages="linuxhello libpam-linuxhello linuxhello-passkeys linuxhello-qml linuxhello-greeter linuxhello-setup linuxhello-desktop"
[[ $version == *~ubuntu24.04 ]] || packages="$packages linuxhello-settings"
for pkg in $packages; do
  deb="$(one "$pkg")" || { bad "$pkg is there" "no single ${pkg}_*.deb"; continue; }
  listing="$(dpkg-deb --contents "$deb")"
  paths="$(awk '{print $6}' <<<"$listing" | sed 's#^\./##')"
  missing=""
  for f in ${must[$pkg]}; do grep -qxF "$f" <<<"$paths" || missing="$missing $f"; done
  [[ -z "$missing" ]] && ok "$pkg holds every file it must" || bad "$pkg holds every file it must" "missing$missing"

  owners="$(awk '$2 != "root/root" {print $6}' <<<"$listing")"
  [[ -z "$owners" ]] && ok "$pkg: every file belongs to root" || bad "$pkg: every file belongs to root" "$owners"

  wrong=""
  while read -r mode _ _ _ _ path; do
    [[ $mode == -* ]] || continue
    path="${path#./}"
    if grep -qwF "$path" <<<"$executables"; then want=-rwxr-xr-x; else want=-rw-r--r--; fi
    [[ $mode == "$want" ]] || wrong="$wrong $path($mode)"
  done <<<"$listing"
  [[ -z "$wrong" ]] && ok "$pkg: programs are 0755, every other file 0644" || bad "$pkg: programs are 0755, every other file 0644" "$wrong"

  etc="$(grep '^etc/' <<<"$paths" | grep -v '/$' | sed 's#^#/#' | sort)"
  conf="$(dpkg-deb --ctrl-tarfile "$deb" | tar -xOf - ./conffiles 2>/dev/null | sort)"
  [[ "$etc" == "$conf" ]] && ok "$pkg: every file under /etc is a conffile" || bad "$pkg: every file under /etc is a conffile" "etc: [$etc] conffiles: [$conf]"

  [[ "$(dpkg-deb --field "$deb" Version)" == "$version" ]] && ok "$pkg has version $version" || bad "$pkg has version $version" "$(dpkg-deb --field "$deb" Version)"
  [[ "$(basename "$deb")" == "${pkg}_${version}_amd64.deb" ]] && ok "$pkg: file name matches the control fields" || bad "$pkg: file name matches the control fields" "$(basename "$deb")"
done

pam="$(one libpam-linuxhello)" && {
  dpkg-deb --field "$pam" Depends | grep -qF "linuxhello (= $version)" \
    && ok "the PAM module needs the services of the same version" \
    || bad "the PAM module needs the services of the same version" "$(dpkg-deb --field "$pam" Depends)"
  dpkg-deb --ctrl-tarfile "$pam" | tar -tf - | grep -qx './prerm' \
    && ok "the PAM package has a prerm that takes its lines out of PAM" \
    || bad "the PAM package has a prerm that takes its lines out of PAM" "no prerm"
}
twice="$(for deb in "$dir"/*.deb; do dpkg-deb --contents "$deb" | awk '$1 ~ /^-/ {print $6}'; done | sort | uniq -d)"
[[ -z "$twice" ]] && ok "no file is in two packages" || bad "no file is in two packages" "$twice"
greeter="$(one linuxhello-greeter)" && {
  dpkg-deb --ctrl-tarfile "$greeter" | tar -xOf - ./prerm 2>/dev/null | grep -q 'linuxhello-greetd disable' \
    && ok "the greeter package gives greetd its own login screen back on removal" \
    || bad "the greeter package gives greetd its own login screen back on removal" "no such line in prerm"
}
desktop="$(one linuxhello-desktop)" && {
  needs="$(dpkg-deb --field "$desktop" Depends)"; lacks=""
  for pkg in $packages; do
    case "$pkg" in linuxhello-desktop|linuxhello-qml|linuxhello-greeter) continue ;; esac
    grep -qF "$pkg (= $version)" <<<"$needs" || lacks="$lacks $pkg"
  done
  [[ -z "$lacks" ]] && ok "linuxhello-desktop brings everything but the login screen" || bad "linuxhello-desktop brings everything but the login screen" "$lacks"
  if [[ $version == *~ubuntu24.04 ]]; then
    ! grep -q linuxhello-settings <<<"$needs" && ok "and asks for no settings page on Ubuntu 24.04" || bad "and asks for no settings page on Ubuntu 24.04" "$needs"
  fi
}
dpkg-deb --ctrl-tarfile "$(one linuxhello-greeter)" | tar -xOf - ./triggers 2>/dev/null | grep -qx 'interest-noawait /usr/bin/sddm' \
  && ok "the greeter package hears of an update of SDDM" || bad "the greeter package hears of an update of SDDM" "no trigger"
dpkg-deb --field "$services" Depends | grep -q 'libtss2-esys' \
  && ok "the services depend on the TSS2 library the provider links" \
  || bad "the services depend on the TSS2 library the provider links" "$(dpkg-deb --field "$services" Depends)"

# The provider loads the driver for /dev/tpmrm0 at run time, so dpkg-shlibdeps cannot see it.
dpkg-deb --field "$services" Depends | grep -q 'libtss2-tcti-device' \
  && ok "the services depend on the TSS2 driver for the TPM device" \
  || bad "the services depend on the TSS2 driver for the TPM device" "$(dpkg-deb --field "$services" Depends)"

# A new unit, profile, rule or bus file that build-debs.sh forgets must not go unnoticed.
all="$(for deb in "$dir"/*.deb; do dpkg-deb --contents "$deb" | awk '{print $6}'; done | sed 's#.*/##' | sort -u)"
forgotten=""
while IFS= read -r f; do
  f="$(basename "$f")"
  [[ $f == linuxhello.sysusers ]] && f=linuxhello.conf
  grep -qxF "$f" <<<"$all" || forgotten="$forgotten $f"
done < <(find "$root/security" -type f \( -name '*.service' -o -name '*.socket' -o -name '*.rules' -o -name '*.conf' -o -name '*.policy' -o -name '*.sysusers' -o -path '*/apparmor/linuxhello-*' \))
[[ -z "$forgotten" ]] && ok "every file of security/ is in a package" || bad "every file of security/ is in a package" "$forgotten"

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
