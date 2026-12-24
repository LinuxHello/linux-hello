#!/usr/bin/env bash
# Builds Linux Hello's Debian packages for the Ubuntu release this runs on, and writes them to a
# directory (default dist/deb). For trying Linux Hello on your own machine: nothing is signed or
# published, and the names can still change until the first release.
#
#   linuxhello-desktop    all a Plasma desktop needs, turned on for sudo and the lock screen
#   linuxhello            the Agent, the TPM provider, the face helper, the KeePassXC bridge,
#                         linuxhello-ctl and their system files
#   libpam-linuxhello     the PAM module and linuxhello-pam, which adds it to PAM files
#   linuxhello-passkeys   the virtual security key and the passkey window
#   linuxhello-greeter    the login screen for greetd, and linuxhello-greetd, which turns it on
#   linuxhello-settings   the page in KDE's System Settings; it needs Plasma 6, so not on Ubuntu 24.04
#   linuxhello-setup      the setup wizard for the first run
#   linuxhello-qml        the Qt Quick module that the four above share, and the icon
#
# Building needs Qt 6, and for the settings page KDE's KCMUtils.
#
#   packaging/deb/build-debs.sh [--out DIR] [--no-build]
#
# Run it on the release the packages are for: the TPM provider, the PAM module and the window link
# that release's libraries, and dpkg-shlibdeps reads the versions from it. The version is the crate
# version, the commit's date and hash and the release, for example
# 0.0.0+git20261224.897bd01-1~ubuntu26.04, so a newer commit is a newer package.
#
# Fails closed: a missing tool or build output stops it. Files get the time of the last commit
# (SOURCE_DATE_EPOCH), owner root and fixed modes.
set -euo pipefail
umask 022 # the files a heredoc writes must be readable in the package, whatever the caller has set

root="$(git rev-parse --show-toplevel)"
cd "$root"
here="$root/packaging/deb"

out="$root/dist/deb"
build=yes
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="${2:?--out needs a directory}"; shift ;;
    --no-build) build=no ;;
    -h|--help) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { echo "build-debs: $*" >&2; exit 1; }
for tool in cargo jq dpkg-deb dpkg-shlibdeps; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done
# shellcheck source=/dev/null
. /etc/os-release
[[ "${ID:-}" == ubuntu && -n "${VERSION_ID:-}" ]] || die "not Ubuntu: the packages are built for the Ubuntu release they run on"

version="$(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '.packages[] | select(.name == "linuxhello-agent") | .version')"
[[ -n "$version" ]] || die "no version for linuxhello-agent"
debversion="$version+git$(git log -1 --format=%cd --date=format:%Y%m%d).$(git rev-parse --short=7 HEAD)-1~ubuntu$VERSION_ID"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH

musl="$root/target/x86_64-unknown-linux-musl/release"
rel="$root/target/release"
plasma="$root/plasma/target/release"
settings=yes
if [[ "$VERSION_ID" == 24.04 ]]; then settings=no; fi # Plasma 5
if [[ $build == yes ]]; then
  # The same build as scripts/prototype/install.sh: what needs no library of the system is static.
  [[ -x /usr/lib/qt6/bin/qmake ]] || die "the passkey window needs Qt 6 (qt6-base-dev qt6-declarative-dev)"
  if [[ $settings == yes && ! -f /usr/include/KF6/KCMUtilsQuick/KQuickConfigModule ]]; then
    die "the settings page needs KDE's KCMUtils (libkf6kcmutils-dev libkf6coreaddons-dev)"
  fi
  cargo build --release --locked --target x86_64-unknown-linux-musl -p linuxhello-agent -p linuxhello-ctl \
    -p linuxhello-face-helper -p linuxhello-kpxc-bridge -p linuxhello-ctap
  cargo build --release --locked -p linuxhello-tpm-provider -p pam-linuxhello
  (cd "$root/plasma" && QMAKE=/usr/lib/qt6/bin/qmake cargo build --release --locked -p linuxhello-prompt -p linuxhello-greeter -p linuxhello-setup)
  QMAKE=/usr/lib/qt6/bin/qmake bash "$root/plasma/linuxhello-plasma/build-plugin.sh" >/dev/null
  if [[ $settings == yes ]]; then bash "$root/plasma/kcm/build-kcm.sh" >/dev/null; fi
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# put <package> <mode> <source> <path in the package>
put() {
  [[ -f "$3" ]] || die "$3 not found (build first, or run without --no-build)"
  install -D -m "$2" "$3" "$work/$1$4"
}

# shlibs <package>: the Depends that dpkg-shlibdeps finds for the ELF files of the staged package.
shlibs() {
  local pkg=$1 elves=()
  while IFS= read -r -d '' f; do
    if [[ "$(head -c4 "$f" | od -An -c | tr -d ' ')" == '177ELF' ]]; then elves+=("$f"); fi
  done < <(find "$work/$pkg" -type f -print0)
  [[ ${#elves[@]} -gt 0 ]] || return 0
  mkdir -p "$work/shlibs/debian"
  printf 'Source: linuxhello\n\nPackage: %s\nArchitecture: amd64\n' "$pkg" > "$work/shlibs/debian/control"
  (cd "$work/shlibs" && dpkg-shlibdeps -O -l"$work/$pkg/usr/lib/x86_64-linux-gnu" "${elves[@]}" 2>/dev/null) |
    sed -n 's/^shlibs:Depends=//p'
}

# finish <package>: control file, maintainer scripts, copyright, times and modes, then the .deb.
finish() {
  local pkg=$1 deps
  local dir="$work/$pkg"
  install -D -m644 "$root/COPYING.LESSER" "$dir/usr/share/doc/$pkg/COPYING.LESSER"
  cat > "$dir/usr/share/doc/$pkg/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: linux-hello
Source: https://github.com/LinuxHello/linux-hello

Files: *
Copyright: The Linux Hello contributors
License: LGPL-3.0-or-later
 The full text is in /usr/share/common-licenses/LGPL-3 and, with the GPL-3 it
 builds on, in /usr/share/common-licenses/GPL-3.
EOF
  deps="$(shlibs "$pkg")"
  mkdir -p "$dir/DEBIAN"
  sed -e "s/@VERSION@/$debversion/g" -e "s/@SHLIBS@, //" "$here/$pkg/control" > "$dir/DEBIAN/control"
  if [[ $settings == no ]]; then sed -i "s/, linuxhello-settings (= $debversion)//" "$dir/DEBIAN/control"; fi
  if [[ -n "$deps" ]]; then sed -i "s/^Depends: /Depends: $deps, /" "$dir/DEBIAN/control"; fi
  printf 'Installed-Size: %s\n' "$(du -sk --exclude=DEBIAN "$dir" | cut -f1)" >> "$dir/DEBIAN/control"
  for script in preinst postinst prerm postrm; do
    if [[ -f "$here/$pkg/$script" ]]; then install -m755 "$here/$pkg/$script" "$dir/DEBIAN/$script"; fi
  done
  if [[ -f "$here/$pkg/triggers" ]]; then install -m644 "$here/$pkg/triggers" "$dir/DEBIAN/triggers"; fi
  # Every file under /etc is a conffile: dpkg keeps the administrator's changes on an upgrade.
  if [[ -d "$dir/etc" ]]; then
    (cd "$dir" && find etc -type f | sort | sed 's#^#/#') > "$dir/DEBIAN/conffiles"
    chmod 644 "$dir/DEBIAN/conffiles"
  fi
  (cd "$dir" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0r md5sum) > "$dir/DEBIAN/md5sums"
  chmod 644 "$dir/DEBIAN/control" "$dir/DEBIAN/md5sums"
  find "$dir" -type d -exec chmod 755 {} +
  find "$dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  dpkg-deb --root-owner-group -Zxz --build "$dir" "$out/${pkg}_${debversion}_amd64.deb" >/dev/null
  echo "$out/${pkg}_${debversion}_amd64.deb"
}

sec="$root/security"
# Ubuntu 24.04 has polkit 124, which cannot name the caller's unit: it has rules of its own (#666).
rules="$sec/polkit"
if [[ "$VERSION_ID" == 24.04 ]]; then rules="$rules/ubuntu-24.04"; fi
units=/usr/lib/systemd/system
polkit=/usr/share/polkit-1

p=linuxhello
for f in agent face-helper kpxc-bridge; do put $p 755 "$musl/linuxhello-$f" "/usr/libexec/linuxhello/linuxhello-$f"; done
put $p 755 "$rel/linuxhello-tpm-provider" /usr/libexec/linuxhello/linuxhello-tpm-provider
put $p 755 "$musl/linuxhello-ctl" /usr/bin/linuxhello-ctl
for f in agent.service tpm-provider.service kpxc-bridge@.socket kpxc-bridge@.service face.socket face@.service face-enrol.socket face-enrol@.service; do
  put $p 644 "$sec/systemd/linuxhello-$f" "$units/linuxhello-$f"
done
put $p 644 "$sec/systemd/linuxhello.sysusers" /usr/lib/sysusers.d/linuxhello.conf
for f in agent tpm-provider kpxc-bridge face-helper face-enrol; do put $p 644 "$sec/apparmor/linuxhello-$f" "/etc/apparmor.d/linuxhello-$f"; done
put $p 644 "$sec/dbus/io.github.LinuxHello.Agent1.conf" /usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf
put $p 644 "$sec/dbus/io.github.LinuxHello.Agent1.service" /usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service
put $p 644 "$rules/50-linuxhello-agent.rules" $polkit/rules.d/50-linuxhello-agent.rules
put $p 644 "$rules/52-linuxhello-kpxc-bridge.rules" $polkit/rules.d/52-linuxhello-kpxc-bridge.rules
put $p 644 "$sec/polkit/io.github.LinuxHello.policy" $polkit/actions/io.github.LinuxHello.policy
put $p 644 "$root/plasma/autostart/linuxhello-notify.desktop" /etc/xdg/autostart/linuxhello-notify.desktop
finish $p

p=libpam-linuxhello
put $p 644 "$rel/libpam_linuxhello.so" /usr/lib/x86_64-linux-gnu/security/pam_linuxhello.so
put $p 755 "$here/linuxhello-pam" /usr/sbin/linuxhello-pam
for f in scripts/prototype/pam-insert.awk scripts/prototype/lock-screen-pam.sh crates/pam-linuxhello/pam.d/kde-unavailable; do
  put $p 644 "$root/$f" "/usr/share/linuxhello/pam/$(basename "$f")"
done
finish $p

p=linuxhello-passkeys
window="$root/plasma/linuxhello-prompt"
put $p 755 "$musl/linuxhello-ctap" /usr/libexec/linuxhello/linuxhello-ctap
put $p 755 "$plasma/linuxhello-prompt" /usr/libexec/linuxhello/linuxhello-prompt
for f in "$window"/qml/*.qml; do put $p 644 "$f" "/usr/share/linuxhello/prompt/$(basename "$f")"; done
put $p 644 "$window/linuxhello-prompt.desktop" /usr/share/applications/linuxhello-prompt.desktop
put $p 644 "$sec/dbus/io.github.LinuxHello.Ctap1.conf" /usr/share/dbus-1/system.d/io.github.LinuxHello.Ctap1.conf
put $p 644 "$rules/51-linuxhello-prompt.rules" $polkit/rules.d/51-linuxhello-prompt.rules
for f in ctap prompt; do put $p 644 "$sec/apparmor/linuxhello-$f" "/etc/apparmor.d/linuxhello-$f"; done
for f in ctap.service prompt@.service; do put $p 644 "$sec/systemd/linuxhello-$f" "$units/linuxhello-$f"; done
for f in "$sec"/udev/7[012]-linuxhello-*.rules; do put $p 644 "$f" "/usr/lib/udev/rules.d/$(basename "$f")"; done
finish $p

# In Qt's own folder: System Settings sets no import path of its own (spike 0450), and the window and
# the login screen look there too.
p=linuxhello-qml
link=/io/github/LinuxHello/AgentLink
for f in libio_github_LinuxHello_AgentLink.so qmldir plugin.qmltypes; do put $p 644 "$plasma/qml$link/$f" "/usr/lib/x86_64-linux-gnu/qt6/qml$link/$f"; done
put $p 644 "$window/linuxhello.svg" /usr/share/icons/hicolor/scalable/apps/linuxhello.svg
finish $p

p=linuxhello-setup
wizard="$root/plasma/linuxhello-setup"
put $p 755 "$plasma/linuxhello-setup" /usr/bin/linuxhello-setup
for f in "$wizard"/qml/*; do put $p 644 "$f" "/usr/share/linuxhello/setup/$(basename "$f")"; done
put $p 644 "$wizard/linuxhello-setup.desktop" /usr/share/applications/linuxhello-setup.desktop
put $p 644 "$wizard/linuxhello-setup-first-run.desktop" /etc/xdg/autostart/linuxhello-setup-first-run.desktop
finish $p

p=linuxhello-greeter
put $p 755 "$plasma/linuxhello-greeter" /usr/bin/linuxhello-greeter
put $p 755 "$here/linuxhello-greetd" /usr/sbin/linuxhello-greetd
for f in "$root"/plasma/auth-prompt/io/github/LinuxHello/AuthPrompt/*; do put $p 644 "$f" "/usr/lib/linuxhello/qml/io/github/LinuxHello/AuthPrompt/$(basename "$f")"; done
for f in "$root"/plasma/linuxhello-greeter/qml/*; do put $p 644 "$f" "/usr/share/linuxhello/greeter/$(basename "$f")"; done
finish $p

if [[ $settings == yes ]]; then
  p=linuxhello-settings
  page=plasma/kcms/systemsettings/kcm_linuxhello.so
  put $p 644 "$root/plasma/target/kcm/$page" "/usr/lib/x86_64-linux-gnu/qt6/plugins/$page"
  finish $p
fi

# Only dependencies and the scripts that turn Linux Hello on and off.
p=linuxhello-desktop
mkdir -p "$work/$p"
finish $p
