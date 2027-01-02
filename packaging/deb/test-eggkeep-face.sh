#!/usr/bin/env bash
# Tests of eggkeep-face, the command of the package eggkeep that makes the face ready where Howdy is
# installed (#773), or installs Howdy when asked (#784). Runs in a temporary directory as any user: EK_FACE_ROOT and EK_FACE_HELPER point the
# command there, and stand-ins for systemctl, pam-auth-update, dpkg and apt come first in PATH. Needs bash and awk.
#
#   packaging/deb/test-eggkeep-face.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="$(mktemp -d)"; trap 'rm -rf "$dir"' EXIT
mkdir "$dir/bin"
export EK_FACE_ROOT="$dir/root" EK_FACE_HELPER="$dir/bin/helper" EK_FACE_APT_HELPER="$dir/bin/apt-helper" PATH="$dir/bin:$PATH"
cmd="$here/eggkeep-face"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1: $2"; fi; }

# A camera is a file that holds its formats; the helper answers 0 for GREY alone, 4 for GREY
# among others, 1 for others, 2 for none.
cat > "$dir/bin/helper" <<'SH'
#!/bin/sh
[ "$1" = infrared ] && [ -s "$2" ] || exit 2
grep -q GREY "$2" || exit 1
! grep -q YUYV "$2" || exit 4
SH
# The sockets are on while the file "on" exists.
cat > "$dir/bin/systemctl" <<'SH'
#!/bin/sh
case "$1" in enable) : > "$EK_FACE_ROOT/on" ;; disable) rm -f "$EK_FACE_ROOT/on" ;; is-enabled) [ -e "$EK_FACE_ROOT/on" ] ;; esac
SH
cat > "$dir/bin/pam-auth-update" <<'SH'
#!/bin/sh
f="$EK_FACE_ROOT/etc/pam.d/common-auth"
[ ! -e "$EK_FACE_ROOT/edited-by-hand" ] || exit 0
sed -i '/pam_howdy/d; /howdy\/pam\.py/d' "$f"
[ "$1" = --disable ] || sed -i '1i auth [success=2 default=ignore] /lib/security/howdy/pam_howdy.so' "$f"
SH
# The state of a package is in the file dpkg/<package>; without one dpkg does not know the package.
cat > "$dir/bin/dpkg-query" <<'SH'
#!/bin/sh
for package; do :; done
cat "$EK_FACE_ROOT/dpkg/$package" 2>/dev/null
SH
cat > "$dir/bin/dpkg" <<'SH'
#!/bin/sh
cat "$EK_FACE_ROOT/architecture" 2>/dev/null || echo amd64
SH
# download-file <address> <file> <checksum>: "delivers" a good file, or another one while "tampered" exists.
# It passes the other one on as well, so that the command's own check is what the test sees.
cat > "$dir/bin/apt-helper" <<'SH'
#!/bin/sh
echo "$2 $4" >> "$EK_FACE_ROOT/downloads"
[ ! -e "$EK_FACE_ROOT/offline" ] || exit 100
if [ -e "$EK_FACE_ROOT/tampered" ]; then echo tampered > "$3"; else echo good > "$3"; fi
SH
# The checksum of the good file is the one the command asks for.
cat > "$dir/bin/sha256sum" <<'SH'
#!/bin/sh
read -r sum file
[ "$(cat "$file")" = good ] && [ "SHA256:$sum" = "$(sed -n '$s/.* //p' "$EK_FACE_ROOT/downloads")" ]
SH
# Installs what the function howdy below made and left in "new", and fails half way while "breaks" exists.
cat > "$dir/bin/apt-get" <<'SH'
#!/bin/sh
for file; do :; done
echo "$(cat "$file")" >> "$EK_FACE_ROOT/installs"
echo "warning: a page of compiler output"
cp -a "$EK_FACE_ROOT/new/." "$EK_FACE_ROOT/"
if [ -e "$EK_FACE_ROOT/breaks" ]; then echo half-configured > "$EK_FACE_ROOT/dpkg/howdy"; exit 100; fi
echo installed > "$EK_FACE_ROOT/dpkg/howdy"
SH
chmod +x "$dir"/bin/*

config="$EK_FACE_ROOT/etc/howdy/config.ini"
auth="$EK_FACE_ROOT/etc/pam.d/common-auth"
data="$EK_FACE_ROOT/etc/howdy/dlib-data"
howdy() {
  mkdir -p "$EK_FACE_ROOT/lib/security/howdy" "$EK_FACE_ROOT/etc/howdy/dlib-data" "$EK_FACE_ROOT/usr/share/pam-configs"
  : > "$EK_FACE_ROOT/lib/security/howdy/compare.py"; : > "$EK_FACE_ROOT/usr/share/pam-configs/howdy"
  printf '[core]\ndevice_path = untouched\n[video]\n# The camera\ndevice_path = none\ntimeout = 4\n' > "$config"
  # Howdy's script for its data: fails while the file "offline" exists, and counts its runs.
  cat > "$data/install.sh" <<'SH'
echo run >> runs; [ ! -e "$EK_FACE_ROOT/offline" ] || exit 1
echo x > shape_predictor_5_face_landmarks.dat; echo x > dlib_face_recognition_resnet_model_v1.dat
SH
  sed -i '1i auth [success=2 default=ignore] /lib/security/howdy/pam_howdy.so' "$auth"
}
reset() {
  rm -rf "$EK_FACE_ROOT"; mkdir -p "$EK_FACE_ROOT/etc/pam.d" "$EK_FACE_ROOT/dev/v4l/by-path" "$EK_FACE_ROOT/dpkg"
  echo 'auth [success=1 default=ignore] pam_unix.so nullok' > "$auth"
  echo YUYV > "$EK_FACE_ROOT/dev/video0"; echo GREY > "$EK_FACE_ROOT/dev/video2"
}
# Howdy's files wait in "new", where only the stand-in for apt-get finds them.
howdy_to_install() {
  howdy; mkdir -p "$EK_FACE_ROOT/new/lib" "$EK_FACE_ROOT/new/etc" "$EK_FACE_ROOT/var/log"
  mv "$EK_FACE_ROOT/lib/security" "$EK_FACE_ROOT/new/lib/"; mv "$EK_FACE_ROOT/etc/howdy" "$EK_FACE_ROOT/new/etc/"
}
install_howdy() { "$cmd" install > "$dir/out" 2>&1; code=$?; }
downloaded() { [[ -e $EK_FACE_ROOT/downloads ]]; }
apt_ran() { [[ -e $EK_FACE_ROOT/installs ]]; }
camera() { sed -n '/^\[video\]/,$s/^device_path = //p' "$config"; }
on() { [[ -e $EK_FACE_ROOT/on ]]; }

reset
"$cmd" auto > "$dir/out" 2>&1
check "auto does nothing and says nothing without Howdy" '! on && [ ! -s "$dir/out" ] && [ ! -e "$EK_FACE_ROOT/var" ]'
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "enable without Howdy fails and says what to install" '[ $code -ne 0 ] && grep -q "Howdy is not installed" "$dir/out" && ! on'
check "status without Howdy says so" 'grep -q "Howdy .*not installed" <<<"$("$cmd" status)"'

howdy
"$cmd" auto > "$dir/out" 2>&1
check "with Howdy the infrared camera is chosen, not the first one" '[ "$(camera)" = "$EK_FACE_ROOT/dev/video2" ]'
check "no other line of Howdy's settings changes" '[ "$(grep -c . "$config")" = 6 ] && grep -qx "device_path = untouched" "$config" && grep -qx "timeout = 4" "$config"'
check "Howdy no longer signs anyone in by itself" '! grep -q pam_howdy "$auth" && grep -q pam_unix "$auth"'
check "the face service is on" on
check "Howdy's data are fetched with its own script" '[ -s "$data/shape_predictor_5_face_landmarks.dat" ]'
check "status shows all five" '[ "$("$cmd" status | grep -Ec "installed$|, infrared$|data +there$|only Eggkeep|service   on$")" = 5 ]'

"$cmd" disable > /dev/null
"$cmd" auto > "$dir/out" 2>&1
check "auto leaves off what disable switched off" '! on && [ ! -s "$dir/out" ]'
check "disable does not hand sign-in back to Howdy" '! grep -q pam_howdy "$auth"'
"$cmd" enable > /dev/null
check "enable switches it on again" on
check "data that are there are not fetched again" '[ "$(grep -c run "$data/runs")" = 1 ]'
rm "$EK_FACE_ROOT/on"; "$cmd" auto > /dev/null
check "auto leaves off what systemctl switched off" '! on'

"$cmd" enable > /dev/null
sed -i '1i auth [success=2 default=ignore] /lib/security/howdy/pam_howdy.so' "$auth"; "$cmd" auto > /dev/null
check "auto takes Howdy's line out again after Howdy was installed again" '! grep -q pam_howdy "$auth"'
"$cmd" restore > /dev/null
check "restore gives Howdy its line back" 'grep -q pam_howdy "$auth"'
"$cmd" restore > "$dir/out"
check "restore a second time changes nothing" '[ ! -s "$dir/out" ] && [ "$(grep -c pam_howdy "$auth")" = 1 ]'

reset; howdy; sed -i /pam_howdy/d "$auth"
"$cmd" enable > /dev/null; "$cmd" restore > /dev/null
check "restore does not add Howdy where it was not" '! grep -q pam_howdy "$auth"'

reset; howdy; ln -s ../../video2 "$EK_FACE_ROOT/dev/v4l/by-path/pci-ir"
"$cmd" enable > /dev/null
check "a name that stays the same is preferred" '[ "$(camera)" = "$EK_FACE_ROOT/dev/v4l/by-path/pci-ir" ]'

# The camera chip of a laptop comes first and offers everything; the infrared camera is on USB (#784).
reset; howdy; printf 'GREY\nYUYV\n' > "$EK_FACE_ROOT/dev/video0"; ln -s ../../video0 "$EK_FACE_ROOT/dev/v4l/by-path/pci-chip"
ln -s ../../video2 "$EK_FACE_ROOT/dev/v4l/by-path/pci-usb-ir"
"$cmd" enable > /dev/null
check "a camera with nothing but grey is preferred to one that offers grey too" '[ "$(camera)" = "$EK_FACE_ROOT/dev/v4l/by-path/pci-usb-ir" ]'

reset; howdy; rm "$EK_FACE_ROOT/dev/video2"; printf 'GREY\nYUYV\n' | tee "$EK_FACE_ROOT/dev/video0" > "$EK_FACE_ROOT/dev/video3"
ln -s ../../video0 "$EK_FACE_ROOT/dev/v4l/by-path/pci-chip"; ln -s ../../video3 "$EK_FACE_ROOT/dev/v4l/by-path/pci-0-usb-0"
"$cmd" enable > /dev/null
check "else one on USB that offers grey among others" '[ "$(camera)" = "$EK_FACE_ROOT/dev/v4l/by-path/pci-0-usb-0" ]'
check "status calls it infrared, as a sign-in does" 'grep -q "pci-0-usb-0, infrared" <<<"$("$cmd" status)"'

reset; howdy; rm "$EK_FACE_ROOT/dev/video2"; printf 'GREY\nYUYV\n' > "$EK_FACE_ROOT/dev/video0"
"$cmd" enable > /dev/null 2>&1
check "an entry of the camera chip is never chosen" '[ "$(camera)" = none ]'

reset; howdy; sed -i 's/= none/= \/dev\/mine/' "$config"
"$cmd" enable > /dev/null
check "a camera that was chosen before is kept" '[ "$(camera)" = /dev/mine ]'
check "status says that this camera cannot be read" 'grep -q "/dev/mine, cannot be read" <<<"$("$cmd" status)"'

reset; howdy; rm "$EK_FACE_ROOT/dev/video2"
"$cmd" enable > "$dir/out" 2>&1
check "without an infrared camera none is chosen, and it says so" '[ "$(camera)" = none ] && grep -q "no infrared camera" "$dir/out"'

reset; howdy; : > "$EK_FACE_ROOT/offline"
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "without a network it says so, does not fail and does not call the face ready" '[ $code -eq 0 ] && grep -q "could not be fetched" "$dir/out" && ! grep -q "is ready" "$dir/out" && grep -q "data .*missing" <<<"$("$cmd" status)"'
rm "$EK_FACE_ROOT/offline"; "$cmd" enable > "$dir/out" 2>&1
check "the next enable fetches them" 'grep -q "is ready" "$dir/out"'

# While Howdy signs people in by itself, Eggkeep does not call the face ready (P-108, review finding D-5).
reset; howdy; : > "$EK_FACE_ROOT/edited-by-hand"
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "while_howdy_signs_in_by_itself_the_face_service_stays_off" '[ $code -ne 0 ] && ! on && ! grep -q "is ready" "$dir/out"'
check "a sign-in file edited by hand is named, with what to do, and not changed" 'grep -q pam_howdy "$auth" && grep -q "etc/pam.d/common-auth" "$dir/out" && grep -q "sudo eggkeep-face enable" "$dir/out"'
"$cmd" auto > "$dir/out" 2>&1; code=$?
check "auto says so as well, and fails" '[ $code -ne 0 ] && ! on && grep -q "etc/pam.d/common-auth" "$dir/out"'
sed -i /pam_howdy/d "$auth"; "$cmd" auto > "$dir/out" 2>&1
check "once the line is gone, auto switches the face on" on
sed -i '1i auth [success=2 default=ignore] /lib/security/howdy/pam_howdy.so' "$auth"; "$cmd" auto > "$dir/out" 2>&1
check "a line that comes back and cannot be removed switches the face off" '! on && [ -s "$dir/out" ]'
rm "$EK_FACE_ROOT/edited-by-hand"; "$cmd" auto > "$dir/out" 2>&1
check "the face comes back by itself once the line can be removed" 'on && ! grep -q pam_howdy "$auth"'

reset; howdy; sed -i /pam_howdy/d "$auth"; echo 'auth sufficient pam_howdy.so' > "$EK_FACE_ROOT/etc/pam.d/sudo"
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "a line for Howdy in another sign-in file counts too, and the file is named" '[ $code -ne 0 ] && ! on && grep -q "etc/pam.d/sudo" "$dir/out"'
"$cmd" restore > /dev/null
check "restore does not add Howdy to the shared file when only another file had it" '! grep -q pam_howdy "$auth"'
sed -i 's/^/# /' "$EK_FACE_ROOT/etc/pam.d/sudo"; echo 'auth sufficient pam_howdy.so' > "$EK_FACE_ROOT/etc/pam.d/sudo.pam-old"
echo 'auth sufficient pam_howdy.so' > "$auth.before-howdy"
"$cmd" enable > /dev/null 2>&1
check "a comment and saved copies, which nothing reads, do not count" on

reset; howdy; for n in $(seq 400); do echo 'auth sufficient pam_howdy.so' > "$EK_FACE_ROOT/etc/pam.d/service$n"; done
"$cmd" enable > "$dir/out" 2>&1
check "other files with a line for Howdy do not keep it in the shared file" '! on && ! grep -q pam_howdy "$auth"'

reset; howdy; sed -i /pam_howdy/d "$auth"; sed -i '1i auth [success=2 default=ignore] pam_python.so /lib/security/howdy/pam.py' "$auth"
check "status knows the line of Howdy 2" 'grep -q "Howdy also signs people in" <<<"$("$cmd" status)"'
"$cmd" enable > "$dir/out" 2>&1
check "the line of Howdy 2 is taken out as well" 'on && ! grep -q "howdy/pam.py" "$auth"'

reset; howdy; rm "$config"
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "howdys_line_is_removed_before_anything_that_can_fail" '[ $code -ne 0 ] && ! on && ! grep -q pam_howdy "$auth"'

reset; howdy; "$cmd" enable > /dev/null; "$cmd" disable > /dev/null
sed -i '1i auth [success=2 default=ignore] /lib/security/howdy/pam_howdy.so' "$auth"; "$cmd" auto > /dev/null 2>&1
check "an update of Howdy does not sign people in by face where the face was switched off" '! on && ! grep -q pam_howdy "$auth"'

# eggkeep-face install (#784)
reset; howdy_to_install; rm "$EK_FACE_ROOT/dev/video2"; install_howdy
check "install without an infrared camera downloads nothing" '[ $code -ne 0 ] && ! downloaded && ! apt_ran && grep -q "no infrared camera" "$dir/out"'

reset; howdy_to_install; echo installed > "$EK_FACE_ROOT/dpkg/python3-dlib"; install_howdy
check "install downloads nothing while python3-dlib is there, and names it" '[ $code -ne 0 ] && ! downloaded && grep -q "sudo apt remove python3-dlib" "$dir/out"'

reset; howdy_to_install; echo arm64 > "$EK_FACE_ROOT/architecture"; install_howdy
check "install on another kind of processor downloads nothing" '[ $code -ne 0 ] && ! downloaded && grep -q arm64 "$dir/out"'

reset; howdy_to_install; : > "$EK_FACE_ROOT/tampered"; install_howdy
check "a file with another checksum is not installed" '[ $code -ne 0 ] && downloaded && ! apt_ran && ! on && grep -q "not the file" "$dir/out"'

reset; howdy_to_install; : > "$EK_FACE_ROOT/offline"; install_howdy
check "without a network install says so and installs nothing" '[ $code -ne 0 ] && ! apt_ran && grep -q "could not be downloaded" "$dir/out"'
check "install says that Howdy is another project's program and downloads more, before it downloads" '[ "$(grep -n "another project" "$dir/out" | cut -d: -f1)" -lt "$(grep -n "could not be downloaded" "$dir/out" | cut -d: -f1)" ] && grep -q "downloads more" "$dir/out"'

reset; howdy_to_install; install_howdy
check "install makes the face ready" '[ $code -eq 0 ] && on && [ "$(camera)" = "$EK_FACE_ROOT/dev/video2" ] && grep -q "is ready" "$dir/out"'
check "the output of the build is in the log, not on the screen" '! grep -q compiler "$dir/out" && grep -q compiler "$EK_FACE_ROOT/var/log/eggkeep-howdy-install.log"'
rm "$EK_FACE_ROOT/downloads"; "$cmd" disable > /dev/null; install_howdy
check "install with Howdy there downloads nothing" '[ $code -eq 0 ] && ! downloaded && on'

reset; howdy_to_install; : > "$EK_FACE_ROOT/breaks"; install_howdy
check "an installation of Howdy that failed is not called ready, and the log is named" '[ $code -ne 0 ] && ! on && ! grep -q "is ready" "$dir/out" && grep -q eggkeep-howdy-install.log "$dir/out"'
"$cmd" auto > "$dir/out" 2>&1
check "a half-installed Howdy signs nobody in either" '! grep -q pam_howdy "$auth"'
check "a half-installed Howdy does not count as installed" '! on && [ ! -s "$dir/out" ] && grep -q "Howdy .*not finished" <<<"$("$cmd" status)"'
"$cmd" enable > "$dir/out" 2>&1; code=$?
check "enable says how to finish a half-installed Howdy" '[ $code -ne 0 ] && ! on && grep -q "sudo eggkeep-face install" "$dir/out"'
rm "$EK_FACE_ROOT/breaks"; install_howdy
check "install finishes a half-installed Howdy" '[ $code -eq 0 ] && on'

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
