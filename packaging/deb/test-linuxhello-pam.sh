#!/usr/bin/env bash
# Tests of linuxhello-pam, the command of the package libpam-linuxhello that adds Linux Hello to,
# and removes it from, PAM files. Runs on copies of Ubuntu's files in a temporary directory, as
# any user (LH_PAM_ETC, LH_PAM_VENDOR, LH_XDG and LINUXHELLO_SHARE point the command there). Needs bash and awk.
#
#   packaging/deb/test-linuxhello-pam.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="$(mktemp -d)"; trap 'rm -rf "$dir"' EXIT
root="$here/../.."
mkdir "$dir/share" "$dir/vendor" "$dir/xdg"
cp "$root"/scripts/prototype/{pam-insert.awk,lock-screen-pam.sh} "$root/crates/pam-linuxhello/pam.d/kde-unavailable" "$dir/share/"
export LH_PAM_ETC="$dir" LH_PAM_VENDOR="$dir/vendor" LH_XDG="$dir/xdg" LINUXHELLO_SHARE="$dir/share" LH_PAM_ETC_TEST=yes
cmd="$here/linuxhello-pam"
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }
check() { if eval "$2"; then ok "$1"; else bad "$1" "$2"; fi; }
count() { grep -c 'pam_linuxhello.so' "$1"; }
line_of() { awk -v t="$2" 'index($0, t) { print NR; exit }' "$1"; }

reset() {
  cat > "$dir/login" <<'PAM'
#%PAM-1.0
auth       optional   pam_faildelay.so  delay=3000000
auth       requisite  pam_nologin.so
@include common-auth
session    required   pam_limits.so
PAM
  cat > "$dir/sudo" <<'PAM'
#%PAM-1.0
session    required   pam_limits.so
@include common-auth
@include common-account
PAM
  rm -f "$dir"/*.linuxhello-orig "$dir/kde"
}

reset
"$cmd" enable sudo login >/dev/null
check "enable puts the line directly before common-auth in login" '[ "$(line_of "$dir/login" pam_linuxhello.so)" = 4 ] && [ "$(line_of "$dir/login" common-auth)" = 5 ]'
check "enable gives sudo the sudo context" 'grep -q "pam_linuxhello.so context=sudo # linux-hello$" "$dir/sudo"'
check "enable keeps the original next to the file" 'cmp -s "$dir/login.linuxhello-orig" <(sed "/pam_linuxhello/d" "$dir/login")'
check "the line lets the password work when Linux Hello fails or is missing" 'grep -q "authinfo_unavail=ignore module_unknown=ignore" "$dir/login"'
"$cmd" enable login >/dev/null
check "enable twice leaves one line" '[ "$(count "$dir/login")" = 1 ]'

reset
sed -i '4i auth [success=done authinfo_unavail=ignore module_unknown=ignore default=die] pam_linuxhello.so context=login # linux-hello prototype' "$dir/login"
"$cmd" enable login >/dev/null
check "enable replaces the line of the prototype installer" '[ "$(count "$dir/login")" = 1 ] && ! grep -q prototype "$dir/login"'

reset
cp "$dir/login" "$dir/login.before"
"$cmd" enable login >/dev/null
"$cmd" disable login >/dev/null
check "disable gives back the file as it was" 'cmp -s "$dir/login" "$dir/login.before"'
check "disable removes the copy when the file equals it again" '[ ! -e "$dir/login.linuxhello-orig" ]'

reset
"$cmd" enable sudo login >/dev/null
"$cmd" disable --all >/dev/null
check "disable --all removes every line" '[ "$(count "$dir/login")" = 0 ] && [ "$(count "$dir/sudo")" = 0 ]'

reset
check "an unknown context is refused" '! "$cmd" enable ssh 2>/dev/null'
check "a missing PAM file is refused" '! "$cmd" enable unlock 2>/dev/null'
printf 'session required pam_limits.so\n' > "$dir/kde"; cp "$dir/kde" "$dir/kde.before"
check "a file with no auth line is refused" '! "$cmd" enable unlock 2>/dev/null'
check "and is left as it was" 'cmp -s "$dir/kde" "$dir/kde.before"'
check "and no copy or temporary file is left behind" '[ "$(cd "$dir" && echo kde*)" = "kde kde.before" ]'

reset
"$cmd" enable sudo >/dev/null
"$cmd" status > "$dir/status"
check "status names what is enabled" 'grep -qx "sudo    enabled" "$dir/status" && grep -qx "login   disabled" "$dir/status"'

reset; rm -f "$dir"/kde*
cat > "$dir/vendor/kde" <<'PAM'
auth requisite pam_nologin.so
@include common-auth
PAM
"$cmd" enable unlock >/dev/null
check "unlock copies Plasma's file and adds the line to the copy" 'grep -q "context=unlock # linux-hello$" "$dir/kde" && [ "$(count "$dir/vendor/kde")" = 0 ]'
check "unlock keeps KDE's own services off the reader and the camera" 'cmp -s "$dir/kde-fingerprint" "$dir/share/kde-unavailable" && cmp -s "$dir/kde-face" "$dir/share/kde-unavailable"'
check "unlock lets the lock screen show the question" 'grep -q "ShowPromptInRegularAuthenticator=true" "$dir/xdg/kscreenlockerrc"'
"$cmd" disable --all >/dev/null
check "disable --all leaves nothing of the lock screen behind" '[ -z "$(ls "$dir"/kde* "$dir/xdg/kscreenlockerrc" 2>/dev/null)" ]'

reset
printf 'auth required pam_linuxhello.so context=sudo\n@include common-auth\n' > "$dir/sudo"; cp "$dir/sudo" "$dir/before"
check "a line somebody else wrote is refused and left alone" '! "$cmd" enable sudo 2>/dev/null && cmp -s "$dir/sudo" "$dir/before"'

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
