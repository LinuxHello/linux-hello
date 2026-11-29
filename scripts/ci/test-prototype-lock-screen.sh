#!/usr/bin/env bash
# Tests of scripts/prototype/lock-screen-pam.sh, the lock-screen part of install.sh --lock-screen
# and uninstall.sh, against a fake /etc/pam.d and /usr/lib/pam.d (#327). Needs bash, awk and cmp.
#
#   scripts/ci/test-prototype-lock-screen.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$here/../.."
unavailable="$repo/crates/pam-linuxhello/pam.d/kde-unavailable"
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }

# A fresh fake system: Plasma's files in vendor/, the administrator's in etc/ (empty, as on
# Ubuntu 26.04), and the functions loaded for it.
fresh() {
  dir="$(mktemp -d)"; mkdir -p "$dir/etc" "$dir/vendor"
  printf 'auth requisite pam_nologin.so\n@include common-auth\n' > "$dir/vendor/kde"
  printf 'auth required pam_fprintd.so\n' > "$dir/vendor/kde-fingerprint"
  export LH_PAM_ETC="$dir/etc" LH_PAM_VENDOR="$dir/vendor" LH_SUDO=""
  # shellcheck source=scripts/prototype/lock-screen-pam.sh
  source "$repo/scripts/prototype/lock-screen-pam.sh"
}
# What install.sh --lock-screen does, then what uninstall.sh does (its line removal, then this).
install_all() { lock_screen_prepare_kde && echo "auth sufficient pam_linuxhello.so context=unlock $LH_PAM_MARK" >> "$LH_PAM_ETC/kde" && lock_screen_block_kde_services "$unavailable"; }
uninstall_all() { grep -vF "$LH_PAM_MARK" "$LH_PAM_ETC/kde" > "$dir/k" && cat "$dir/k" > "$LH_PAM_ETC/kde"; lock_screen_uninstall; }
# The tree under etc/ as one comparable listing: names and contents.
snapshot() { (cd "$LH_PAM_ETC" && shopt -s nullglob dotglob && for f in *; do echo "== $f"; cat "$f"; done); }

# kde_is_copied_from_usr_lib_when_etc_has_none
fresh
install_all >/dev/null
if [[ -f "$dir/etc/kde" ]] && grep -q "pam_nologin" "$dir/etc/kde" && grep -qF "$LH_PAM_MARK" "$dir/etc/kde"; then
  ok kde_is_copied_from_usr_lib_when_etc_has_none
else bad kde_is_copied_from_usr_lib_when_etc_has_none "$(ls "$dir/etc")"; fi
rm -rf "$dir"

# an_existing_etc_kde_is_used_and_not_replaced
fresh
printf 'auth required pam_faildelay.so\n' > "$dir/etc/kde"
install_all >/dev/null
if grep -q pam_faildelay "$dir/etc/kde" && [[ ! -f "$dir/etc/kde.linuxhello-copied" ]]; then
  ok an_existing_etc_kde_is_used_and_not_replaced
else bad an_existing_etc_kde_is_used_and_not_replaced "$(cat "$dir/etc/kde")"; fi
rm -rf "$dir"

# no_kde_service_at_all_is_refused
fresh
rm "$dir/vendor/kde"
if lock_screen_prepare_kde >/dev/null 2>&1; then bad no_kde_service_at_all_is_refused "it succeeded"; else ok no_kde_service_at_all_is_refused; fi
rm -rf "$dir"

# kde_fingerprint_and_kde_face_answer_unavailable: both services get the stack whose only auth line
# is pam_linuxhello without a context (the module then answers PAM_AUTHINFO_UNAVAIL), and no line
# of it can answer success on its own.
fresh
install_all >/dev/null
problem=""
for service in kde-fingerprint kde-face; do
  file="$dir/etc/$service"
  [[ -f "$file" ]] || { problem+="$service missing; "; continue; }
  lines=$(grep -vE '^[[:space:]]*(#|$)' "$file")
  [[ "$lines" == "auth required pam_linuxhello.so" ]] || problem+="$service has: $lines; "
done
grep -vE '^[[:space:]]*#' "$unavailable" | grep -qE 'pam_permit|context=' && problem+="kde-unavailable names pam_permit or a context; "
if [[ -z "$problem" ]]; then ok kde_fingerprint_and_kde_face_answer_unavailable; else bad kde_fingerprint_and_kde_face_answer_unavailable "$problem"; fi
rm -rf "$dir"

# installing_twice_changes_nothing
fresh
install_all >/dev/null; first=$(snapshot)
lock_screen_prepare_kde >/dev/null; lock_screen_block_kde_services "$unavailable" >/dev/null; second=$(snapshot)
if [[ "$first" == "$second" ]]; then ok installing_twice_changes_nothing; else bad installing_twice_changes_nothing "the second run changed etc/"; fi
rm -rf "$dir"

# uninstall_leaves_pam_d_as_it_was: on an empty etc/, and on one where the administrator had a
# kde-fingerprint of their own.
for start in empty own; do
  fresh
  [[ $start == own ]] && printf 'auth required pam_fprintd.so max-tries=5\n' > "$dir/etc/kde-fingerprint"
  before=$(snapshot)
  install_all >/dev/null; uninstall_all >/dev/null
  after=$(snapshot)
  if [[ "$before" == "$after" ]]; then ok "uninstall_leaves_pam_d_as_it_was ($start)"; else bad "uninstall_leaves_pam_d_as_it_was ($start)" "$(diff <(echo "$before") <(echo "$after") | head -5)"; fi
  rm -rf "$dir"
done

# a_copy_the_administrator_changed_is_kept
fresh
install_all >/dev/null
echo "auth optional pam_echo.so hello" >> "$dir/etc/kde"
uninstall_all >/dev/null 2>&1
if grep -q pam_echo "$dir/etc/kde"; then ok a_copy_the_administrator_changed_is_kept; else bad a_copy_the_administrator_changed_is_kept "the copy was removed"; fi
rm -rf "$dir"

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
