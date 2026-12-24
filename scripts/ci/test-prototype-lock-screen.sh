#!/usr/bin/env bash
# Tests of scripts/prototype/lock-screen-pam.sh, the lock-screen part of install.sh --lock-screen
# and uninstall.sh, against a fake /etc/pam.d, /usr/lib/pam.d and /etc/xdg (#327, #482). Needs bash, awk and cmp.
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
  dir="$(mktemp -d)"; mkdir -p "$dir/etc" "$dir/vendor" "$dir/xdg"
  printf 'auth requisite pam_nologin.so\n@include common-auth\n' > "$dir/vendor/kde"
  printf 'auth required pam_fprintd.so\n' > "$dir/vendor/kde-fingerprint"
  export LH_PAM_ETC="$dir/etc" LH_PAM_VENDOR="$dir/vendor" LH_XDG="$dir/xdg" LH_SUDO="" LH_KSL_GREETER="$dir/no-greeter"
  # shellcheck source=scripts/prototype/lock-screen-pam.sh
  source "$repo/scripts/prototype/lock-screen-pam.sh"
}
# What install.sh --lock-screen does, then what uninstall.sh does (its line removal, then this).
install_all() { lock_screen_prepare_kde && echo "auth sufficient pam_linuxhello.so context=unlock $LH_PAM_MARK" >> "$LH_PAM_ETC/kde" && lock_screen_block_kde_services "$unavailable" && lock_screen_show_prompt; }
uninstall_all() { grep -vF "$LH_PAM_MARK" "$LH_PAM_ETC/kde" > "$dir/k" && cat "$dir/k" > "$LH_PAM_ETC/kde"; lock_screen_uninstall; }
# The trees under etc/ and xdg/ as one comparable listing: names and contents.
snapshot() { local d; for d in "$LH_PAM_ETC" "$LH_XDG"; do (cd "$d" && shopt -s nullglob dotglob && for f in *; do echo "== $f"; cat "$f"; done); done; }
# The lock screen's settings file.
ksl() { echo "$LH_XDG/kscreenlockerrc"; }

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

# without_a_kde_service_the_lock_screen_uses_other (Ubuntu 24.04, #748): "other" is copied, and an
# uninstall removes the copy and leaves "other" alone. Without an "other" file it is refused.
fresh
rm "$dir/vendor/kde"; touch "$dir/greeter"; LH_KSL_GREETER="$dir/greet*"
if lock_screen_prepare_kde >/dev/null 2>&1; then bad no_other_file_is_refused "it succeeded"; else ok no_other_file_is_refused; fi
printf '@include common-auth\n@include common-account\n' > "$dir/etc/other"
before=$(snapshot)
install_all >/dev/null
if grep -q '^@include common-auth' "$dir/etc/kde" && grep -qF "$LH_PAM_MARK" "$dir/etc/kde" && ! grep -qF "$LH_PAM_MARK" "$dir/etc/other"; then
  ok "without_a_kde_service_the_lock_screen_uses_other (install)"
else bad "without_a_kde_service_the_lock_screen_uses_other (install)" "$(snapshot)"; fi
uninstall_all >/dev/null
if [[ "$(snapshot)" == "$before" ]]; then ok "without_a_kde_service_the_lock_screen_uses_other (uninstall)"; else bad "without_a_kde_service_the_lock_screen_uses_other (uninstall)" "$(snapshot)"; fi
rm -rf "$dir"

# a_mark_of_an_earlier_version_still_uninstalls: it was empty and meant Plasma's file.
fresh
before=$(snapshot); install_all >/dev/null; : > "$dir/etc/kde.linuxhello-copied"; uninstall_all >/dev/null
if [[ "$(snapshot)" == "$before" ]]; then ok a_mark_of_an_earlier_version_still_uninstalls; else bad a_mark_of_an_earlier_version_still_uninstalls "$(snapshot)"; fi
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
lock_screen_prepare_kde >/dev/null; lock_screen_block_kde_services "$unavailable" >/dev/null; lock_screen_show_prompt >/dev/null; second=$(snapshot)
if [[ "$first" == "$second" ]]; then ok installing_twice_changes_nothing; else bad installing_twice_changes_nothing "the second run changed etc/"; fi
rm -rf "$dir"

# uninstall_leaves_pam_d_as_it_was: on an empty etc/ and xdg/; on an etc/ where the administrator
# had a kde-fingerprint of their own; and on a kscreenlockerrc of the administrator's with a [UI]
# group, and with only another group.
for start in empty own ui other; do
  fresh
  [[ $start == own ]] && printf 'auth required pam_fprintd.so max-tries=5\n' > "$dir/etc/kde-fingerprint"
  [[ $start == ui ]] && printf '[Daemon]\nTimeout=5\n\n[UI]\nTheme=dark\n' > "$(ksl)"
  [[ $start == other ]] && printf '[Daemon]\nTimeout=5\n' > "$(ksl)"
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

# the_lock_screen_shows_the_modules_question: a missing kscreenlockerrc gets group [UI] with the
# key set to true; one with a [UI] group gets the key there, and keeps its other keys.
fresh
install_all >/dev/null
if awk '/^\[/{ui=($0=="[UI]")} ui && $0=="ShowPromptInRegularAuthenticator=true"{found=1} END{exit !found}' "$(ksl)"; then
  ok "the_lock_screen_shows_the_modules_question (no file)"
else bad "the_lock_screen_shows_the_modules_question (no file)" "$(cat "$(ksl)" 2>&1)"; fi
rm -rf "$dir"
fresh
printf '[UI]\nTheme=dark\n\n[Daemon]\nTimeout=5\n' > "$(ksl)"
install_all >/dev/null
groups=$(awk '/^\[UI\]/' "$(ksl)" | wc -l)
if [[ $groups -eq 1 ]] && grep -qx 'Theme=dark' "$(ksl)" && awk '/^\[/{ui=($0=="[UI]")} ui && $0=="ShowPromptInRegularAuthenticator=true"{found=1} END{exit !found}' "$(ksl)"; then
  ok "the_lock_screen_shows_the_modules_question (a [UI] group)"
else bad "the_lock_screen_shows_the_modules_question (a [UI] group)" "$(cat "$(ksl)")"; fi
rm -rf "$dir"

# a_value_the_administrator_set_is_left_alone: false stays false, is named on standard error, and
# the uninstall leaves it too.
fresh
printf '[UI]\nShowPromptInRegularAuthenticator=false\n' > "$(ksl)"
before=$(cat "$(ksl)")
warning=$(install_all 2>&1 >/dev/null)
uninstall_all >/dev/null 2>&1
if [[ "$(cat "$(ksl)")" == "$before" && $warning == *ShowPromptInRegularAuthenticator=false* ]]; then
  ok a_value_the_administrator_set_is_left_alone
else bad a_value_the_administrator_set_is_left_alone "warning: $warning; file: $(cat "$(ksl)")"; fi
rm -rf "$dir"

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
