#!/usr/bin/env bash
# The checks are strings run by eval, which shellcheck does not read, so it cannot see their uses.
# shellcheck disable=SC2016,SC2034,SC2059,SC2329
# The unlock window (ADR-0029) on a real machine: the Agent, the TPM provider and the PAM module as
# the prototype installs them, a real logind, and a software TPM. A user's unlock window is one byte
# in the TPM, the unlock index U: 1 while a fingerprint or face match may open the user's root key,
# 0 or never written while only the PIN can. A right PIN at the lock screen writes 1 (#521); the
# Agent writes 0 when the user's session locks, when the user's last session ends, and when the
# Agent starts (#502); the TPM itself empties U at every boot. This script reads U straight from the
# TPM (`tpm2_nvread`, which needs no password: U is read with its own empty one) after each step.
# Prints PASS or FAIL per check and exits non-zero if any failed.
#
#   scripts/ci/unlock-window.sh          run in a throwaway VM with /dev/tpmrm0 (make
#                                        vm-test-unlock-window in the workstation repository)
#   scripts/ci/unlock-window.sh reboot   after the VM was rebooted with the window open: checks that
#                                        the boot emptied it
#
# The lock screen's PAM stack (/etc/pam.d/kde, context unlock) is driven with pamtester in a console
# login of the user (scripts/ci/console-session.sh), which is where the user's session is, so that
# `loginctl lock-session` locks the session the window belongs to.
#
# It changes the machine it runs on (the installer's changes with --lock-screen and --console,
# pamtester, tpm2-tools, a user lhwin, an automatic login of that user on tty5 while it runs, and a
# stand-in /etc/pam.d/kde where Plasma is not installed), so it refuses to run anywhere but a
# throwaway VM (LH_CONFINEMENT_INSTALL=yes). Needs what scripts/prototype/install.sh --no-build
# needs, already built under target/. Not covered: a suspend (logind's PrepareForSleep), and a
# hardware TPM (#136).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
# shellcheck source=scripts/ci/console-session.sh
source scripts/ci/console-session.sh
if [[ "${LH_CONFINEMENT_INSTALL:-}" != yes ]]; then
  echo "refusing to change this machine: this script is for a throwaway VM (LH_CONFINEMENT_INSTALL=yes)." >&2
  exit 2
fi
phase=${1:-run}
user=lhwin
pin=246810
fail=0
check() { # name, command that succeeds when the property holds
  local out
  if out=$(eval "$2" 2>&1); then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail + 1)); printf '     %s\n' "$(printf '%s' "$out" | tail -4)"; fi
}
uid=$(id -u "$user" 2>/dev/null)
record() { echo "/var/lib/linuxhello/users/$uid/pin-root.toml"; }
# The handle of the user's unlock index, from the Agent's PIN record (`index = <n>` in [unlock]).
index() { sudo sed -n '/^\[unlock\]/,/^\[/s/^index *= *\([0-9]*\)$/\1/p' "$(record)" | head -1; }
# U as the TPM has it: 1, 0, or "unset" for an index not written since the boot.
window() {
  local h out
  h=$(printf '0x%08x' "$(index)") || return 1
  if out=$(sudo tpm2_nvread "$h" -s 1 2>&1 | od -An -tu1 | tr -d ' \n') && [[ -n "$out" ]]; then echo "$out"
  elif sudo tpm2_nvreadpublic "$h" 2>/dev/null | grep -q 'nv_written\|NV_WRITTEN'; then echo error
  else echo unset; fi
}
closed() { local w; w=$(window); echo "window: $w"; [[ $w == 0 || $w == unset ]]; }
open_() { local w; w=$(window); echo "window: $w"; [[ $w == 1 ]]; }
# The Agent's audit events since $1 (a time for journalctl), as "event cause" lines.
events() { sudo journalctl -q --no-pager --since "$1" -o json SYSLOG_IDENTIFIER=linuxhello-agent 2>/dev/null \
  | python3 -c 'import sys, json
for l in sys.stdin:
    j = json.loads(l)
    if j.get("LH_EVENT", "").startswith("window"): print(j["LH_EVENT"], j.get("LH_CAUSE", j.get("LH_REASON", "")))'; }
# The lock screen: pamtester runs the kde stack for the user, with the PIN on standard input, in the
# user's console login.
unlock_screen() { printf '%s\n' "$1" | console_run "timeout 90 pamtester kde $user authenticate"; }

if [[ $phase == reboot ]]; then
  # The boot empties U (clear_stclear): it reads as never written, which the Agent's 0 would not.
  check "the_window_is_closed_after_a_reboot_without_the_agent_writing" '[ "$(window)" = unset ]'
  # At its start the Agent closes every window; after a boot there is nothing to close, and it must
  # say so as closed, not as a failure (it waits for the provider, which starts first but listens later).
  check "the_agent_start_after_a_boot_reports_no_failed_close" \
    'sleep 3; e=$(events "$(uptime -s)"); echo "$e"; grep -q "^window_closed start" <<<"$e" && ! grep -q "^window_not_closed" <<<"$e"'
  check "after_the_reboot_the_pin_opens_it_again" \
    'console_start "$user"; [ -n "$console_session" ] && unlock_screen "$pin" >/dev/null && open_'
  console_back
  echo
  if [[ $fail -eq 0 ]]; then echo "All checks passed."; else echo "$fail check(s) failed."; exit 1; fi
  exit 0
fi

for p in pamtester tpm2-tools; do
  dpkg -s "$p" >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$p" >/dev/null 2>&1 \
    || { echo "$p is missing and could not be installed" >&2; exit 2; }
done
if [[ ! -f /etc/pam.d/kde ]]; then
  printf '# stand-in for the Plasma lock screen (scripts/ci/unlock-window.sh)\n@include common-auth\n@include common-account\n' \
    | sudo tee /etc/pam.d/kde >/dev/null
fi
bash scripts/prototype/install.sh --no-build --lock-screen --console || exit 2

id "$user" >/dev/null 2>&1 || sudo useradd --create-home --shell /bin/bash "$user"
uid=$(id -u "$user")
# A clean state: no PIN record or lockout of an earlier run, a software TPM that allows many tries.
sudo tpm2_dictionarylockout --clear-lockout >/dev/null 2>&1
sudo tpm2_dictionarylockout --setup-parameters --max-tries=100 --recovery-time=10 --lockout-recovery-time=10 >/dev/null 2>&1
sudo systemctl stop linuxhello-agent
sudo rm -rf "/var/lib/linuxhello/users/$uid" /var/lib/linuxhello/pinlock.toml
sudo systemctl start linuxhello-agent
sleep 2
T0=$(date +%s)

check "pin_set_for_the_user" \
  'printf "%s\n%s\n" "$pin" "$pin" | sudo -u "$user" /usr/bin/linuxhello-ctl pin set 2>&1 | grep -q "Done\.$"'
check "the_agent_holds_a_sleep_delay_inhibitor" 'systemd-inhibit --list --no-pager --no-legend 2>/dev/null | grep -i "linux hello" | grep -q "sleep.*delay"'
check "the_pin_record_has_an_unlock_index" '[ -n "$(index)" ]'
# Setting the PIN is a PIN entry too: the provider makes U and writes 1 to it with the new PIN
# (`enrol_with_unlock` in crates/linuxhello-tpm-provider/src/client.rs), so the window is open until the
# next lock, logout, Agent start or boot.
check "setting_the_pin_opens_the_window" 'open_'

console_start "$user"
check "the_user_has_a_session_at_this_machine" 'console_at_this_machine'
check "a_lock_closes_the_window_the_pin_set_opened" \
  'sudo loginctl lock-session "$console_session"; for _ in $(seq 20); do closed >/dev/null && break; sleep 0.25; done; closed'

check "a_wrong_pin_at_the_lock_screen_opens_nothing" '! unlock_screen 999999 >/dev/null; closed'
check "the_right_pin_at_the_lock_screen_opens_the_window" 'unlock_screen "$pin" >/dev/null && open_'

t=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1
check "unlock_ends_when_the_session_locks" \
  'sudo loginctl lock-session "$console_session"; for _ in $(seq 20); do closed >/dev/null && break; sleep 0.25; done; closed'
check "the_lock_is_in_the_audit_log" 'events "$t" | tee /dev/stderr | grep -q "^window_closed lock"'

unlock_screen "$pin" >/dev/null
t=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1
check "unlock_ends_when_the_user_logs_out" \
  'open_ && console_back && for _ in $(seq 40); do closed >/dev/null && break; sleep 0.25; done; closed'
check "the_logout_is_in_the_audit_log" 'events "$t" | tee /dev/stderr | grep -q "^window_closed logout"'

console_start "$user"
unlock_screen "$pin" >/dev/null
t=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1
check "a_starting_agent_closes_every_window" \
  'open_ && sudo systemctl restart linuxhello-agent && for _ in $(seq 40); do closed >/dev/null && break; sleep 0.25; done; closed'
check "the_start_is_in_the_audit_log" 'events "$t" | tee /dev/stderr | grep -q "^window_closed start"'

# A missed write: the provider does not answer when the session locks. The Agent must say so and
# must not report the window closed; the window stays as the TPM has it (open).
sleep 2; unlock_screen "$pin" >/dev/null
t=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1
check "a_missed_close_leaves_the_window_as_the_tpm_has_it" \
  'open_ && sudo systemctl stop linuxhello-tpm-provider && sudo loginctl lock-session "$console_session" && sleep 3 && open_'
check "a_missed_close_is_audited_and_not_reported_closed" \
  'e=$(events "$t"); echo "$e"; grep -q "^window_not_closed lock" <<<"$e" && ! grep -q "^window_closed lock" <<<"$e"'
sudo systemctl start linuxhello-tpm-provider; sleep 2

check "no_confinement_denial_in_the_log" \
  '! sudo journalctl -k --no-pager --since "@$T0" 2>/dev/null | grep -E "apparmor=\"DENIED\".*linuxhello|type=1326" | head -3 | grep .'

# Leave the window open for the reboot phase.
unlock_screen "$pin" >/dev/null
echo "     window before the reboot: $(window)"
console_back
echo
if [[ $fail -eq 0 ]]; then echo "All checks passed."; else echo "$fail check(s) failed."; exit 1; fi
