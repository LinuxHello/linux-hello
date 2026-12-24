# shellcheck shell=bash
# A login at the machine for the VM checks of the PAM module (scripts/ci/pam-sudo.sh and
# scripts/ci/pam-contexts.sh), sourced by them.
#
# The module offers Linux Hello to sudo only in a session that logind says is at this machine: on a
# seat, not remote, and active (#347, `session_at_this_machine` in crates/pam-linuxhello/src/client.rs).
# The test VMs are driven over SSH, and an SSH session is remote, so a check run from it gets the
# password straight away and proves nothing about Linux Hello (#434). These functions log a user in
# on a spare virtual terminal by itself, make that terminal the one in front, and run commands in
# that login, handing them over through a directory only that user and root can read.
#
#   console_start USER    log USER in on tty5 and bring tty5 to the front; sets console_session to
#                         logind's id of the login (empty if none appeared)
#   console_run LINE      run the shell line LINE in that login with this function's standard input
#                         as its own; prints its output and then "took N ms", and returns its exit code
#   console_back          end the login and put the machine back as it was
#
# console_start registers console_back to run when the script exits. Throwaway VMs only.

console_tty=tty5
console_jobs=/run/lh-console-session
console_user=
console_session=
console_front=1

console_start() {
  console_user=$1
  local home
  home=$(getent passwd "$console_user" | cut -d: -f6)
  console_front=$(sudo fgconsole 2>/dev/null || echo 1)
  sudo rm -rf "$console_jobs"
  sudo install -d -m 700 -o "$console_user" -g "$(id -gn "$console_user")" "$console_jobs"
  # The user's login shell, when it is on the spare terminal, runs every job file that appears and
  # leaves its output and exit code next to it. Elsewhere it reads ~/.profile as bash would.
  sudo tee "$home/.lh-console-runner" >/dev/null <<RUNNER
while :; do
  if [ -f $console_jobs/job ]; then
    mv $console_jobs/job $console_jobs/job.run
    bash $console_jobs/job.run > $console_jobs/out 2>&1; echo \$? > $console_jobs/rc.tmp
    mv $console_jobs/rc.tmp $console_jobs/rc
  fi
  sleep 0.2
done
RUNNER
  sudo test -e "$home/.bash_profile" && sudo mv "$home/.bash_profile" "$home/.bash_profile.lh-console"
  printf '[ "$(tty)" = /dev/%s ] && [ -f ~/.lh-console-runner ] && exec bash ~/.lh-console-runner\n[ -f ~/.profile ] && . ~/.profile\n' \
    "$console_tty" | sudo tee "$home/.bash_profile" >/dev/null
  sudo chown "$console_user:" "$home/.lh-console-runner" "$home/.bash_profile"
  sudo mkdir -p "/etc/systemd/system/getty@$console_tty.service.d"
  printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin %s --noclear %%I $TERM\n' "$console_user" \
    | sudo tee "/etc/systemd/system/getty@$console_tty.service.d/lh-console-session.conf" >/dev/null
  sudo systemctl daemon-reload
  sudo systemctl restart "getty@$console_tty"
  sudo chvt "${console_tty#tty}"
  trap console_back EXIT
  local _
  for _ in $(seq 50); do
    console_session=$(console_sessions | head -1)
    [[ -n "$console_session" ]] && break
    sleep 0.2
  done
}

# logind's ids of the user's logins on the spare terminal. Which column names the terminal depends on
# the release of systemd.
console_sessions() {
  loginctl list-sessions --no-legend | awk -v u="$console_user" -v t="$console_tty" '$3 == u { for (i = 4; i <= NF; i++) if ($i == t) print $1 }'
}

# Whether logind says the login is at this machine: what the module asks of a session for sudo.
console_at_this_machine() {
  local f="/run/systemd/sessions/$console_session"
  [[ -n "$console_session" ]] && grep -qx "REMOTE=0" "$f" && grep -qx "ACTIVE=1" "$f" && grep -q "^SEAT=." "$f"
}

console_run() {
  sudo tee "$console_jobs/in" >/dev/null
  sudo rm -f "$console_jobs/rc" "$console_jobs/out"
  # The job times the line itself, so a deadline check does not count the hand-over.
  printf 's=$(date +%%s%%N); ( %s ) < %s/in; rc=$?; echo "took $(( ($(date +%%s%%N) - s) / 1000000 )) ms"; exit $rc\n' \
    "$1" "$console_jobs" | sudo tee "$console_jobs/job.tmp" >/dev/null
  sudo chown "$console_user:" "$console_jobs/in" "$console_jobs/job.tmp"
  sudo mv "$console_jobs/job.tmp" "$console_jobs/job"
  local _
  for _ in $(seq 600); do sudo test -f "$console_jobs/rc" && break; sleep 0.2; done
  sudo cat "$console_jobs/out" 2>/dev/null
  return "$(sudo cat "$console_jobs/rc" 2>/dev/null || echo 124)"
}

console_back() {
  [[ -n "$console_user" ]] || return 0
  local home s
  home=$(getent passwd "$console_user" | cut -d: -f6)
  sudo rm -f "/etc/systemd/system/getty@$console_tty.service.d/lh-console-session.conf" "$home/.lh-console-runner" "$home/.bash_profile"
  sudo test -e "$home/.bash_profile.lh-console" && sudo mv "$home/.bash_profile.lh-console" "$home/.bash_profile"
  sudo rmdir "/etc/systemd/system/getty@$console_tty.service.d" 2>/dev/null
  sudo systemctl daemon-reload
  for s in $(console_sessions); do sudo loginctl terminate-session "$s"; done
  sudo systemctl restart "getty@$console_tty"
  sudo chvt "$console_front"
  sudo rm -rf "$console_jobs"
  console_user=
}
