#!/usr/bin/env bash
# Tests of linuxhello-greetd, the command of the package linuxhello-greeter that turns Linux Hello's
# login screen on and off in greetd's settings. Runs on files in a temporary directory, as any user.
#
#   packaging/deb/test-linuxhello-greetd.sh
# shellcheck disable=SC2016 # the checks are strings run by eval
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="$(mktemp -d)"; trap 'rm -rf "$dir"' EXIT
export LINUXHELLO_GREETD_CONFIG="$dir/config.toml" LINUXHELLO_GREETD_DROPIN="$dir/agent.d/50.conf"
cmd="$here/linuxhello-greetd"; config=$LINUXHELLO_GREETD_CONFIG
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1: $2"; fi; }
reset() {
  rm -rf "$dir/agent.d"
  cat > "$config" <<'TOML'
[terminal]
# The VT to run the greeter on.
vt = 7

[initial_session]
command = "startplasma-wayland"
user = "alice"

[default_session]
# `agreety` is the bundled login program.
command = "/usr/sbin/agreety --cmd /bin/sh"
user = "_greetd"
TOML
  cp "$config" "$dir/before"
}

reset
check "status says disabled at first" '[ "$("$cmd" status)" = disabled ]'
check "enable succeeds" '"$cmd" enable'
check "greetd runs the login screen" '[ "$(grep -A1 "was:" "$config" | tail -1)" = "command = \"cage -s -- linuxhello-greeter\"" ]'
check "the other session keeps its command" 'grep -qx "command = \"startplasma-wayland\"" "$config"'
check "the old command is only in the comment" '[ "$(grep -c agreety\ --cmd "$config")" = 1 ] && grep -q "^# linux-hello, was: command" "$config"'
check "the Agent is told greetd's account, not the other session's" 'grep -qx "Environment=LINUXHELLO_PROMPT_HOSTS=_greetd" "$LINUXHELLO_GREETD_DROPIN"'
check "status says enabled" '[ "$("$cmd" status)" = enabled ]'
cp "$config" "$dir/once"
check "enable twice changes nothing more" '"$cmd" enable && cmp -s "$config" "$dir/once"'
check "disable gives the file back as it was" '"$cmd" disable && cmp -s "$config" "$dir/before"'
check "disable takes the Agent's setting away" '[ ! -e "$dir/agent.d" ]'
check "disable twice is no failure" '"$cmd" disable && cmp -s "$config" "$dir/before"'

"$cmd" enable >/dev/null; sed -i 's/^vt = 7/vt = 1/' "$config"; "$cmd" disable >/dev/null
check "disable keeps another change made meanwhile" 'diff "$config" <(sed "s/^vt = 7/vt = 1/" "$dir/before")'
reset; "$cmd" enable >/dev/null; sed -i 's/^command = "cage.*/command = "tuigreet"/' "$config"; "$cmd" disable >/dev/null
check "disable keeps a command the administrator set since" 'diff "$config" <(sed "s/^command = .*agreety.*/command = \"tuigreet\"/" "$dir/before")'

reset; sed -i '/agreety --cmd/d' "$config"; cp "$config" "$dir/before"
check "settings without a command are refused and left alone" '! "$cmd" enable && cmp -s "$config" "$dir/before" && [ ! -e "$dir/agent.d" ]'
reset; sed -i 's/^user = "_greetd"/user = "x; rm"/' "$config"; cp "$config" "$dir/before"
check "a user name that is none is refused" '! "$cmd" enable && cmp -s "$config" "$dir/before"'
rm "$config"
check "without greetd enable is refused and disable is no failure" '! "$cmd" enable && "$cmd" disable'
check "no temporary file is left behind" '[ -z "$(ls "$dir" | grep config)" ]'
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
