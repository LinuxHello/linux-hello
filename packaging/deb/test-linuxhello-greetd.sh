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
export LINUXHELLO_GREETD_LINK="$dir/dm.service" LINUXHELLO_GREETD_DEFAULT="$dir/X11/default" LINUXHELLO_GREETD_STATE="$dir/state/dm"
export LINUXHELLO_GREETD_SYSTEMCTL="$dir/systemctl"
# A stand-in for systemctl: "enable --force UNIT" sets the link when $dir/units has the unit, "disable
# UNIT" takes it away.
cat > "$dir/systemctl" <<'SH'
#!/bin/sh
dir=$(dirname "$0")
case "$1" in
  enable) [ -e "$dir/units/$3" ] || exit 1; ln -sfn "/usr/lib/systemd/system/$3" "$dir/dm.service" ;;
  disable) [ "$(basename "$(readlink "$dir/dm.service")")" != "$2" ] || rm "$dir/dm.service" ;;
esac
SH
chmod 755 "$dir/systemctl"
# What shows the login screen: the unit, and what Ubuntu's file says.
shown() { echo "$(basename "$(readlink "$LINUXHELLO_GREETD_LINK")") $(cat "$LINUXHELLO_GREETD_DEFAULT" 2>/dev/null)"; }
cmd="$here/linuxhello-greetd"; config=$LINUXHELLO_GREETD_CONFIG
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1: $2"; fi; }
reset() {
  rm -rf "$dir/agent.d" "$dir/units" "$dir/state" "$dir/dm.service"
  mkdir -p "$dir/units" "$dir/X11"; touch "$dir/units/greetd.service" "$dir/units/sddm.service"
  ln -s /lib/systemd/system/sddm.service "$dir/dm.service"; echo /usr/bin/sddm > "$dir/X11/default"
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
check "status says disabled at first" '[ "$("$cmd" status | head -1)" = disabled ]'
check "enable succeeds" '"$cmd" enable'
check "greetd runs the login screen" '[ "$(grep -A1 "was:" "$config" | tail -1)" = "command = \"cage -s -- linuxhello-greeter\"" ]'
check "the other session keeps its command" 'grep -qx "command = \"startplasma-wayland\"" "$config"'
check "the old command is only in the comment" '[ "$(grep -c agreety\ --cmd "$config")" = 1 ] && grep -q "^# linux-hello, was: command" "$config"'
check "the Agent is told greetd's account, not the other session's" 'grep -qx "Environment=LINUXHELLO_PROMPT_HOSTS=_greetd" "$LINUXHELLO_GREETD_DROPIN"'
check "status says enabled" '[ "$("$cmd" status | head -1)" = enabled ]'
cp "$config" "$dir/once"
check "enable twice changes nothing more" '"$cmd" enable && cmp -s "$config" "$dir/once"'
check "enable leaves the login screen of the computer alone" '[ "$(shown)" = "sddm.service /usr/bin/sddm" ]'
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
reset
check "switch enables the login screen too" '"$cmd" switch && [ "$("$cmd" status | head -1)" = enabled ]'
check "switch makes greetd the login screen in both places" '[ "$(shown | sed "s# .*/# #")" = "greetd.service greetd" ]'
check "status names it" '"$cmd" status | grep -qx "the login screen of this computer: greetd"'
check "switch twice remembers the first one" '"$cmd" switch && grep -qx unit=sddm.service "$LINUXHELLO_GREETD_STATE"'
check "disable gives the login screen back in both places" '"$cmd" disable && [ "$(shown)" = "sddm.service /usr/bin/sddm" ]'
check "and greetd its settings, and leaves nothing behind" 'cmp -s "$config" "$dir/before" && [ ! -e "$dir/state" ]'
"$cmd" switch >/dev/null; ln -sfn /lib/systemd/system/sddm.service "$dir/dm.service"; echo /usr/bin/sddm > "$dir/X11/default"
check "after an update of SDDM keep renews the switch" '"$cmd" keep && [ "$(shown | sed "s# .*/# #")" = "greetd.service greetd" ]'
check "which can still be undone" '"$cmd" disable && [ "$(shown)" = "sddm.service /usr/bin/sddm" ]'
check "without a switch keep changes nothing" '"$cmd" keep && [ "$(shown)" = "sddm.service /usr/bin/sddm" ]'
reset; rm "$dir/units/greetd.service"
check "a switch that fails changes no login screen" '! "$cmd" switch && [ "$(shown)" = "sddm.service /usr/bin/sddm" ] && [ ! -e "$LINUXHELLO_GREETD_STATE" ]'
reset; "$cmd" switch >/dev/null; rm "$dir/units/sddm.service"
check "with the old one gone greetd stays, so there is a login screen" '"$cmd" disable && [ "$(shown | sed "s# .*/# #")" = "greetd.service greetd" ]'
reset; rm "$dir/dm.service" "$dir/X11/default"; "$cmd" switch >/dev/null
check "a computer without a login screen gets none back" '"$cmd" disable && [ ! -L "$dir/dm.service" ] && [ ! -e "$dir/X11/default" ]'
reset; ln -sfn /usr/lib/systemd/system/greetd.service "$dir/dm.service"
echo "$(command -v greetd || echo /usr/sbin/greetd)" > "$dir/X11/default"
check "where greetd is the login screen already, disable leaves it" '"$cmd" switch && "$cmd" disable && [ "$(basename "$(readlink "$dir/dm.service")")" = greetd.service ]'
reset; ln -sfn /usr/lib/systemd/system/greetd.service "$dir/dm.service"
check "a switch made by hand in one place is completed, and can be undone" '"$cmd" switch && [ "$(shown | sed "s# .*/# #")" = "greetd.service greetd" ] && "$cmd" disable && [ "$(shown)" = "sddm.service /usr/bin/sddm" ]'
reset
rm "$config"
check "without greetd enable is refused and disable is no failure" '! "$cmd" enable && "$cmd" disable'
check "no temporary file is left behind" '[ -z "$(ls "$dir" | grep config)" ]'
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
