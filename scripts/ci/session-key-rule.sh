#!/usr/bin/env bash
# The checks of the udev rules in security/udev/:
#   P-57 (ADR-0025): a virtual security key's device file belongs to the one user named in its uniq
#        field, not to whoever is in front on the seat (71-linuxhello-session-key.rules).
#   P-58 (ADR-0030): only the helper's group linuxhello-ctap may open /dev/uhid
#        (70-linuxhello-uhid.rules), and an input device made through /dev/uhid is off the seat and
#        ignored by libinput (72-linuxhello-uhid-input.rules).
# A small Python stand-in plays the uhid helper: it creates a FIDO device (or, for P-58, a boot
# keyboard) through /dev/uhid with the uniq field set and holds /dev/uhid open until it is killed.
# Prints PASS or FAIL per check and exits non-zero if any failed. Spikes 0121 and 0138 of the
# architecture repository tested the same design.
#
#   scripts/ci/session-key-rule.sh        in a throwaway VM with LH_CONFINEMENT_INSTALL=yes
#
# One check needs a second user in front on a seat: the script starts two login sessions on seat0
# with systemd-run and switches between them with chvt. Where no seat session can be made, that
# check fails; set LH_SESSION_KEY_NO_SEAT=yes to leave it out on purpose, and say so where the
# result is reported.
#
# It changes the machine it runs on: it creates the users lh, lhb and lhtest-uhid and the group
# linuxhello-ctap, puts lhtest-uhid in that group, loads the uhid module and installs the three rules
# as a package would. It removes the rules and stops the sessions on exit. It therefore refuses to run
# anywhere but a CI runner (GITHUB_ACTIONS=true) or a throwaway VM (LH_CONFINEMENT_INSTALL=yes).
#
# Needs: sudo, systemd, udev, python3, and the uhid kernel module (on Ubuntu cloud images it is in
# linux-modules-extra-<kernel>).
# The checks are strings that check() evaluates later, so they are single-quoted on purpose and the
# variables they read look unused to shellcheck.
# shellcheck disable=SC2016,SC2034
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2

if [[ "${GITHUB_ACTIONS:-}" != true && "${LH_CONFINEMENT_INSTALL:-}" != yes ]]; then
  echo "refusing to install udev rules on this machine: this script is for a CI runner or a throwaway VM." >&2
  echo "Set LH_CONFINEMENT_INSTALL=yes only in a VM you can delete." >&2
  exit 2
fi

rule_src=$PWD/security/udev/71-linuxhello-session-key.rules
uhid_src=$PWD/security/udev/70-linuxhello-uhid.rules
input_src=$PWD/security/udev/72-linuxhello-uhid-input.rules
for f in "$rule_src" "$uhid_src" "$input_src"; do [[ -f "$f" ]] || { echo "$f not found" >&2; exit 2; }; done
RULE=/usr/lib/udev/rules.d/71-linuxhello-session-key.rules
UHID_RULE=/usr/lib/udev/rules.d/70-linuxhello-uhid.rules
INPUT_RULE=/usr/lib/udev/rules.d/72-linuxhello-uhid-input.rules
work=$(mktemp -d)

# udev does not undo a rule's group and mode when the rule goes, so put back the kernel's default.
uhid_default() { [[ -e /dev/uhid ]] && sudo chown root:root /dev/uhid && sudo chmod 0600 /dev/uhid; }
cleanup() {
  sudo pkill -9 -u lhtest-uhid -f lhtest-uhid-standin 2>/dev/null
  sudo systemctl stop lhtest-seat-7 lhtest-seat-8 2>/dev/null
  sudo rm -f "$RULE" "$UHID_RULE" "$INPUT_RULE"
  uhid_default
  sudo udevadm control --reload 2>/dev/null
  sudo chvt 1 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

sudo modprobe uhid || { echo "the uhid kernel module is missing" >&2; exit 2; }
for u in lh lhb; do id "$u" >/dev/null 2>&1 || sudo useradd --create-home --shell /usr/sbin/nologin "$u"; done
id lhtest-uhid >/dev/null 2>&1 || sudo useradd --system --no-create-home --shell /usr/sbin/nologin lhtest-uhid
getent group linuxhello-ctap >/dev/null || sudo groupadd --system linuxhello-ctap
sudo usermod -a -G linuxhello-ctap lhtest-uhid
UA=$(id -u lh); UB=$(id -u lhb)

# The stand-in for the uhid helper: `standin.py <uniq> [keyboard]` creates the device (a FIDO key,
# or a boot keyboard) and waits to be killed. The kernel removes the device when the process ends
# and /dev/uhid is closed.
cat > "$work/lhtest-uhid-standin.py" <<'PY'
import os, struct, sys, time
FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00,
              0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75,
              0x08, 0x95, 0x40, 0x91, 0x02, 0xC0])
KEYBOARD = bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
                  0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01,
                  0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01,
                  0x75, 0x03, 0x91, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07,
                  0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0])
keyboard = len(sys.argv) > 2 and sys.argv[2] == "keyboard"
rd, product = (KEYBOARD, 0xF1D1) if keyboard else (FIDO, 0xF1D0)
UHID_CREATE2 = 11
ev = bytearray(4380)  # sizeof(struct uhid_event)
struct.pack_into("<I", ev, 0, UHID_CREATE2)
name = b"Linux Hello test keyboard" if keyboard else b"Linux Hello test key"
uniq = sys.argv[1].encode()
ev[4:4 + len(name)] = name
ev[4 + 128 + 64:4 + 128 + 64 + len(uniq)] = uniq          # name[128], phys[64], uniq[64]
o = 4 + 256
struct.pack_into("<HHIIII", ev, o, len(rd), 3, 0x1209, product, 1, 0)  # rd_size, BUS_USB, ids
ev[o + 20:o + 20 + len(rd)] = rd
fd = os.open("/dev/uhid", os.O_RDWR)
os.write(fd, bytes(ev))
while True:
    time.sleep(60)
PY
chmod 755 "$work" "$work/lhtest-uhid-standin.py"

set +e +o pipefail
fail=0
check() { # name, command that succeeds when the property holds; a failure shows what the command said
  local out
  if out=$(eval "$2" 2>&1); then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail + 1)); printf '     %s\n' "$(printf '%s' "$out" | head -3)"; fi
}
settle() { sudo udevadm control --reload; sudo udevadm settle; }
# The hidraw file whose uniq is exactly the given string, or nothing.
node_of() {
  local d
  for d in /sys/class/hidraw/hidraw*; do
    [[ -e $d ]] || continue
    grep -qxF "HID_UNIQ=$1" "$d/device/uevent" 2>/dev/null && { echo "/dev/$(basename "$d")"; return; }
  done
}
wait_node() { local n; for _ in $(seq 50); do n=$(node_of "$1"); [[ -n $n ]] && { sudo udevadm settle; echo "$n"; return; }; sleep 0.1; done; }
make_key() { # uniq: starts the stand-in for that uniq and prints the device file
  sudo -u lhtest-uhid python3 -I "$work/lhtest-uhid-standin.py" "$1" >/dev/null 2>&1 &
  wait_node "$1"
}
# The event file of the input device whose uniq is exactly the given string, or nothing.
input_of() {
  local d
  for d in /sys/class/input/event*; do
    [[ -e $d ]] || continue
    [[ "$(cat "$d/device/uniq" 2>/dev/null)" == "$1" ]] && { echo "/dev/input/$(basename "$d")"; return; }
  done
}
make_keyboard() { # uniq: starts the stand-in for a keyboard with that uniq and prints its event file
  local n
  sudo -u lhtest-uhid python3 -I "$work/lhtest-uhid-standin.py" "$1" keyboard >/dev/null 2>&1 &
  for _ in $(seq 50); do n=$(input_of "$1"); [[ -n $n ]] && { sudo udevadm settle; echo "$n"; return; }; sleep 0.1; done
}
drop_keys() { sudo pkill -9 -u lhtest-uhid -f lhtest-uhid-standin; sleep 0.5; sudo udevadm settle; }
can_open() { sudo -u "$1" python3 -I -c 'import os,sys; os.close(os.open(sys.argv[1], os.O_RDWR))' "$2"; }
props() { udevadm info -q property -n "$1"; }
parent_props() { local p; p=$(udevadm info -q path -n "$1"); udevadm info -q property -p "${p%/*}"; }
current_tags() { props "$1" | grep '^CURRENT_TAGS='; }
owner_mode() { stat -c '%u %a' "$1"; }

uhid_trigger() { settle; sudo udevadm trigger --subsystem-match=misc --sysname-match=uhid --action=add; sudo udevadm settle; }

# P-58: /dev/uhid. Without the rule it is root's alone: the precondition the rule is there to change.
sudo rm -f "$UHID_RULE"; uhid_default; uhid_trigger
check "without_the_uhid_rule_the_helpers_group_cannot_open_uhid" '! can_open lhtest-uhid /dev/uhid'
sudo install -D -m644 "$uhid_src" "$UHID_RULE"; uhid_trigger
check "the_rules_pass_udevadm_verify" 'udevadm verify "$uhid_src" "$input_src" "$rule_src"'
check "uhid_belongs_to_root_and_the_helpers_group_with_mode_0660" '[[ "$(stat -c "%U %G %a" /dev/uhid)" == "root linuxhello-ctap 660" ]]'
check "a_member_of_the_helpers_group_can_open_uhid" 'can_open lhtest-uhid /dev/uhid'
check "a_user_outside_the_group_cannot_open_uhid" '! can_open lh /dev/uhid && ! can_open lhb /dev/uhid'

# P-58: an input device made through /dev/uhid. Without the rule, the stock rules give a keyboard to
# the seat: the precondition.
sudo rm -f "$INPUT_RULE"; settle
K=$(make_keyboard "lhtest-keyboard")
check "the_stand_in_creates_a_keyboard" '[[ -n "$K" ]] && props $K | grep -q "^DEVPATH=/devices/virtual/misc/uhid/"'
# 71-seat.rules tags the parent input device (inputN) for the seat, not its event file.
check "without_the_input_rule_the_keyboard_is_a_seat_keyboard" 'props $K | grep -q "^ID_INPUT_KEYBOARD=1" && parent_props $K | grep "^CURRENT_TAGS=" | grep -q ":seat:"'
drop_keys
sudo install -D -m644 "$input_src" "$INPUT_RULE"; settle
K=$(make_keyboard "lhtest-keyboard")
check "a_uhid_keyboard_has_no_id_input_properties" '[[ -n "$K" ]] && ! props $K | grep -q "^ID_INPUT"'
check "a_uhid_keyboard_is_ignored_by_libinput" 'props $K | grep -q "^LIBINPUT_IGNORE_DEVICE=1"'
check "a_uhid_keyboard_is_not_tagged_for_the_seat" '! current_tags $K | grep -Eq ":(seat|uaccess|power-switch):"'
check "a_uhid_keyboards_parent_input_device_is_off_the_seat_too" '! parent_props $K | grep -q "^ID_INPUT" && ! parent_props $K | grep "^CURRENT_TAGS=" | grep -Eq ":(seat|uaccess|power-switch):"'
check "no_user_can_open_a_uhid_keyboard" '! can_open lh $K && ! can_open lhb $K'
drop_keys

# Without the rule, what the distribution gives a key: the precondition the rule is there to change.
sudo rm -f "$RULE"; settle
N=$(make_key "linuxhello-uid-$UA")
check "the_stand_in_creates_a_key" '[[ -n "$N" ]]'
check "without_the_rule_the_key_is_tagged_for_the_seat" 'current_tags $N | grep -q uaccess'
drop_keys

sudo install -D -m644 "$rule_src" "$RULE"; settle

N=$(make_key "linuxhello-uid-$UA")
check "the_key_is_a_uhid_device" '[[ -n "$N" ]] && props $N | grep -q "^DEVPATH=/devices/virtual/misc/uhid/"'
check "the_node_is_owned_by_the_named_user_and_closed_to_everyone_else" '[[ "$(owner_mode $N)" == "$UA 600" ]] && [[ "$(stat -c %g $N)" == 0 ]]'
check "the_node_is_not_tagged_for_the_seat" '! current_tags $N | grep -q uaccess'
# The snap tags exist only where snapd wrote rules for the browser; without them, only the property.
if compgen -G '/etc/udev/rules.d/70-snap.firefox*.rules' >/dev/null; then
  check "the_node_is_still_a_security_token_for_snap_browsers" 'props $N | grep -q "^ID_SECURITY_TOKEN=1" && current_tags $N | grep -q snap_firefox'
else
  check "the_node_is_still_a_security_token_for_snap_browsers" 'props $N | grep -q "^ID_SECURITY_TOKEN=1"'
  echo "     (the Firefox snap is not installed here, so its tag was not checked)"
fi
check "the_named_user_can_open_the_node" 'can_open lh $N'
check "a_second_user_cannot_open_the_node" '! can_open lhb $N'
check "the_helper_itself_cannot_open_the_node_it_made" '! can_open lhtest-uhid $N'

N2=$(make_key "linuxhello-uid-$UB")
check "two_users_each_get_their_own_node" '[[ -n "$N2" && "$N2" != "$N" && "$(owner_mode $N2)" == "$UB 600" && "$(owner_mode $N)" == "$UA 600" ]]'
check "neither_user_can_open_the_others_node" '! can_open lhb $N && ! can_open lh $N2'
drop_keys

for bad in "linuxhello-uid-${UA}x" "linuxhello-uid-" "linuxhello-uid-$UA;$UB"; do
  N=$(make_key "$bad")
  check "a_uniq_that_is_not_a_number_leaves_the_node_closed ($bad)" '[[ -n "$N" && "$(owner_mode $N)" == "0 600" ]] && ! current_tags $N | grep -q uaccess && ! can_open lh $N && ! can_open lhb $N'
  drop_keys
done

N=$(make_key "someone-else-$UA")
check "a_key_without_the_linux_hello_prefix_is_left_to_the_stock_rules" '[[ -n "$N" ]] && current_tags $N | grep -q uaccess'
drop_keys

# A real seat: lhb's session in front, lh's in the background. logind gives the user in front an
# ACL on every file tagged uaccess; the rule must keep lh's key away from lhb.
seat_session() { # user, vt: starts a login session on seat0 and prints its id
  sudo systemd-run -q --unit="lhtest-seat-$2" -p PAMName=login -p User="$1" -p TTYPath="/dev/tty$2" \
    -p StandardInput=tty -p TTYReset=yes sleep 600 2>/dev/null
  local id
  for _ in $(seq 50); do
    id=$(loginctl --no-legend list-sessions | awk -v u="$1" '$3==u && $4=="seat0" {print $1}')
    [[ -n $id ]] && { echo "$id"; return; }
    sleep 0.1
  done
}
if [[ "${LH_SESSION_KEY_NO_SEAT:-}" == yes ]]; then
  echo "NOT RUN with_the_rule_the_user_in_front_on_the_seat_cannot_open_another_users_key (LH_SESSION_KEY_NO_SEAT=yes)"
else
  SB=$(seat_session lhb 7); SA=$(seat_session lh 8)
  sudo chvt 7; sleep 1
  check "the_second_user_is_in_front_on_the_seat" '[[ -n "$SA" && -n "$SB" && "$(loginctl show-session "$SB" -p Active --value)" == yes ]]'
  N=$(make_key "linuxhello-uid-$UA")
  check "with_the_rule_the_user_in_front_on_the_seat_cannot_open_another_users_key" '[[ -n "$N" ]] && ! can_open lhb $N && can_open lh $N'
  drop_keys
  K=$(make_keyboard "lhtest-keyboard")
  check "the_user_in_front_on_the_seat_cannot_open_a_uhid_keyboard" '[[ -n "$K" ]] && ! can_open lhb $K && ! can_open lh $K'
  drop_keys
fi

echo
if ((fail)); then echo "$fail check(s) failed"; exit 1; fi
echo "all checks passed"
