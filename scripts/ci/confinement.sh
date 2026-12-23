#!/usr/bin/env bash
# The confinement checks of the Agent on a real system bus: install the unit, the bus policy, the
# sysusers entry and the AppArmor profile of security/ exactly as a package would, start the
# Agent under an enforcing profile, and check with real users what ADR-0014 and section 8 of the
# architecture say. Prints PASS or FAIL per check and exits non-zero if any failed.
#
#   scripts/ci/confinement.sh        run by the `confinement` job of ci.yml on a GitHub-hosted runner
#
# It changes the machine it runs on: it creates the users linuxhello and lh, installs files under
# /usr, /etc and /var, loads an AppArmor profile and starts a unit. It therefore refuses to run
# anywhere but a CI runner (GITHUB_ACTIONS=true) or a throwaway VM (LH_CONFINEMENT_INSTALL=yes).
# The maintainer's VM run of the same checks (make vm-test-agent in the workstation repository)
# stays for Ubuntu 26.04 and other releases.
#
# Needs: the static binaries of the Agent and the face helper (cargo build --release --target
# x86_64-unknown-linux-musl -p linuxhello-agent -p linuxhello-face-helper), sudo, systemd, AppArmor, python3-dbus and python3-gi.
set -uo pipefail
cd "$(dirname "$0")/../.."

if [[ "${GITHUB_ACTIONS:-}" != true && "${LH_CONFINEMENT_INSTALL:-}" != yes ]]; then
  echo "refusing to install the Agent on this machine: this script is for a CI runner or a throwaway VM." >&2
  echo "Set LH_CONFINEMENT_INSTALL=yes only in a VM you can delete." >&2
  exit 2
fi

root=$PWD
sec=$root/security
bin=$root/target/x86_64-unknown-linux-musl/release/linuxhello-agent
face_bin=$root/target/x86_64-unknown-linux-musl/release/linuxhello-face-helper
for f in "$bin" "$face_bin" "$sec/systemd/linuxhello-face.socket" "$sec/systemd/linuxhello-face@.service" \
         "$sec/systemd/linuxhello-face-enrol.socket" "$sec/systemd/linuxhello-face-enrol@.service" \
         "$sec/apparmor/linuxhello-face-helper" "$sec/apparmor/linuxhello-face-enrol" "$sec/dbus/io.github.LinuxHello.Agent1.conf" "$sec/dbus/io.github.LinuxHello.Agent1.service" "$sec/systemd/linuxhello-agent.service" \
         "$sec/systemd/linuxhello.sysusers" "$sec/apparmor/linuxhello-agent"; do
  [[ -f "$f" ]] || { echo "$f not found" >&2; exit 2; }
done

# The test users of the checks below: lh is an ordinary user, nobody exists already.
id lh >/dev/null 2>&1 || sudo useradd --create-home --shell /usr/sbin/nologin lh

# The checks pipe an answer into `grep -q`, which quits at the first match: with pipefail the
# writer would then fail with SIGPIPE and the check with it.
set +e +o pipefail
N=io.github.LinuxHello.Agent1; P=/io/github/LinuxHello/Agent1; fail=0
check() { # name, command that succeeds when the property holds; a failure shows what the command said
  local out
  if out=$(eval "$2" 2>&1); then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail + 1)); printf '     %s\n' "$(printf '%s' "$out" | head -3)"; fi
}
call() { sudo -u "$1" busctl --system call "${@:2}" 2>&1; }

sudo systemd-sysusers $sec/systemd/linuxhello.sysusers
sudo install -D -m755 $bin /usr/libexec/linuxhello/linuxhello-agent
sudo install -D -m644 $sec/dbus/io.github.LinuxHello.Agent1.conf /usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf
sudo install -D -m644 $sec/dbus/io.github.LinuxHello.Agent1.service /usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service
sudo install -m644 $sec/apparmor/linuxhello-agent /etc/apparmor.d/linuxhello-agent
# Ubuntu 24.04 has polkit 124, which cannot name the caller's unit: it has rules of its own (#666).
rules=$sec/polkit
if [[ "$(. /etc/os-release && echo "$ID $VERSION_ID")" == "ubuntu 24.04" ]]; then rules=$rules/ubuntu-24.04; fi
sudo install -D -m644 "$rules/50-linuxhello-agent.rules" /etc/polkit-1/rules.d/50-linuxhello-agent.rules
sudo install -D -m644 $sec/polkit/io.github.LinuxHello.policy /usr/share/polkit-1/actions/io.github.LinuxHello.policy
sudo systemctl restart polkit; sleep 1
sudo install -m644 $sec/systemd/linuxhello-agent.service /usr/lib/systemd/system/linuxhello-agent.service
sudo apparmor_parser -r /etc/apparmor.d/linuxhello-agent
# The face helper (ADR-0023, amendments of 2026-12-01 and 2026-12-02; #272, #315): its binary, and
# for each of its two roles a profile, a socket and a unit.
sudo install -D -m755 $face_bin /usr/libexec/linuxhello/linuxhello-face-helper
for p in linuxhello-face-helper linuxhello-face-enrol; do sudo install -m644 $sec/apparmor/$p /etc/apparmor.d/$p; done
for u in linuxhello-face.socket linuxhello-face@.service linuxhello-face-enrol.socket linuxhello-face-enrol@.service; do
  sudo install -m644 "$sec/systemd/$u" "/usr/lib/systemd/system/$u"
done
sudo apparmor_parser -r /etc/apparmor.d/linuxhello-face-helper /etc/apparmor.d/linuxhello-face-enrol
# The runner has no camera, so the face checks below, which play Howdy with a stand-in, could not
# pass the infrared check (#141): an administrator's layer turns face_requires_ir off for them. The
# check face_is_not_tried_without_an_infrared_camera asks the helper for an infrared camera directly.
sudo install -d -m755 /etc/linuxhello /etc/linuxhello/policy.d
printf '[methods]\nface_requires_ir = false\n' | sudo tee /etc/linuxhello/policy.d/50-no-camera.toml >/dev/null
sudo chmod 644 /etc/linuxhello/policy.d/50-no-camera.toml
sudo systemctl reload dbus; sudo systemctl daemon-reload
sudo apt-get install -y --no-install-recommends python3-dbus python3-gi >/dev/null 2>&1
sudo systemctl stop linuxhello-agent 2>/dev/null; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
# An earlier run in this machine left the test user's policy layer; the checks below expect none (#728).
sudo rm -f "/var/lib/linuxhello/users/$(id -u lh)/policy.toml"
T0=$(date +%s)
sudo systemctl restart linuxhello-face.socket linuxhello-face-enrol.socket
sudo systemctl start linuxhello-agent
for _ in 1 2 3 4 5 6 7 8 9 10; do busctl --system list --no-pager 2>/dev/null | grep -q "^$N " && break; sleep 1; done

PID=$(systemctl show -p MainPID --value linuxhello-agent)
check "unit_starts_with_the_profile_enforcing" '[ "$(systemctl is-active linuxhello-agent)" = active ] && sudo grep -qx "linuxhello-agent (enforce)" /sys/kernel/security/apparmor/profiles'
# Ubuntu 26.04 (systemd 259, kernel 7.0) stacks the profile with "unconfined": the label is
# "linuxhello-agent//&unconfined (enforce)", which is the profile's restrictions and no more.
check "agent_process_runs_confined_in_enforce_mode" 'sudo cat /proc/$PID/attr/current | grep -Eq "^linuxhello-agent(//&[a-z]+)? \(enforce\)$"'
check "name_is_owned_by_the_agents_user" 'busctl --system list --no-pager | grep -q "$N .*linuxhello .*linuxhello-agent.service"'
for u in lh nobody; do
  check "any_user_reaches_the_agents_methods_($u)" 'call $u $N $P $N GetState s bad | grep -q "invalid argument"'
  check "properties_are_denied_($u)" 'call $u $N $P org.freedesktop.DBus.Properties GetAll s $N | grep -q "Access denied"'
done

ID=$(python3 -c 'import hashlib;d=hashlib.sha256();d.update(b"io.github.LinuxHello.PromptId1")
for a in ["vmtest","tty2","s9"]:
    d.update(len(a).to_bytes(8,"big"));d.update(a.encode())
print(d.hexdigest())')
LHUID=$(id -u lh)
# A prompt lives as long as the connection that opened it (the Agent drops it when that connection
# leaves the bus), so the opener is a process that keeps its connection while the checks run.
cat > /tmp/opener.py <<'PY'
import sys, time, dbus
N, P = "io.github.LinuxHello.Agent1", "/io/github/LinuxHello/Agent1"
import os
agent = dbus.Interface(dbus.SystemBus().get_object(N, P), N)
agent.OpenPrompt(sys.argv[1], dbus.Int64(int(sys.argv[2])))
print("OPENED", flush=True)
# Only the connection that opened a prompt may report on it (ADR-0014, amendment of 2026-11-22),
# so this process reports once when the flow check below asks it to.
for _ in range(int(sys.argv[3]) * 10):
    if os.path.exists("/tmp/report-now"):
        os.remove("/tmp/report-now")
        agent.ReportState(sys.argv[1], "State", ["scanning"])
    time.sleep(0.1)
PY
chmod 644 /tmp/opener.py
sudo -u lh python3 /tmp/opener.py $ID $LHUID 90 > /tmp/opener.out 2>&1 &
OPENER=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q OPENED /tmp/opener.out && break; sleep 1; done
check "a_user_opens_a_prompt_for_itself" 'grep -q OPENED /tmp/opener.out'
check "the_user_reads_its_own_prompt" 'call lh $N $P $N GetState s $ID | grep -q idle'
for op in "GetState s $ID" "Subscribe s $ID" "ReportState ssas $ID State 1 scanning"; do
  check "another_user_is_refused_(${op%% *})" 'call nobody $N $P $N $op | grep -q "not allowed"'
done
check "another_user_cannot_open_a_prompt_for_someone_else" 'call nobody $N $P $N OpenPrompt sx $(echo $ID | tr 0-9a-f 1-9a-f0) $LHUID | grep -q "not allowed"'
check "another_user_cannot_take_the_name" 'call nobody org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus RequestName su $N 0 | grep -q "Access denied"'

# The user policy layer (ADR-0018): kept by the Agent under its state directory. A change over the
# bus needs the user's PIN on a prompt of the caller's own connection (amendment of 2026-12-06,
# P-56); lh has no PIN here and busctl opens a new connection per call, so every change over the
# bus is refused, and the checks store the layers they need as the Agent's own user instead.
store_layer() { printf '%s\n' "$1" | sudo -u linuxhello sh -c 'umask 077; d=/var/lib/linuxhello/users/'"$LHUID"'; mkdir -p "$d" && cat > "$d/policy.toml.new" && mv "$d/policy.toml.new" "$d/policy.toml"'; }
POLICY='[methods]
biometrics_allowed = false'
check "a_user_cannot_set_its_policy_layer_over_the_bus_without_its_pin" 'call lh $N $P $N SetUserPolicy ss $ID "$POLICY" | grep -q "not allowed"'
check "the_refused_change_stored_nothing" 'call lh $N $P $N GetUserPolicy | grep -qx "s \"\""'
check "the_one_argument_form_is_refused" '! call lh $N $P $N SetUserPolicy s "$POLICY" >/dev/null'
store_layer "$POLICY"
check "the_user_reads_its_own_policy_layer" 'call lh $N $P $N GetUserPolicy | grep -q "biometrics_allowed = false"'
check "another_user_sees_only_its_own_empty_layer" 'call nobody $N $P $N GetUserPolicy | grep -qx "s \"\""'
check "a_policy_the_schema_rejects_is_refused" 'call lh $N $P $N SetUserPolicy ss $ID "invalid = toml" | grep -q "TOML parse error"'
check "the_refused_policy_left_the_stored_layer_alone" 'call lh $N $P $N GetUserPolicy | grep -q "biometrics_allowed = false"'
check "the_user_reads_its_own_effective_policy" 'call lh $N $P $N GetEffectivePolicy | grep -q "methods.biometrics_allowed = false"'
check "another_user_effective_policy_has_nothing_of_it" '! call nobody $N $P $N GetEffectivePolicy | grep -q "biometrics_allowed = false"'
check "pin_rules_are_readable" 'call nobody $N $P $N GetPinRules | grep -q "^uuasas "'
check "status_is_empty_for_a_sound_policy" 'call lh $N $P $N GetStatus | grep -qx "a(sss) 0"'
check "status_details_are_refused_to_a_user" 'call lh $N $P $N GetStatusDetails | grep -q "not allowed"'
check "status_details_are_given_to_root" 'sudo busctl --system call $N $P $N GetStatusDetails | grep -qx "a(ssss) 0"'

# The PIN socket (ADR-0021). A client sends one frame (two bytes of length, then the PIN) and closes
# its writing side; the Agent replies with one byte, 0 accepted and 1 refused. Until the control
# call exists, every connection is refused, whoever it is.
# The Agent may refuse and close before the client has sent anything. Sending then fails, but the
# answer is already there to read (#728); without an answer the client fails.
pin_client() { sudo -u "$1" python3 -c 'import socket
s = socket.socket(socket.AF_UNIX); s.connect("/run/linuxhello/pin.sock")
try: s.sendall(b"\x00\x040000"); s.shutdown(socket.SHUT_WR)
except (BrokenPipeError, ConnectionResetError): pass
print(s.recv(1)[0])'; }
check "the_pin_socket_is_owned_by_the_agent" '[ "$(stat -c "%U %a" /run/linuxhello)" = "linuxhello 755" ] && [ "$(stat -c "%U" /run/linuxhello/pin.sock)" = linuxhello ]'
for u in lh nobody; do
  check "another_user_cannot_use_the_pin_socket_($u)" '[ "$(pin_client '$u')" = 1 ]'
done
check "another_user_cannot_replace_the_pin_socket" '! sudo -u lh rm /run/linuxhello/pin.sock 2>/dev/null && ! sudo -u lh mv /run/linuxhello/pin.sock /run/linuxhello/x 2>/dev/null && [ -S /run/linuxhello/pin.sock ]'

# ExpectPin (ADR-0021 amendment 2026-11-18): one process, so that the process id the bus reports
# and the one the socket reports are the same. It opens a prompt for itself and sends a PIN before
# the call (refused), after it (accepted) and again (refused: the call is used up).
cat > /tmp/pin_flow.py <<'PY'
import hashlib, socket, sys, dbus
N, P = "io.github.LinuxHello.Agent1", "/io/github/LinuxHello/Agent1"
d = hashlib.sha256(); d.update(b"io.github.LinuxHello.PromptId1")
for a in ["vmtest", "tty3", "pinflow"]:
    d.update(len(a).to_bytes(8, "big")); d.update(a.encode())
prompt = d.hexdigest()
def send_pin():
    s = socket.socket(socket.AF_UNIX); s.connect("/run/linuxhello/pin.sock")
    s.sendall(b"\x00\x041234"); s.shutdown(socket.SHUT_WR)
    return s.recv(1)[0]
agent = dbus.Interface(dbus.SystemBus().get_object(N, P), N)
agent.OpenPrompt(prompt, dbus.Int64(int(sys.argv[1])))
before = send_pin()
agent.ExpectPin(prompt)
after = send_pin()
again = send_pin()
print("REPLIES", before, after, again)
PY
chmod 644 /tmp/pin_flow.py
check "the_opener_may_send_one_pin_after_expect_pin" '[ "$(sudo -u lh python3 /tmp/pin_flow.py $LHUID | tail -1)" = "REPLIES 1 0 1" ]'
check "another_user_cannot_expect_a_pin_for_a_prompt_that_is_not_theirs" 'call nobody $N $P $N ExpectPin s $ID | grep -q "not allowed"'

# Authenticate (ADR-0023 amendment 2026-11-19). No real method exists yet, so the Agent starts the
# orchestrator with none and the prompt ends in a failure at once; what is checked on a real bus is
# who may call it and that the result arrives. One process opens, authenticates and reads the state.
cat > /tmp/auth_flow.py <<'PY'
import hashlib, sys, time, dbus
N, P = "io.github.LinuxHello.Agent1", "/io/github/LinuxHello/Agent1"
d = hashlib.sha256(); d.update(b"io.github.LinuxHello.PromptId1")
for a in ["vmtest", "tty4", "authflow"]:
    d.update(len(a).to_bytes(8, "big")); d.update(a.encode())
prompt = d.hexdigest()
agent = dbus.Interface(dbus.SystemBus().get_object(N, P), N)
agent.OpenPrompt(prompt, dbus.Int64(int(sys.argv[1])))
agent.Authenticate(prompt, "login")
for _ in range(50):
    state = agent.GetState(prompt)
    if str(state[3]):
        print("RESULT", str(state[3]), repr(str(state[4])))
        break
    time.sleep(0.1)
PY
chmod 644 /tmp/auth_flow.py
check "authenticate_ends_in_a_result_for_the_opener" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT failure"'
check "another_user_cannot_authenticate_a_prompt_that_is_not_theirs" 'call nobody $N $P $N Authenticate ss $ID login | grep -q "not allowed"'
check "authenticate_refuses_an_unknown_context" 'call lh $N $P $N Authenticate ss $ID root | grep -q "invalid argument"'
# fprintd is not installed in the test VM (nothing is downloaded for this check), so the method is
# unavailable and the denials check below shows whether the profile lets the Agent try to reach it.
# polkit 127 (Ubuntu 26.04) no longer logs "Finished loading" at its default level, so what is checked
# is that polkit runs and logged no error about its rules; that the rule does what it should is
# checked with pkcheck where fprintd's actions exist (scripts/ci/fingerprint-real.sh).
check "polkit_loads_the_agents_rule_without_an_error" 'systemctl is-active polkit >/dev/null && sudo journalctl -u polkit --no-pager --since "-5min" > /tmp/polkit.log && ! grep -Eqi "error|syntax" /tmp/polkit.log'

# The face method: the Agent asks the face helper over its socket, and the helper runs Howdy in a
# unit and a profile of its own (ADR-0023, amendment of 2026-12-01; #272). Howdy is not installed on
# the runner, so a stand-in plays its compare script: the interpreter and the path are the real ones,
# and the script exits with the code Howdy would (0 a match, 11 no match). The checks show that the
# helper starts it, that the helper's profile lets Python run it, that its exit code decides the
# result, and where it runs.
stub() { sudo install -d -m755 /lib/security/howdy; printf '#!/usr/bin/python3\nimport sys\nsys.exit(%s)\n' "$1" | sudo tee /lib/security/howdy/compare.py >/dev/null; sudo chmod 644 /lib/security/howdy/compare.py; }
stub_py() { sudo install -d -m755 /lib/security/howdy; printf '%s\n' '#!/usr/bin/python3' "$@" | sudo tee /lib/security/howdy/compare.py >/dev/null; sudo chmod 644 /lib/security/howdy/compare.py; }
check "the_face_socket_belongs_to_root_and_the_agents_group" '[ "$(sudo stat -c "%U %G %a" /run/linuxhello-face/face.sock)" = "root linuxhello 660" ]'
check "another_user_cannot_ask_for_a_face_check" '! sudo -u lh python3 -c "import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/linuxhello-face/face.sock\")" 2>/dev/null'
# Login by face alone, so that these checks give the same result whether or not fprintd is
# installed in the machine (a real fprintd would wait for a finger, and a stand-in for a face would
# then not end the sign-in); that is a stricter layer than the default and is accepted.
store_layer $'[context.login]\nmethods = ["face"]\nfactors = 1'
stub 0
check "a_face_that_howdy_accepts_is_a_success" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT success"'
# Asked for an infrared camera, as the Agent asks when the policy requires one, the helper finds no
# camera in Howdy's settings (there are none here) and answers 255 without starting the stand-in,
# which would have answered 0: the face fails closed (P-52).
face_ir() { sudo python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/linuxhello-face/face.sock"); s.sendall(b"check lh ir\n"); print(s.recv(1)[0])'; }
check "face_is_not_tried_without_an_infrared_camera" '[ "$(face_ir)" = 255 ]'
stub 11
check "a_face_that_howdy_rejects_is_a_failure_with_a_reason" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "RESULT failure .not-recognised"'
# Where Howdy runs: in an instance of the face unit, under the helper's profile, for the account
# being signed in, and not in the Agent's unit. The stand-in imports a module from its own directory,
# as Howdy's compare script does (snapshot, recorders.video_capture); checks its label, its argument,
# and that Python ignores PYTHON* variables and the user's packages; then waits three seconds.
# Meanwhile the check reads its control group from outside, because the helper's profile does not
# let Howdy read /proc/self/cgroup, which Howdy does not need.
stub_py 'import sys, time' 'import sibling' 'label = open("/proc/self/attr/current").read()' \
  'ok = label.startswith("linuxhello-face-helper") and sys.argv[1] == "lh" and sys.flags.ignore_environment and sys.flags.no_user_site' \
  'time.sleep(3)' 'sys.exit(0 if ok else 11)'
printf 'SIBLING = True\n' | sudo tee /lib/security/howdy/sibling.py >/dev/null
face_unit_check() {
  sudo -u lh python3 /tmp/auth_flow.py $LHUID > /tmp/face_unit.out 2>&1 &
  local flow=$! pid="" cgroup
  for _ in $(seq 50); do pid=$(pgrep -f -n '/lib/security/howdy/compare.py' || true); [[ -n $pid ]] && break; sleep 0.1; done
  [[ -n $pid ]] || { echo "the stand-in never ran"; wait $flow; return 1; }
  cgroup=$(sudo cat /proc/$pid/cgroup)
  wait $flow
  case $cgroup in *linuxhello-agent*) echo "Howdy runs in the Agent's unit: $cgroup"; return 1 ;; *linuxhello-face@*) ;; *) echo "Howdy runs outside the face unit: $cgroup"; return 1 ;; esac
  grep -q "^RESULT success" /tmp/face_unit.out || { cat /tmp/face_unit.out; return 1; }
}
check "howdy_runs_in_the_face_unit_under_the_helpers_profile" face_unit_check
# What Howdy cannot reach: the Agent's state with the PIN records, the TPM provider's socket, the
# system bus and the network. The stand-in accepts only if every one of them is refused.
stub_py 'import os, socket, sys' 'def refused(attempt):' '    try:' '        attempt()' '        return False' '    except OSError:' '        return True' \
  'def connect(path):' '    s = socket.socket(socket.AF_UNIX); s.connect(path)' \
  'checks = [lambda: os.listdir("/var/lib/linuxhello"), lambda: connect("/run/linuxhello-tpm/tpm.sock"),' \
  '          lambda: connect("/run/dbus/system_bus_socket"), lambda: connect("/run/linuxhello/pin.sock"),' \
  '          lambda: socket.create_connection(("1.1.1.1", 53), timeout=2), lambda: open("/etc/shadow").read()]' \
  'sys.exit(0 if all(refused(c) for c in checks) else 11)'
check "howdy_cannot_reach_the_agents_state_its_sockets_the_bus_or_the_network" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT success"'
# The face check runs as an account of its own, not root (ADR-0023, amendment of 2026-12-07; #525),
# so file permissions refuse what the profile might let through (threat T23). Two files in a folder
# the profile lets Howdy read: a world-readable one, which shows the path is allowed, and a root-only
# one, which must then be refused by its mode alone. The stand-in accepts only if it is not root, is
# linuxhello-face, reads the first and is refused the second (#528).
sudo install -m644 /dev/null /lib/security/howdy/readable.txt
printf 'root only\n' | sudo install -m600 -o root -g root /dev/stdin /lib/security/howdy/root-only.txt
stub_py 'import os, pwd, sys' 'ok = os.geteuid() != 0 and pwd.getpwuid(os.geteuid()).pw_name == "linuxhello-face"' \
  'open("/lib/security/howdy/readable.txt").read()' \
  'try:' '    open("/lib/security/howdy/root-only.txt").read()' '    ok = False' 'except PermissionError:' '    pass' \
  'sys.exit(0 if ok else 11)'
check "the_face_check_cannot_read_a_root_only_file" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT success"'
sudo rm -f /lib/security/howdy/readable.txt /lib/security/howdy/root-only.txt
# Howdy's Python libraries place memory on NUMA nodes while loading (mbind, get_mempolicy,
# set_mempolicy). A stand-in that makes the three calls and then accepts must still end in a success:
# if the face unit's system call filter forbids one of them, the kernel kills the child with SIGSYS and the
# method is unavailable instead (#420).
stub_py 'import ctypes, sys' 'libc = ctypes.CDLL(None, use_errno=True)' \
  'for number in (237, 238, 239):  # mbind, set_mempolicy, get_mempolicy on x86-64' \
  '    libc.syscall(number, 0, 0, 0, 0, 0, 0)' 'sys.exit(0)'
check "a_face_check_that_places_memory_is_not_killed_by_the_filter" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT success"'
# The face check writes no face model (#315): a stand-in that can write one, or make the folder,
# rejects; one that is refused accepts, and the sign-in succeeds.
stub_py 'import os, sys' 'def refused(attempt):' '    try:' '        attempt()' '        return False' '    except OSError:' '        return True' \
  'ok = refused(lambda: open("/lib/security/howdy/models/" + sys.argv[1] + ".dat", "w"))' \
  'ok = ok and refused(lambda: os.mkdir("/lib/security/howdy/models/x"))' 'sys.exit(0 if ok else 11)'
sudo install -d -m755 /lib/security/howdy/models
check "the_face_check_cannot_write_a_face_model" 'sudo -u lh python3 /tmp/auth_flow.py $LHUID | grep -q "^RESULT success"'
sudo rmdir /lib/security/howdy/models
# Recording and deleting (#315), through the helper's second socket, as root, which may connect
# (the Agent's calls for it come later). A stand-in plays Howdy's cli.py: it records only if it runs
# in the recording unit under its own profile, was asked by SUDO_USER and -U for the name sent, and
# cannot reach the Agent's state, its sockets, the bus or the network.
# The models are where the helper looks for them: next to the settings of Howdy 3 when a real one is
# installed in this machine, else in the folder of Howdy 2 (#728).
models=/lib/security/howdy/models
if sudo test -f /etc/howdy/config.ini; then models=/etc/howdy/models; fi
ask() { sudo python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); s.settimeout(60)
d = s.recv(1); print(d[0] if d else "none")' "$1" "$2"; }
stub 0
printf '%s\n' '#!/usr/bin/python3' 'import json, os, socket, sys' 'def refused(attempt):' '    try:' '        attempt()' '        return False' '    except OSError:' '        return True' \
  'def connect(path):' '    s = socket.socket(socket.AF_UNIX); s.connect(path)' \
  'label = open("/proc/self/attr/current").read()' 'name = sys.argv[-1]' \
  'ok = label.startswith("linuxhello-face-enrol") and sys.argv[1:4] == ["add", "-y", "-U"] and os.environ.get("SUDO_USER") == name' \
  'ok = ok and all(refused(c) for c in [lambda: os.listdir("/var/lib/linuxhello"), lambda: connect("/run/linuxhello-tpm/tpm.sock"),' \
  '    lambda: connect("/run/dbus/system_bus_socket"), lambda: socket.create_connection(("1.1.1.1", 53), timeout=2), lambda: open("/etc/shadow").read()])' \
  'if not ok: print("No face detected, aborting"); sys.exit(1)' \
  'json.dump([{"id": 0}], open("'"$models"'/" + name + ".dat", "w")); print("Scan complete")' \
  | sudo tee /lib/security/howdy/cli.py >/dev/null
check "the_recording_socket_belongs_to_root_and_the_agents_group" '[ "$(sudo stat -c "%U %G %a" /run/linuxhello-face/enrol.sock)" = "root linuxhello 660" ]'
check "another_user_cannot_ask_for_a_recording" '! sudo -u lh python3 -c "import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/linuxhello-face/enrol.sock\")" 2>/dev/null'
check "the_check_socket_refuses_to_record" '[ "$(ask /run/linuxhello-face/face.sock "add lh")" = none ] && ! sudo test -e $models/lh.dat'
check "a_recording_runs_in_the_recording_unit_and_writes_the_users_model" '[ "$(ask /run/linuxhello-face/enrol.sock "add lh")" = 0 ] && sudo test -s $models/lh.dat'
check "has_says_the_user_has_a_face_model" '[ "$(ask /run/linuxhello-face/face.sock "has lh")" = 0 ]'
check "the_recording_socket_refuses_to_check" '[ "$(ask /run/linuxhello-face/enrol.sock "check lh")" = none ]'
check "clearing_deletes_the_users_model" '[ "$(ask /run/linuxhello-face/enrol.sock "clear lh")" = 0 ] && ! sudo test -e $models/lh.dat && [ "$(ask /run/linuxhello-face/face.sock "has lh")" = 1 ]'
sudo rm -rf /lib/security/howdy
store_layer "$POLICY"
check "the_user_can_neither_read_nor_write_its_layer_file_past_the_agent" '! sudo -u lh cat /var/lib/linuxhello/users/$LHUID/policy.toml >/dev/null 2>&1 && ! sudo -u lh sh -c "echo x >> /var/lib/linuxhello/users/$LHUID/policy.toml" 2>/dev/null'

# A subscriber hears the Agent's real signal; a bystander and two forgers cause nothing.
cat > /tmp/flow.py <<'PY'
import sys, dbus, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
role, prompt = sys.argv[1], sys.argv[2]
N, P = "io.github.LinuxHello.Agent1", "/io/github/LinuxHello/Agent1"
bus = dbus.SystemBus()
bus.add_signal_receiver(lambda *a, member=None, **k: print(role, "HEARD", member, [str(x) for x in a], flush=True),
                        dbus_interface=N, member_keyword="member")
if role == "subscriber":
    dbus.Interface(bus.get_object(N, P), N).Subscribe(prompt)
loop = GLib.MainLoop(); GLib.timeout_add(6000, loop.quit); loop.run()
PY
chmod 644 /tmp/flow.py
sudo -u lh python3 /tmp/flow.py subscriber $ID > /tmp/sub.out 2>&1 &
sudo -u nobody python3 /tmp/flow.py bystander $ID > /tmp/by.out 2>&1 &
sleep 2
sudo -u nobody busctl --system emit $P $N State ss $ID forged-by-nobody >/dev/null 2>&1
sudo -u lh busctl --system emit $P $N State ss $ID forged-by-lh >/dev/null 2>&1
check "another_connection_of_the_user_cannot_report" 'call lh $N $P $N ReportState ssas $ID State 1 scanning | grep -q "not allowed"'
sudo -u lh touch /tmp/report-now
wait
check "a_subscriber_hears_the_agents_signal" 'grep -c "HEARD State .*scanning" /tmp/sub.out | grep -qx 1'
check "forged_signals_reach_nobody" '! grep -q forged /tmp/sub.out /tmp/by.out'
check "a_bystander_hears_nothing" '! grep -q HEARD /tmp/by.out'

# The watchdog (linux-hello#191): the unit has one, and the Agent has fed it since it started.
check "the_unit_has_a_watchdog" '[[ "$(systemctl show linuxhello-agent -p WatchdogUSec --value)" == 30s ]]'
check "the_agent_has_pinged_the_watchdog" '[[ "$(systemctl show linuxhello-agent -p WatchdogTimestampMonotonic --value)" != 0 ]]'

# The prompt goes with the connection that opened it (linux-hello#201).
sudo pkill -f "/tmp/opener.py" ; wait $OPENER 2>/dev/null
sleep 2
check "a_prompt_is_removed_when_its_opener_leaves_the_bus" 'call lh $N $P $N GetState s $ID | grep -q "not allowed"'

# Availability (linux-hello#194): a call to a stopped Agent starts it, a killed Agent is back within
# two seconds, and a call to an Agent that cannot start fails at once instead of holding the caller.
name_is_up() { busctl --system list --no-pager 2>/dev/null | grep -q "^$N "; }
wait_for_name() { # seconds to wait at most; prints the seconds it took
  local start=$EPOCHREALTIME i
  for ((i = 0; i < $1 * 10; i++)); do name_is_up && break; sleep 0.1; done
  awk -v a="$start" -v b="$EPOCHREALTIME" 'BEGIN { printf "%.1f", b - a }'
}
sudo systemctl stop linuxhello-agent; sleep 1
call lh $N $P $N GetState s none >/dev/null
check "a_call_to_a_stopped_agent_starts_it" '[ "$(systemctl is-active linuxhello-agent)" = active ] && name_is_up'
sudo systemctl kill -s KILL linuxhello-agent
TOOK=$(wait_for_name 5)
check "a_killed_agent_is_back_within_two_seconds" 'awk -v t="$TOOK" "BEGIN { exit !(t < 2) }"'
sudo systemctl stop linuxhello-agent; sudo systemctl mask linuxhello-agent >/dev/null 2>&1; sleep 1
START=$EPOCHREALTIME
timeout 10 sudo -u lh busctl --system call $N $P $N GetState s none >/dev/null 2>&1; RC=$?
WAITED=$(awk -v a="$START" -v b="$EPOCHREALTIME" 'BEGIN { printf "%.1f", b - a }')
check "a_call_to_an_agent_that_cannot_start_fails_at_once" '[ "$RC" -ne 0 ] && [ "$RC" -ne 124 ] && awk -v t="$WAITED" "BEGIN { exit !(t < 2) }"'
sudo systemctl unmask linuxhello-agent >/dev/null 2>&1; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
sudo systemctl start linuxhello-agent; wait_for_name 5 >/dev/null

# Fail closed: the unit must refuse to start unless the profile is loaded and enforcing.
sudo systemctl stop linuxhello-agent; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
sudo apparmor_parser -r -C /etc/apparmor.d/linuxhello-agent
sudo systemctl start linuxhello-agent >/dev/null 2>&1
check "the_unit_refuses_to_start_with_the_profile_in_complain_mode" '[ "$(systemctl is-active linuxhello-agent)" != active ]'
sudo systemctl stop linuxhello-agent; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
sudo apparmor_parser -R /etc/apparmor.d/linuxhello-agent
sudo systemctl start linuxhello-agent >/dev/null 2>&1
check "the_unit_refuses_to_start_with_the_profile_not_loaded" '[ "$(systemctl is-active linuxhello-agent)" != active ]'
sudo systemctl stop linuxhello-agent; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
sudo apparmor_parser -r /etc/apparmor.d/linuxhello-agent; sudo systemctl start linuxhello-agent; sleep 1
check "the_unit_starts_again_once_the_profile_is_enforcing" '[ "$(systemctl is-active linuxhello-agent)" = active ]'
# A restart replaces the socket file; it comes last of the checks that need the prompt opened above, because
# a restart drops every prompt.
sudo systemctl restart linuxhello-agent; sleep 2
check "the_pin_socket_survives_a_restart" '[ "$(systemctl is-active linuxhello-agent)" = active ] && [ -S /run/linuxhello/pin.sock ] && [ "$(pin_client lh)" = 1 ]'
# The PIN lock (#180): a lockout file that cannot be trusted (here: readable by others and not TOML)
# is reported to every user and left as it is, never replaced by an empty counter.
sudo systemctl stop linuxhello-agent
sudo -u linuxhello sh -c 'printf broken > /var/lib/linuxhello/pinlock.toml; chmod 644 /var/lib/linuxhello/pinlock.toml'
sudo systemctl start linuxhello-agent; sleep 2
check "a_damaged_lock_file_is_reported_to_every_user" 'call lh $N $P $N GetStatus | grep -q pin-lock-damaged && call nobody $N $P $N GetStatus | grep -q pin-lock-damaged'
check "a_damaged_lock_file_is_not_replaced" '[ "$(sudo cat /var/lib/linuxhello/pinlock.toml)" = broken ]'
sudo systemctl stop linuxhello-agent; sudo rm -f /var/lib/linuxhello/pinlock.toml
sudo systemctl start linuxhello-agent; sleep 2
check "a_sound_start_reports_no_pin_lock" '! call lh $N $P $N GetStatus | grep -q pin-lock'

# No AppArmor denial except the probes of this test (the Properties calls that the policy refuses).
D=$(sudo journalctl -k --no-pager --since "@$T0" | grep "apparmor=\"DENIED\"" | grep "linuxhello-agent" | grep -vc "interface=\"org.freedesktop.DBus.Properties\"")
check "apparmor_denies_nothing_the_agent_needs" '[ "$D" = 0 ]'
# The profile really denies: run an ordinary binary under it. It grants /usr/bin/cat nothing, so the
# kernel must refuse to start it and log the denial. Done last so it does not count above.
sudo systemd-run --quiet --wait --pipe -p AppArmorProfile=linuxhello-agent -p User=linuxhello /usr/bin/cat /etc/hostname >/dev/null 2>&1
RC=$?
check "the_profile_really_denies_what_it_does_not_grant" '[ "$RC" -ne 0 ] && sudo journalctl -k --no-pager --since "-30sec" | grep "apparmor=\"DENIED\"" | grep -q "linuxhello-agent"'
SC=$(systemd-analyze security linuxhello-agent --no-pager 2>&1 | tail -1)
echo "INFO $SC"
[[ "$fail" -eq 0 ]] && echo "ALL PASSED" || echo "$fail FAILED"

if [[ "$fail" -ne 0 ]]; then
  echo "---- journal of the unit"; sudo journalctl -u linuxhello-agent --no-pager | tail -40
  echo "---- AppArmor denials"; sudo journalctl -k --no-pager | grep 'apparmor="DENIED"' | tail -20
fi
exit "$fail"
