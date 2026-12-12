#!/usr/bin/env bash
# The face method against the real Howdy 3 (#273): the Agent and the face helper installed as a package
# would install them, on a real system bus, under their enforcing AppArmor profiles and the face units'
# system call filter, with Howdy's own Python, dlib and OpenCV code doing the looking. The test VM has
# no camera, so a virtual one plays it: the kernel's v4l2loopback module, fed one still picture by
# GStreamer. A face model is recorded through the helper's enrol socket, and a match, a picture without
# a face and a colour-only camera run through the Agent's `Authenticate` and the helper's check socket.
# Prints PASS or FAIL per check and exits non-zero if any failed.
#
#   HOWDY_DEB=<path> FACE_IMAGE=<path> scripts/ci/face-real.sh
#                     run in a throwaway VM (make vm-test-face in the workstation repository)
#
# It changes the machine it runs on: it installs Howdy from the given package and, from the machine's
# Ubuntu archive, v4l2loopback-dkms (unless the kernel has the module), gstreamer1.0-tools,
# gstreamer1.0-plugins-good, v4l-utils and python3-dbus, and dlib's model files through Howdy's own
# installer; it creates the users linuxhello and lh, installs files under /usr, /etc, /lib and /var,
# loads AppArmor profiles and a kernel module, and starts units. It therefore refuses to run anywhere
# but a throwaway VM (LH_CONFINEMENT_INSTALL=yes). No script downloads Howdy itself.
#
# FACE_IMAGE may be a photograph of a real person. It is read from where it is, never printed or copied
# elsewhere, and the caller deletes it after the run; the face model Howdy records from it is deleted at
# the end of the run.
#
# Needs: the static Agent and face helper (cargo build --release --target x86_64-unknown-linux-musl
# -p linuxhello-agent -p linuxhello-face-helper), sudo, systemd, AppArmor, and network access for apt.
set -uo pipefail
cd "$(dirname "$0")/../.."

if [[ "${LH_CONFINEMENT_INSTALL:-}" != yes ]]; then
  echo "refusing to install the Agent, the face helper and Howdy on this machine: this script is for a throwaway VM." >&2
  echo "Set LH_CONFINEMENT_INSTALL=yes only in a VM you can delete." >&2
  exit 2
fi
[[ -f "${HOWDY_DEB:-}" ]] && dpkg-deb --info "$HOWDY_DEB" >/dev/null 2>&1 \
  || { echo "HOWDY_DEB must name a local Howdy .deb" >&2; exit 2; }
[[ -f "${FACE_IMAGE:-}" ]] || { echo "FACE_IMAGE must name a local picture of a face" >&2; exit 2; }

root=$PWD
sec=$root/security
musl=$root/target/x86_64-unknown-linux-musl/release
for f in "$musl/linuxhello-agent" "$musl/linuxhello-face-helper" \
         "$sec/dbus/io.github.LinuxHello.Agent1.conf" "$sec/dbus/io.github.LinuxHello.Agent1.service" \
         "$sec/systemd/linuxhello-agent.service" "$sec/systemd/linuxhello.sysusers" "$sec/apparmor/linuxhello-agent" \
         "$sec/systemd/linuxhello-face.socket" "$sec/systemd/linuxhello-face@.service" \
         "$sec/systemd/linuxhello-face-enrol.socket" "$sec/systemd/linuxhello-face-enrol@.service" \
         "$sec/apparmor/linuxhello-face-helper" "$sec/apparmor/linuxhello-face-enrol"; do
  [[ -f "$f" ]] || { echo "$f not found" >&2; exit 2; }
done

T0=$(date +%s)
CAM=/dev/video9
stop_feed() { sudo pkill -x gst-launch-1.0; for _ in $(seq 25); do pgrep -x gst-launch-1.0 >/dev/null || return 0; sleep 0.2; done; }
cleanup() {
  stop_feed
  sudo rm -f /etc/howdy/models/lh.dat /lib/security/howdy/models/lh.dat /usr/lib/security/howdy/models/lh.dat
}
trap cleanup EXIT

id lh >/dev/null 2>&1 || sudo useradd --create-home --shell /usr/sbin/nologin lh
LHUID=$(id -u lh)

# --- What is installed ------------------------------------------------------------------------------
apt_get() { sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" >/tmp/apt.out 2>&1 \
  || { echo "apt-get install $* failed:" >&2; tail -5 /tmp/apt.out >&2; exit 2; }; }
sudo apt-get update >/dev/null 2>&1
apt_get gstreamer1.0-tools gstreamer1.0-plugins-good gstreamer1.0-plugins-base v4l-utils python3-dbus
if ! sudo modprobe -n v4l2loopback 2>/dev/null; then apt_get v4l2loopback-dkms "linux-headers-$(uname -r)"; fi
# Howdy from the maintainer's package; its dependencies come from the Ubuntu archive.
apt_get "$(realpath "$HOWDY_DEB")"
if [[ -x /etc/howdy/dlib-data/install.sh ]] && ! ls /etc/howdy/dlib-data/*.dat >/dev/null 2>&1; then
  (cd /etc/howdy/dlib-data && sudo ./install.sh >/tmp/dlib.out 2>&1) || { echo "dlib's model files could not be fetched" >&2; tail -3 /tmp/dlib.out >&2; exit 2; }
fi
# Howdy 3 adds itself to common-auth; only Linux Hello asks for the face here.
sudo sed -i '/pam_howdy/d' /etc/pam.d/common-auth
echo "howdy $(dpkg-query -W -f='${Version}' howdy 2>/dev/null), kernel $(uname -r)"
echo "Howdy's files: compare.py in $(dpkg -L howdy 2>/dev/null | grep '/compare.py$' | xargs -r dirname | tr '\n' ' ')"

# --- The loopback camera ----------------------------------------------------------------------------
sudo modprobe -r v4l2loopback 2>/dev/null
sudo modprobe v4l2loopback devices=1 video_nr=9 card_label=lh-face exclusive_caps=1 \
  || { echo "could not load v4l2loopback" >&2; exit 2; }
# feed <format> <source…>: one picture, repeated, in one format; the camera then offers only that one.
# The earlier feed is stopped first (by name: GStreamer runs under sudo, which a kill of sudo's process
# does not reach), and the feed counts as started only when the camera offers the format asked for.
feed() {
  local format=$1 fourcc; shift
  case $format in GRAY8) fourcc=GREY ;; YUY2) fourcc=YUYV ;; *) fourcc=$format ;; esac
  stop_feed
  sudo setsid gst-launch-1.0 -q "$@" ! videoconvert ! videoscale ! imagefreeze \
    ! "video/x-raw,format=$format,width=640,height=480,framerate=15/1" ! v4l2sink device=$CAM >/tmp/feed.out 2>&1 &
  for _ in $(seq 30); do v4l2-ctl -d $CAM --list-formats 2>/dev/null | grep -q "'$fourcc'" && return 0; sleep 0.2; done
  echo "the feed did not start in $format:" >&2; head -3 /tmp/feed.out >&2; return 1
}
picture() { feed "$1" filesrc location="$(realpath "$FACE_IMAGE")" ! decodebin; }
picture GRAY8 || exit 2
sudo sed -i "s|^device_path *=.*|device_path = $CAM|" /etc/howdy/config.ini

set +e +o pipefail
fail=0
check() { # name, command that succeeds when the property holds; a failure shows what it said
  local out
  if out=$(eval "$2" 2>&1); then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail + 1)); printf '     %s\n' "$(printf '%s' "$out" | head -3)"; fi
}

check "the_loopback_camera_offers_only_greyscale" 'f=$(v4l2-ctl -d $CAM --list-formats); grep -q "GREY" <<<"$f" && ! grep -Eq "YUYV|YUY2|MJPG|RGB|BGR|NV12|YU12" <<<"$f" || { echo "$f" | grep "\[" ; false; }'

# Howdy's own detector, outside Linux Hello: one frame from the camera through OpenCV, and dlib's
# frontal face detector, which Howdy uses when use_cnn is off. Without a face here the rest proves
# nothing, so the run stops.
cat > /tmp/sees_face.py <<'PY'
import sys, cv2, dlib
cap = cv2.VideoCapture(sys.argv[1], cv2.CAP_V4L2)
for _ in range(10):
    ok, frame = cap.read()
    if ok:
        break
if not ok:
    print("no frame from the camera"); sys.exit(1)
grey = frame if frame.ndim == 2 else cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
faces = dlib.get_frontal_face_detector()(grey, 1)
print("faces found:", len(faces)); sys.exit(0 if len(faces) >= 1 else 1)
PY
check "howdy_itself_sees_the_face" 'sudo python3 /tmp/sees_face.py $CAM'
if [[ $fail -gt 0 ]]; then echo; echo "Howdy does not see a face in the picture or the camera; the remaining checks would prove nothing."; exit 1; fi

# --- The Agent and the face helper, as a package installs them ----------------------------------------
sudo systemd-sysusers "$sec/systemd/linuxhello.sysusers"
sudo install -D -m755 "$musl/linuxhello-agent" /usr/libexec/linuxhello/linuxhello-agent
sudo install -D -m755 "$musl/linuxhello-face-helper" /usr/libexec/linuxhello/linuxhello-face-helper
sudo install -D -m644 "$sec/dbus/io.github.LinuxHello.Agent1.conf" /usr/share/dbus-1/system.d/io.github.LinuxHello.Agent1.conf
sudo install -D -m644 "$sec/dbus/io.github.LinuxHello.Agent1.service" /usr/share/dbus-1/system-services/io.github.LinuxHello.Agent1.service
for p in linuxhello-agent linuxhello-face-helper linuxhello-face-enrol; do sudo install -m644 "$sec/apparmor/$p" "/etc/apparmor.d/$p"; done
for u in linuxhello-agent.service linuxhello-face.socket linuxhello-face@.service linuxhello-face-enrol.socket linuxhello-face-enrol@.service; do
  sudo install -m644 "$sec/systemd/$u" "/usr/lib/systemd/system/$u"
done
sudo apparmor_parser -r /etc/apparmor.d/linuxhello-agent /etc/apparmor.d/linuxhello-face-helper /etc/apparmor.d/linuxhello-face-enrol
# No layer turns face_requires_ir off: the loopback camera offers GREY, which is the limit policy-semantics.md states.
sudo rm -f /etc/linuxhello/policy.d/50-no-camera.toml
sudo rm -rf /var/lib/linuxhello/users /var/lib/linuxhello/pinlock.toml
sudo systemctl reload dbus; sudo systemctl daemon-reload
sudo systemctl stop linuxhello-agent 2>/dev/null; sudo systemctl reset-failed linuxhello-agent 2>/dev/null
sudo systemctl restart linuxhello-face.socket linuxhello-face-enrol.socket
sudo systemctl start linuxhello-agent
N=io.github.LinuxHello.Agent1
for _ in $(seq 10); do busctl --system list --no-pager 2>/dev/null | grep -q "^$N " && break; sleep 1; done
# Login by face alone, so that the result is the face's; stored as the Agent stores a user's layer.
printf '[context.login]\nmethods = ["face"]\nfactors = 1\n' \
  | sudo -u linuxhello sh -c 'umask 077; d=/var/lib/linuxhello/users/'"$LHUID"'; mkdir -p "$d" && cat > "$d/policy.toml.new" && mv "$d/policy.toml.new" "$d/policy.toml"'

ask() { sudo python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); s.settimeout(70)
d = s.recv(1); print(d[0] if d else "none")' "$1" "$2"; }

# One process opens a prompt, authenticates and waits up to 70 s, past the helper's 60-second limit.
cat > /tmp/auth_flow.py <<'PY'
import hashlib, sys, time, dbus
N, P = "io.github.LinuxHello.Agent1", "/io/github/LinuxHello/Agent1"
d = hashlib.sha256(); d.update(b"io.github.LinuxHello.PromptId1")
for a in ["vmtest", "tty6", "face%f" % time.time()]:
    d.update(len(a).to_bytes(8, "big")); d.update(a.encode())
prompt = d.hexdigest()
agent = dbus.Interface(dbus.SystemBus().get_object(N, P), N)
agent.OpenPrompt(prompt, dbus.Int64(int(sys.argv[1])))
start = time.time()
agent.Authenticate(prompt, "login")
while time.time() - start < 70:
    state = agent.GetState(prompt)
    if str(state[3]):
        print("RESULT", str(state[3]), repr(str(state[4])), flush=True)
        print("ELAPSED %.3f" % (time.time() - start), flush=True)
        break
    time.sleep(0.05)
else:
    print("NORESULT", flush=True)
PY
chmod 644 /tmp/auth_flow.py

model_at() { for d in /etc/howdy/models /lib/security/howdy/models /usr/lib/security/howdy/models; do sudo test -s "$d/lh.dat" && echo "$d"; done | sort -u | head -1; }
check "a_face_model_is_recorded_through_the_enrol_socket" 'a=$(ask /run/linuxhello-face/enrol.sock "add lh ir"); m=$(model_at); echo "answer $a, model in ${m:-no folder}"; [ "$a" = 0 ] && [ -n "$m" ]'
echo "     the model is in: $(model_at || true); the helper's has: $(ask /run/linuxhello-face/face.sock 'has lh')"

check "a_recorded_face_is_a_success_with_the_real_howdy" 'o=$(sudo -u lh python3 /tmp/auth_flow.py $LHUID); echo "$o"; grep -q "^RESULT success" <<<"$o"'

# Budget L4 (#209, Arc42 section 10.4): face unlock within 2 s. The VM has no lid, no resume and no
# camera to wake, so what is measured is the part Linux Hello controls: from Authenticate until the
# client sees the Agent's success, with the face already in view. It includes starting a face service,
# Python, dlib and the face model, which happens for every request. Three runs: the page cache is
# dropped before the first, so it loads Python's libraries and the model from disk as after a boot,
# and the later ones find them in memory; the budget holds for each.
budget_request_to_success() {
  local out run figures=() slowest=0
  sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
  for run in 1 2 3; do
    out=$(sudo -u lh python3 /tmp/auth_flow.py "$LHUID")
    grep -q "^RESULT success" <<<"$out" || { echo "run $run: no success: $out"; return 1; }
    figures+=("$(sed -n 's/^ELAPSED //p' <<<"$out")")
    sleep 1
  done
  python3 -c "import sys; f=[float(x) for x in sys.argv[1:]]; print('Authenticate to success %s s (budget 2 s)' % ' / '.join('%.2f' % x for x in f)); sys.exit(0 if max(f) <= 2.0 else 1)" "${figures[@]}" > /tmp/budget.figure
  local rc=$?; cat /tmp/budget.figure; return $rc
}
check "a_matching_face_is_answered_within_two_seconds_of_the_request" 'budget_request_to_success'
sed 's/^/     /' /tmp/budget.figure 2>/dev/null

# ADR-0023, amendment of 2026-12-07 (#525): the face check runs as an account of its own, not root.
# Ask for a check with the face in view and record the account of every Howdy compare process seen
# while it runs; there must be at least one, and every one must be linuxhello-face.
compare_accounts_while() { local pid users=""; ask /run/linuxhello-face/face.sock "check lh ir" > /tmp/account.out & pid=$!
  while kill -0 $pid 2>/dev/null; do users+=" $(pgrep -f compare.py | xargs -r -I{} ps -o user:32= -p {} 2>/dev/null | tr '\n' ' ')"; sleep 0.05; done
  users=$(tr ' ' '\n' <<<"$users" | sed '/^$/d' | sort -u | tr '\n' ' '); echo "answer $(cat /tmp/account.out), compare.py ran as: ${users:-nobody seen}"
  [ -n "$users" ] && [ "$users" = "linuxhello-face " ]; }
check "the_real_howdy_runs_as_the_face_checks_own_account" 'compare_accounts_while'

# A plain grey frame: bright enough for Howdy to look (a black one is "too dark", 13, which at a sign-in
# makes the face unavailable rather than failed), and without a face, so Howdy times out: 11, not-recognised.
check "a_picture_without_a_face_is_a_failure_with_a_reason" 'feed GRAY8 videotestsrc num-buffers=1 pattern=solid-color foreground-color=0xff808080 && o=$(sudo -u lh python3 /tmp/auth_flow.py $LHUID); echo "$o"; grep -Eq "^RESULT failure .[a-z]" <<<"$o"'

# A colour-only camera: the helper answers NOT_INFRARED (22) and never starts Howdy's compare script.
no_compare_while() { local out pid seen=0; ask /run/linuxhello-face/face.sock "check lh ir" > /tmp/ir.out & pid=$!
  while kill -0 $pid 2>/dev/null; do pgrep -f compare.py >/dev/null && seen=1; sleep 0.05; done
  out=$(cat /tmp/ir.out); echo "answer $out, compare.py seen $seen"; [ "$out" = 22 ] && [ $seen = 0 ]; }
check "a_colour_only_camera_is_refused_with_the_real_howdy" 'picture YUY2 && no_compare_while'

check "the_real_howdy_runs_without_an_apparmor_denial" '! sudo journalctl -k --no-pager --since "@$T0" | grep -E "apparmor=\"DENIED\".*linuxhello-face-(helper|enrol)|type=1326" | head -3 | grep .'

echo
if [[ $fail -eq 0 ]]; then echo "All checks passed."; else echo "$fail check(s) failed."; exit 1; fi
