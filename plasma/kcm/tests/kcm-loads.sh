#!/usr/bin/env bash
# Builds Linux Hello's System Settings page and checks what System Settings does with it, without a
# display: kcmshell6 lists the page by its id, the plugin's metadata states no Id (KCoreAddons warns
# about one; the file name is the id), and the page's QML loads with the Agent Link and stays up.
#
#   plasma/kcm/tests/kcm-loads.sh
#
# Needs what build-kcm.sh needs, the Agent Link built by build-plugin.sh, kcmshell6
# (libkf6kcmutils-bin) and KDE's QML modules (qml6-module-org-kde-kcmutils, qml6-module-org-kde-kirigami).
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }

out=$(bash "$here/build-kcm.sh") || { echo "FAIL the_page_builds"; exit 1; }
ok the_page_builds
plugin="$out/plasma/kcms/systemsettings/kcm_linuxhello.so"
link=$(bash "$here/../linuxhello-plasma/build-plugin.sh" "$@" | tail -1) || { echo "FAIL the_agent_link_builds"; exit 1; }
qml=${link%/io/github/LinuxHello/AgentLink}
export QT_PLUGIN_PATH="$out" QML_IMPORT_PATH="$qml" QT_QPA_PLATFORM=offscreen

if kcmshell6 --list 2>/dev/null | grep -q '^kcm_linuxhello '; then ok system_settings_lists_the_page
else bad system_settings_lists_the_page "kcmshell6 --list does not name kcm_linuxhello"; fi

if strings "$plugin" | grep -q '"Id"'; then bad the_metadata_states_no_id "an Id is embedded"
else ok the_metadata_states_no_id; fi

log=$(timeout 8 kcmshell6 kcm_linuxhello 2>&1); status=$?
if [[ $status -eq 124 ]] && ! grep -q -E 'Error loading QML|Could not find|is not installed|is not a type' <<<"$log"; then
  ok the_page_opens_and_stays_up
else bad the_page_opens_and_stays_up "exit $status: $(grep -E 'qml|QML|kcm' <<<"$log" | head -3)"; fi

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
