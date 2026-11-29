#!/usr/bin/env bash
# Checks that the Agent Link loads the way KDE's lock screen loads a QML module: found through its
# qmldir on Qt's import path (QML_IMPORT_PATH here), not handed to the engine by the program with
# an -import or addImportPath, which takes a path that does not need the plugin's exported entry
# point and so would not show #436. Builds the module with build-plugin.sh first.
#
#   plasma/linuxhello-plasma/tests/plugin-loads.sh [--debug]
#
# Needs what build-plugin.sh needs, and Qt 6's qmltestrunner with the QtTest QML module (Ubuntu:
# qt6-declarative-dev-tools, qml6-module-qttest, qml6-module-qtquick).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
runner=$(command -v qmltestrunner6 || command -v qmltestrunner || echo /usr/lib/qt6/bin/qmltestrunner)
[[ -x "$runner" ]] || { echo "qmltestrunner (Qt 6) not found: sudo apt install qt6-declarative-dev-tools qml6-module-qttest" >&2; exit 2; }
module=$(bash "$here/build-plugin.sh" "$@")
# $module is <dir>/io/github/LinuxHello/AgentLink; the import path is <dir>.
QML_IMPORT_PATH="${module%/io/github/LinuxHello/AgentLink}" QT_QPA_PLATFORM=offscreen \
  "$runner" -input "$here/tests/qml"
