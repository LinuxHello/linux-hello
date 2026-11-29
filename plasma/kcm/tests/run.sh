#!/usr/bin/env bash
# Runs the settings page's Qt Quick tests without a screen: the words of the status section, the
# checks of the PIN section and the table of where each method works. Needs Qt 6's qmltestrunner
# and the QtTest QML module (Ubuntu: qt6-declarative-dev-tools, qml6-module-qttest).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
runner=$(command -v qmltestrunner6 || command -v qmltestrunner || echo /usr/lib/qt6/bin/qmltestrunner)
[[ -x "$runner" ]] || { echo "qmltestrunner (Qt 6) not found: sudo apt install qt6-declarative-dev-tools qml6-module-qttest" >&2; exit 2; }
QT_QPA_PLATFORM=offscreen "$runner" -input "$here/tests"
