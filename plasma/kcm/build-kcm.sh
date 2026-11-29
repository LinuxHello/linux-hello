#!/usr/bin/env bash
# Builds Linux Hello's page for KDE's System Settings, a KCM (KDE Configuration Module): one plugin
# that registers the page, with the page's QML compiled in. Without CMake: Qt's moc writes the code
# Qt needs for the plugin class, rcc compiles the QML into the library, and g++ links it
# (ADR-0028, amendment of 2026-11-29). Prints the directory that holds it as Qt's plugin path
# expects it:
#
#   plasma/target/kcm/plasma/kcms/systemsettings/kcm_linuxhello.so
#
# Needs g++, pkg-config, Qt 6 (qt6-base-dev, qt6-base-dev-tools, qt6-declarative-dev) and KDE's
# KCMUtils and KCoreAddons (libkf6kcmutils-dev, libkf6coreaddons-dev).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../target/kcm"
qt=/usr/lib/qt6/libexec
for tool in g++ pkg-config "$qt/moc" "$qt/rcc"; do
  command -v "$tool" >/dev/null || { echo "$tool not found" >&2; exit 2; }
done
build="$out/build"
plugins="$out/plasma/kcms/systemsettings"
mkdir -p "$build" "$plugins"
mapfile -t qtflags < <(pkg-config --cflags Qt6Core Qt6Qml Qt6Quick | tr ' ' '\n' | grep .)
kf=(-I/usr/include/KF6/KCMUtilsQuick -I/usr/include/KF6/KCMUtilsCore -I/usr/include/KF6/KCMUtils -I/usr/include/KF6/KCoreAddons)
for header in /usr/include/KF6/KCMUtilsQuick/KQuickConfigModule /usr/include/KF6/KCoreAddons/KPluginFactory; do
  [[ -f $header ]] || { echo "$header not found: sudo apt install libkf6kcmutils-dev libkf6coreaddons-dev" >&2; exit 2; }
done
# moc must see KCoreAddons' headers, or it cannot expand K_PLUGIN_CLASS_WITH_JSON and the plugin
# carries no metadata (spike 0450).
"$qt/moc" "${kf[@]}" "${qtflags[@]}" -I"$here" "$here/kcm_linuxhello.cpp" -o "$build/kcm_linuxhello.moc"
(cd "$here" && "$qt/rcc" kcm.qrc -o "$build/qrc_kcm.cpp")
g++ -std=c++20 -fPIC -shared -O2 -Wall -Wextra "${qtflags[@]}" "${kf[@]}" -I"$build" -I"$here" \
  "$here/kcm_linuxhello.cpp" "$build/qrc_kcm.cpp" -o "$plugins/kcm_linuxhello.so" \
  -lKF6KCMUtilsQuick -lKF6KCMUtilsCore -lKF6CoreAddons -lQt6Qml -lQt6Core \
  -Wl,--as-needed -Wl,-z,relro,-z,now
echo "$out"
