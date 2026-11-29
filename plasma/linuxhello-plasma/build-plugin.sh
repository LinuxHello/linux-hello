#!/usr/bin/env bash
# Builds the Agent Link as a QML module that any Qt program can import, KDE's lock screen included:
# the plugin library, its qmldir and its type description, in
#
#   plasma/target/<profile>/qml/io/github/LinuxHello/AgentLink/
#
# Qt loads a plugin it finds through a qmldir by calling the library's qt_plugin_instance. A Rust
# cdylib hides every symbol that is not Rust's own, so that one is missing there (#436). The crate
# is therefore built as a static library, and this script links the plugin from it with g++, which
# exports exactly the symbols in exports.map. It refuses a plugin that does not export them.
#
#   plasma/linuxhello-plasma/build-plugin.sh            release build
#   plasma/linuxhello-plasma/build-plugin.sh --debug    debug build
#
# Needs what the crate needs (Rust, g++, Qt 6 with qmake; QMAKE is set to Ubuntu's path if unset)
# and nm from binutils.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
workspace="$(cd "$here/.." && pwd)"
profile=release
case "${1:-}" in
  --debug) profile=debug ;;
  "") ;;
  *) echo "usage: $0 [--debug]" >&2; exit 2 ;;
esac
for tool in cargo g++ nm; do
  command -v "$tool" >/dev/null || { echo "$tool not found" >&2; exit 2; }
done
export QMAKE="${QMAKE:-/usr/lib/qt6/bin/qmake}"

flags=()
[[ $profile == release ]] && flags+=(--release)
# --print=native-static-libs names the system libraries the static library needs (Qt, libstdc++,
# libc); the link below passes them on.
log=$(cd "$workspace" && cargo rustc "${flags[@]}" -p linuxhello-plasma -- --print=native-static-libs 2>&1) \
  || { printf '%s\n' "$log" >&2; exit 1; }
libs=$(printf '%s\n' "$log" | sed -n 's/^note: native-static-libs: //p' | tail -1)
[[ -n "$libs" ]] || { echo "cargo did not name the static library's system libraries" >&2; exit 1; }

target="$workspace/target/$profile"
archive="$target/liblinuxhello_plasma.a"
module_src=$(find "$target/build" -path '*/qml_modules/io/github/LinuxHello/AgentLink' -type d -printf '%T@ %p\n' \
  | sort -rn | head -1 | cut -d' ' -f2-)
[[ -n "$module_src" && -f "$module_src/qmldir" ]] || { echo "the Agent Link's qmldir is not under $target/build" >&2; exit 1; }

out="$target/qml/io/github/LinuxHello/AgentLink"
mkdir -p "$out"
plugin="$out/libio_github_LinuxHello_AgentLink.so"
# --whole-archive: the plugin's own object (the one holding qt_plugin_instance) is referred to by
# nothing else in the archive, so without it the linker would leave it out.
# shellcheck disable=SC2086 # $libs is a list of linker flags
g++ -shared -o "$plugin" \
  -Wl,--whole-archive "$archive" -Wl,--no-whole-archive \
  -Wl,--version-script="$here/exports.map" -Wl,--gc-sections -Wl,-z,relro,-z,now \
  $libs
cp "$module_src/qmldir" "$module_src/plugin.qmltypes" "$out/"

exported=$(nm -D --defined-only "$plugin" | awk '{print $3}' | sort | tr '\n' ' ')
[[ "$exported" == "qt_plugin_instance qt_plugin_query_metadata_v2 " ]] \
  || { echo "the plugin exports \"$exported\", not exactly qt_plugin_instance and qt_plugin_query_metadata_v2" >&2; exit 1; }
echo "$out"
