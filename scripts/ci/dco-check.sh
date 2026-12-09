#!/usr/bin/env bash
# The DCO check of ADR-0031: every commit is certified under the Developer Certificate of Origin,
# either by its own Signed-off-by line or, for an agent's or a bot's commit on a branch of this
# repository, by the maintainer's Signed-off-by on the squash commit when he merges.
#
#   dco-check.sh pr   <base-sha> <head-sha> <is-fork: true|false>
#   dco-check.sh main <before-sha> <after-sha>
#
# pr:   a commit passes if it carries "Signed-off-by: ", or if the pull request is not from a fork
#       and the commit carries an "Assisted-by: " trailer or its author is a bot ("[bot]").
# main: every new commit on main carries "Signed-off-by: ". A first push (before is all zeros)
#       checks the pushed commit only.
# Prints one ::error:: line per refused commit and exits 1 if any was refused.
set -euo pipefail

mode=${1:-}
signed() { git log -1 --format=%B "$1" | grep -q '^Signed-off-by: '; }
agent_or_bot() {
  git log -1 --format=%B "$1" | grep -q '^Assisted-by: ' && return 0
  [[ "$(git log -1 --format=%an "$1")" == *"[bot]" ]]
}
describe() { git log -1 --format='%h (%an) %s' "$1"; }

missing=0
case "$mode" in
  pr)
    [[ $# -eq 4 ]] || { echo "usage: $0 pr <base> <head> <is-fork>" >&2; exit 2; }
    base=$2 head=$3 fork=$4
    for c in $(git rev-list "$base..$head"); do
      if signed "$c"; then continue; fi
      if [[ "$fork" == false ]] && agent_or_bot "$c"; then
        echo "certified at merge: $(describe "$c")"
        continue
      fi
      echo "::error::Commit $(describe "$c") is not signed off. Own commits: git commit -s. An agent's commit needs an Assisted-by: trailer on a branch of this repository; the maintainer then certifies the pull request when he merges it (ADR-0031)."
      missing=1
    done
    ;;
  main)
    [[ $# -eq 3 ]] || { echo "usage: $0 main <before> <after>" >&2; exit 2; }
    before=$2 after=$3
    if [[ "$before" =~ ^0+$ ]]; then range=(-1 "$after"); else range=("$before..$after"); fi
    for c in $(git rev-list "${range[@]}"); do
      signed "$c" && continue
      echo "::error::Commit $(describe "$c") on main carries no Signed-off-by: it was merged without the maintainer's certification (ADR-0031). Merge with make merge PR=<n>."
      missing=1
    done
    ;;
  *) echo "usage: $0 pr <base> <head> <is-fork> | main <before> <after>" >&2; exit 2 ;;
esac
exit "$missing"
