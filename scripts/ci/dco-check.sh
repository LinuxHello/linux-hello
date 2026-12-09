#!/usr/bin/env bash
# The DCO check of ADR-0031 and ADR-0032: every commit is certified under the Developer Certificate
# of Origin, by its own Signed-off-by line, by the maintainer's Signed-off-by on the squash commit
# when he merges, or, for a squash commit the Lead merged, by the maintainer's certification tag
# after his review.
#
#   dco-check.sh pr        <base-sha> <head-sha> <is-fork: true|false>
#   dco-check.sh main      <before-sha> <after-sha>
#   dco-check.sh certified <sha>
#
# pr:        a commit passes if it carries "Signed-off-by: ", or if the pull request is not from a
#            fork and the commit carries an "Assisted-by: " trailer or its author is a bot ("[bot]").
# main:      every new commit on main carries "Signed-off-by: ", or an "Assisted-by: " trailer: a
#            squash commit the Lead merged, which awaits certification (ADR-0032). A first push
#            (before is all zeros) checks the pushed commit only.
# certified: every commit reachable from <sha> carries "Signed-off-by: " or is reachable from a
#            certification tag (dco-certified-*), which the maintainer signs after his review
#            (ADR-0032). A release requires this.
# Prints one ::error:: line per refused commit and exits 1 if any was refused.
set -euo pipefail

mode=${1:-}
trailer() { git log -1 --format=%B "$2" | grep -q "^$1: "; }
signed() { trailer Signed-off-by "$1"; }
agent_or_bot() {
  trailer Assisted-by "$1" && return 0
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
      echo "::error::Commit $(describe "$c") is not signed off. Own commits: git commit -s. An agent's commit needs an Assisted-by: trailer on a branch of this repository; it is certified when it is merged or, if the Lead merges it, by the maintainer's certification tag (ADR-0031, ADR-0032)."
      missing=1
    done
    ;;
  main)
    [[ $# -eq 3 ]] || { echo "usage: $0 main <before> <after>" >&2; exit 2; }
    before=$2 after=$3
    if [[ "$before" =~ ^0+$ ]]; then range=(-1 "$after"); else range=("$before..$after"); fi
    for c in $(git rev-list "${range[@]}"); do
      signed "$c" && continue
      if trailer Assisted-by "$c"; then
        echo "::notice::Commit $(describe "$c") was merged by the Lead and awaits the maintainer's certification tag (ADR-0032)."
        continue
      fi
      echo "::error::Commit $(describe "$c") on main carries no Signed-off-by and no Assisted-by: it was merged without certification (ADR-0031, ADR-0032)."
      missing=1
    done
    ;;
  certified)
    [[ $# -eq 2 ]] || { echo "usage: $0 certified <sha>" >&2; exit 2; }
    target=$2
    exclude=()
    while IFS= read -r t; do
      [[ -n "$t" ]] && exclude+=("^$t")
    done < <(git for-each-ref --format='%(*objectname)' 'refs/tags/dco-certified-*')
    for c in $(git rev-list "$target" "${exclude[@]}"); do
      signed "$c" && continue
      echo "::error::Commit $(describe "$c") is not certified: no Signed-off-by, and no certification tag covers it. The maintainer certifies with make certify after his review (ADR-0032)."
      missing=1
    done
    ;;
  *) echo "usage: $0 pr <base> <head> <is-fork> | main <before> <after> | certified <sha>" >&2; exit 2 ;;
esac
exit "$missing"
