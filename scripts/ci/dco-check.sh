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
# certified: every commit reachable from <sha> is reachable from a certification tag (dco-certified-*)
#            that is signed by a key on the maintainer's list (ADR-0032). A release requires this. The
#            name of a tag proves nothing, and neither does a "Signed-off-by: " line in a commit, which
#            anybody can type (review finding G-1 of 2 January 2027). The list is $DCO_CERTIFIERS, in the
#            format of ssh-keygen's allowed signers, one key a line. It comes from a setting of the
#            repository and never from a file here: whoever changes the released commit could change
#            that file too. Without a list nothing is certified (exit 2).
# Prints one ::error:: line per refused commit and exits 1 if any was refused.
set -euo pipefail

mode=${1:-}
DCO_CERTIFIERS=${DCO_CERTIFIERS:-}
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
    if [[ -z "${DCO_CERTIFIERS//[[:space:]]/}" ]]; then
      echo "::error::There is no list of the keys that may certify, so nothing is certified. The maintainer sets the repository variable DCO_CERTIFIERS." >&2
      exit 2
    fi
    signers=$(mktemp); trap 'rm -f "$signers"' EXIT
    printf '%s\n' "$DCO_CERTIFIERS" > "$signers"
    exclude=()
    # The name inside the signed tag must be the name it has here: the maintainer signs release tags as
    # well, and one of those pushed again as dco-certified-* would certify what it points at.
    while IFS=$'\t' read -r ref inside commit; do
      if [[ -n "$commit" && "$ref" == "refs/tags/$inside" ]] &&
        git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$ref" >/dev/null 2>&1; then
        exclude+=("^$commit")
      else
        echo "::warning::${ref#refs/tags/} certifies nothing: it is not signed by a key on the list."
      fi
    done < <(git for-each-ref --format='%(refname)%09%(tag)%09%(*objectname)' 'refs/tags/dco-certified-*')
    for c in $(git rev-list "$target" "${exclude[@]}"); do
      echo "::error::Commit $(describe "$c") is not certified: no certification tag signed by a key on the list covers it. The maintainer certifies with make certify after his review (ADR-0032)."
      missing=1
    done
    ;;
  *) echo "usage: $0 pr <base> <head> <is-fork> | main <before> <after> | certified <sha>" >&2; exit 2 ;;
esac
exit "$missing"
