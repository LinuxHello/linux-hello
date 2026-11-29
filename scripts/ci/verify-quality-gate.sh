#!/usr/bin/env bash
# Verify that CI attested a passed quality gate for a commit (ADR-0006).
#
#   scripts/ci/verify-quality-gate.sh <commit-sha>                     a commit on main
#   scripts/ci/verify-quality-gate.sh <merge-sha> refs/pull/N/merge    a pull request run
#
# Rebuilds the subject from the commit, downloads the attestations for it, and
# checks the bundle locally with `gh attestation verify`: signed with Sigstore by
# this repository's CI workflow on a GitHub-hosted runner, quality-gate predicate
# type, from the given ref and that exact commit. Exits non-zero otherwise.
# The bundle is verified locally because the attestations API refuses a custom
# predicate type as a lookup filter (HTTP 422).
#
# The attested gates are those listed in the commit's own scripts/ci/quality-gates.txt, which a
# pull request can change. So the verifier also refuses a commit whose list lacks any gate of
# MINIMUM_GATES below: a change that drops a gate from its own list gets no valid attestation in
# the eyes of this script, run from a checkout the verifier trusts (#350).
# Needs gh (any login; attestations of a public repository are public) and jq.
set -euo pipefail

sha="${1:?usage: verify-quality-gate.sh <commit-sha> [ref]}"
ref="${2:-refs/heads/main}"
repo="LinuxHello/linux-hello"
predicate="https://github.com/LinuxHello/linux-hello/blob/main/docs/adr/0006-attested-quality-gates-and-releases.md#quality-gate-v1"

# The gates every attested commit must have passed, whatever its own list says.
MINIMUM_GATES=(fmt clippy test cargo-deny cargo-audit unsafe-policy fuzz docs)

# Prints each gate of MINIMUM_GATES that the subject JSON in file $1 does not list.
missing_gates() {
  local gate
  for gate in "${MINIMUM_GATES[@]}"; do
    jq -e --arg g "$gate" '.gates | index($g)' "$1" >/dev/null || echo "$gate"
  done
}
if [[ "${1:-}" == --missing-gates ]]; then missing_gates "${2:?usage: --missing-gates <subject.json>}"; exit 0; fi

command -v gh >/dev/null || { echo "gh is not installed" >&2; exit 1; }
root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git -C "$root" cat-file -e "$sha^{commit}" 2>/dev/null || git -C "$root" fetch --quiet origin "$sha"
"$root/scripts/ci/quality-gate-subject.sh" "$sha" > "$work/quality-gate-$sha.json"

args=(
  --repo "$repo"
  --source-digest "$sha"
  --signer-workflow "$repo/.github/workflows/ci.yml"
  --predicate-type "$predicate"
  --source-ref "$ref"
  --deny-self-hosted-runners
)
subject="$work/quality-gate-$sha.json"
missing="$(missing_gates "$subject")"
if [[ -n "$missing" ]]; then
  echo "Commit $sha does not list these required gates in its quality-gates.txt: $(echo $missing)" >&2
  exit 1
fi
digest="$(sha256sum "$subject" | cut -d' ' -f1)"
(cd "$work" && gh attestation download "$subject" --repo "$repo" >/dev/null)
bundle="$work/sha256:$digest.jsonl"
[[ -s "$bundle" ]] || { echo "No attestation found for $sha" >&2; exit 1; }

gh attestation verify "$subject" --bundle "$bundle" "${args[@]}"
echo "Quality gate attested for $sha ($ref)."
