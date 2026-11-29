#!/usr/bin/env bash
# Tests of the minimum-gates check of scripts/ci/verify-quality-gate.sh, which needs no network:
# a commit whose own gate list lacks a required gate is refused (#350). Needs bash and jq.
#
#   scripts/ci/test-verify-quality-gate.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pass=0; fail=0
dir="$(mktemp -d)"; trap 'rm -rf "$dir"' EXIT
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }
subject() { jq -cn --argjson g "$1" '{type: "quality-gate/v1", repository: "LinuxHello/linux-hello", commit: "x", gates: $g}' > "$dir/s.json"; }
missing() { bash "$here/verify-quality-gate.sh" --missing-gates "$dir/s.json"; }

subject '["fmt","clippy","test","cargo-deny","cargo-audit","unsafe-policy","fuzz","docs"]'
out=$(missing)
if [[ -z $out ]]; then ok every_required_gate_listed_passes; else bad every_required_gate_listed_passes "$out"; fi

subject '["fmt","clippy","test","cargo-deny","cargo-audit","unsafe-policy","fuzz","docs","more"]'
out=$(missing)
if [[ -z $out ]]; then ok an_extra_gate_is_allowed; else bad an_extra_gate_is_allowed "$out"; fi

subject '["fmt","clippy","test","cargo-deny","cargo-audit","unsafe-policy","docs"]'
out=$(missing)
if [[ $out == fuzz ]]; then ok a_list_without_a_required_gate_is_refused_and_names_it; else bad a_list_without_a_required_gate_is_refused_and_names_it "got '$out'"; fi

subject '[]'
out=$(missing)
if [[ $(wc -l <<<"$out") -eq 8 ]]; then ok an_empty_list_lacks_every_gate; else bad an_empty_list_lacks_every_gate "$out"; fi

# The list this repository ships has every required gate.
jq -cn --arg g "$(grep -Ev '^\s*(#|$)' "$here/quality-gates.txt")" '{gates: ($g | split("\n"))}' > "$dir/s.json"
out=$(missing)
if [[ -z $out ]]; then ok the_shipped_list_has_every_required_gate; else bad the_shipped_list_has_every_required_gate "$out"; fi

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
