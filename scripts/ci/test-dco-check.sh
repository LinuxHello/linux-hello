#!/usr/bin/env bash
# Tests of dco-check.sh in a throwaway repository: what the DCO check of ADR-0031 and ADR-0032 accepts
# and refuses.
set -uo pipefail
check=$(cd "$(dirname "$0")" && pwd)/dco-check.sh
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd "$work" && git init -q -b main . || exit 2
git config user.name "Some Person"; git config user.email "person@example.org"; git config commit.gpgsign false
git config tag.gpgsign false

commit() { # message; prints the new commit
  git commit -q --allow-empty -m "$1"; git rev-parse HEAD
}
pass=0 fail=0
expect() { # name, expected exit code, command...
  local name=$1 want=$2; shift 2
  "$@" >/dev/null 2>&1; local got=$?
  if [[ $got == "$want" ]]; then echo "ok   $name"; pass=$((pass + 1)); else echo "FAIL $name (exit $got, wanted $want)"; fail=$((fail + 1)); fi
}

base=$(commit $'base\n\nSigned-off-by: Some Person <person@example.org>')
signed=$(commit $'a person signs off\n\nSigned-off-by: Some Person <person@example.org>')
expect signed_off_commit_passes 0 bash "$check" pr "$base" "$signed" false

agent=$(commit $'an agent commit\n\nAssisted-by: Claude Code (model)')
expect agent_commit_on_own_branch_is_certified_at_merge 0 bash "$check" pr "$signed" "$agent" false
expect agent_commit_from_a_fork_is_refused 1 bash "$check" pr "$signed" "$agent" true

plain=$(commit 'a person forgets to sign off')
expect unsigned_commit_by_a_person_is_refused 1 bash "$check" pr "$agent" "$plain" false
expect one_unsigned_commit_refuses_the_whole_range 1 bash "$check" pr "$base" "$plain" false

GIT_AUTHOR_NAME="dependabot[bot]" git commit -q --allow-empty -m 'bump a crate'; bot=$(git rev-parse HEAD)
expect bot_commit_on_own_branch_is_certified_at_merge 0 bash "$check" pr "$plain" "$bot" false
expect bot_commit_from_a_fork_is_refused 1 bash "$check" pr "$plain" "$bot" true

trailer_in_text=$(commit $'mentions Assisted-by: in a sentence, not as a trailer')
expect assisted_by_inside_a_line_does_not_exempt 1 bash "$check" pr "$bot" "$trailer_in_text" false

squash=$(commit $'squash merge (#1)\n\nAssisted-by: Claude Code (model)\nSigned-off-by: Some Person <person@example.org>')
expect certified_squash_on_main_passes 0 bash "$check" main "$trailer_in_text" "$squash"
lead=$(commit $'squash merge by the Lead (#2)\n\nAssisted-by: Claude Code (model)')
expect lead_merge_on_main_awaits_certification 0 bash "$check" main "$squash" "$lead"
nobody=$(commit 'squash merge with neither trailer (#3)')
expect commit_on_main_with_neither_trailer_is_refused 1 bash "$check" main "$lead" "$nobody"
expect first_push_checks_the_pushed_commit 1 bash "$check" main 0000000000000000000000000000000000000000 "$nobody"
expect first_push_of_a_certified_commit_passes 0 bash "$check" main 0000000000000000000000000000000000000000 "$squash"
expect unknown_mode_is_a_usage_error 2 bash "$check" push "$base" "$squash"

# certified: what a release requires. The history so far holds unsigned commits ($plain, $lead,
# $nobody), so it is not certified until a certification tag covers them.
expect history_with_unsigned_commits_is_not_certified 1 bash "$check" certified "$nobody"
git tag -a dco-certified-1 -m 'certified' "$lead"
expect a_tag_does_not_cover_commits_after_it 1 bash "$check" certified "$nobody"
git tag -a dco-certified-2 -m 'certified' "$nobody"
expect a_tag_covers_every_commit_it_reaches 0 bash "$check" certified "$nobody"
after=$(commit $'squash merge by the Lead after the tag (#4)\n\nAssisted-by: Claude Code (model)')
expect a_lead_merge_after_the_last_tag_is_not_certified 1 bash "$check" certified "$after"
own=$after; git reset -q --hard "$nobody"   # $after stays, off the branch
signed_after=$(commit $'signed off after the tag (#5)\n\nSigned-off-by: Some Person <person@example.org>')
expect a_signed_off_commit_after_the_last_tag_is_certified 0 bash "$check" certified "$signed_after"
git tag dco-certified-light "$own"
expect a_lightweight_tag_certifies_nothing 1 bash "$check" certified "$own"
git tag -a other-tag -m 'not a certification' "$own"
expect a_tag_with_another_name_certifies_nothing 1 bash "$check" certified "$own"

echo "$pass passed, $fail failed"
((fail == 0))
