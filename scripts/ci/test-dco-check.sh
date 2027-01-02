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

# certified: what a release requires. A certification is a tag dco-certified-* signed by a key on the
# maintainer's list, and nothing else. The keys are throwaway ones.
mkdir "$work/keys"
for who in maintainer stranger; do ssh-keygen -q -t ed25519 -N '' -C "$who" -f "$work/keys/$who"; done
export DCO_CERTIFIERS
# shellcheck disable=SC2089 # the quotes belong to the format of the list
DCO_CERTIFIERS="maintainer namespaces=\"git\" $(cat "$work/keys/maintainer.pub")"
git config gpg.format ssh
certify() { # tag, commit, key
  git -c user.signingkey="$work/keys/${3:-maintainer}" tag -s -m certified "$1" "$2"
}
without_list() { env -u DCO_CERTIFIERS bash "$check" certified "$1"; }
empty_list() { DCO_CERTIFIERS=$1 bash "$check" certified "$2"; }

expect history_without_a_tag_is_not_certified 1 bash "$check" certified "$nobody"
git tag -a dco-certified-0 -m certified "$nobody"
expect an_unsigned_certification_tag_certifies_nothing 1 bash "$check" certified "$nobody"
certify dco-certified-00 "$nobody" stranger
expect a_tag_signed_by_a_key_not_on_the_list_certifies_nothing 1 bash "$check" certified "$nobody"
certify dco-certified-1 "$lead"
expect a_tag_does_not_cover_commits_after_it 1 bash "$check" certified "$nobody"
certify dco-certified-2 "$nobody"
expect a_tag_signed_by_a_listed_key_covers_every_commit_it_reaches 0 bash "$check" certified "$nobody"
expect a_missing_list_of_keys_certifies_nothing 2 without_list "$nobody"
expect an_empty_list_of_keys_certifies_nothing 2 empty_list $' \n' "$nobody"
expect a_list_that_is_no_list_certifies_nothing 1 empty_list 'not a key' "$nobody"

after=$(commit $'squash merge by the Lead after the tag (#4)\n\nAssisted-by: Claude Code (model)')
expect a_lead_merge_after_the_last_tag_is_not_certified 1 bash "$check" certified "$after"
git tag dco-certified-light "$after"
expect a_lightweight_tag_certifies_nothing 1 bash "$check" certified "$after"
certify other-tag "$after"
expect a_tag_with_another_name_certifies_nothing 1 bash "$check" certified "$after"
# The maintainer signs release tags too: one of them, pushed again under the name of a certification.
git update-ref refs/tags/dco-certified-borrowed "$(git rev-parse refs/tags/other-tag)"
expect a_signed_tag_borrowed_under_another_name_certifies_nothing 1 bash "$check" certified "$after"
# A list in the repository counts for nothing: whoever changes the commit could change the list.
mkdir -p scripts/ci; echo "stranger $(cat "$work/keys/stranger.pub")" > scripts/ci/dco-certifiers
git add scripts/ci/dco-certifiers; listed=$(commit $'adds a list (#8)\n\nAssisted-by: Claude Code (model)')
certify dco-certified-stranger "$listed" stranger
expect a_list_in_the_repository_is_not_read 1 bash "$check" certified "$listed"

# Anybody can type a Signed-off-by line, so for a release it is no certification.
git reset -q --hard "$nobody"
signed_after=$(commit $'signed off after the tag (#5)\n\nSigned-off-by: Some Person <person@example.org>')
expect a_typed_sign_off_is_not_a_certification 1 bash "$check" certified "$signed_after"
git reset -q --hard "$nobody"
bot_signed=$(commit $'Bump a crate (#6)\n\nSigned-off-by: dependabot[bot] <support@example.org>')
expect a_bots_own_sign_off_is_not_a_certification 1 bash "$check" certified "$bot_signed"
expect a_bots_sign_off_still_passes_on_main 0 bash "$check" main "$nobody" "$bot_signed"
certify dco-certified-3 "$bot_signed"
expect a_tag_covers_a_bots_commit 0 bash "$check" certified "$bot_signed"

echo "$pass passed, $fail failed"
((fail == 0))
