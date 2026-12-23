#!/usr/bin/env bash
# Checks every lock file in the repository against the RustSec advisories. The fuzz crates and
# plasma/ are workspaces of their own, so a plain `cargo audit` sees only the root's (R-31, #373).
# The files are found, not listed, so a new crate cannot be forgotten. Run by CI and `make gates`.
#
# cargo audit skips a package that comes from a git repository, so a notice about a crate we patch
# ([patch.crates-io] in Cargo.toml) would pass unseen. It therefore reads a copy of each lock file in
# which such a package counts as the crates.io release whose version it carries (#660).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

mapfile -t locks < <(git ls-files -- 'Cargo.lock' '*/Cargo.lock')
[[ " ${locks[*]} " == *" Cargo.lock "* ]] || { echo "cargo-audit: the root Cargo.lock is not tracked" >&2; exit 1; }

copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
failed=0 fetch=()
for lock in "${locks[@]}"; do
  echo "== $lock"
  sed -E 's|git\+https://[^")]*|registry+https://github.com/rust-lang/crates.io-index|' "$lock" >"$copy/Cargo.lock"
  cargo audit "${fetch[@]}" --file "$copy/Cargo.lock" || { echo "cargo-audit: $lock failed" >&2; failed=1; }
  fetch=(--no-fetch) # the first run fetched the advisories
done
exit "$failed"
