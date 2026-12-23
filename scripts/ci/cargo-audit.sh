#!/usr/bin/env bash
# Checks every lock file in the repository against the RustSec advisories. The fuzz crates and
# plasma/ are workspaces of their own, so a plain `cargo audit` sees only the root's (R-31, #373).
# The files are found, not listed, so a new crate cannot be forgotten. Run by CI and `make gates`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

mapfile -t locks < <(git ls-files -- 'Cargo.lock' '*/Cargo.lock')
[[ " ${locks[*]} " == *" Cargo.lock "* ]] || { echo "cargo-audit: the root Cargo.lock is not tracked" >&2; exit 1; }

failed=0 fetch=()
for lock in "${locks[@]}"; do
  echo "== $lock"
  cargo audit "${fetch[@]}" --file "$lock" || { echo "cargo-audit: $lock failed" >&2; failed=1; }
  fetch=(--no-fetch) # the first run fetched the advisories
done
exit "$failed"
