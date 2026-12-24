# Local entry points for the CI gates (AGENTS.md, Gates). Agents and humans run
# `make fix` after writing code and `make gates` before opening a pull request.
.PHONY: help fmt fix gates fmt-check clippy test deny audit unsafe-policy hygiene no-tpm-in-agent fuzz bench docs docs-site hooks verify-gate next backlog backlog-check debs

FUZZ_SECONDS ?= 60

help:
	@echo "make next         the next issue in each lane (docs/project/backlog.md)"
	@echo "make backlog      every open issue, by lane, in pick-up order"
	@echo "make backlog-check open issues missing a status: or priority: label"
	@echo
	@echo "make fix          format and apply clippy's machine-applicable fixes"
	@echo "make gates        run every CI gate locally (fuzz: FUZZ_SECONDS=$(FUZZ_SECONDS) per target)"
	@echo "make bench        time the Agent's method calls (budget L1, not a gate; LH_ENFORCE_BUDGET=1 fails above 5 ms)"
	@echo "make docs         build every item's documentation and check the C4 tags (ADR-0008)"
	@echo "make docs-site    rustdoc plus generated code diagrams in target/docs-site (needs cargo-modules, Graphviz)"
	@echo "make hooks        install the pre-commit hook (cargo fmt --check)"
	@echo "make verify-gate SHA=<commit>   verify CI's quality-gate attestation for a commit on main"

fmt:
	cargo fmt --all

fix: fmt
	cargo clippy --workspace --all-targets --fix --allow-dirty --allow-staged -- -D warnings
	cargo fmt --all

gates: fmt-check clippy test deny audit unsafe-policy hygiene no-tpm-in-agent fuzz docs
	@echo "All gates passed."

fmt-check:
	cargo fmt --all --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

deny:
	@cargo deny --version >/dev/null 2>&1 || { echo "cargo install cargo-deny --locked"; exit 1; }
	cargo deny check

audit:
	@cargo audit --version >/dev/null 2>&1 || { echo "cargo install cargo-audit --version 0.22.2 --locked"; exit 1; }
	bash scripts/ci/cargo-audit.sh

unsafe-policy:
	bash scripts/ci/unsafe-policy.sh

hygiene:
	bash scripts/ci/test-repo-hygiene.sh
	bash scripts/ci/repo-hygiene.sh
	bash scripts/ci/test-pam-insert.sh
	bash scripts/ci/test-prototype-lock-screen.sh
	bash scripts/ci/test-verify-quality-gate.sh
	bash scripts/ci/test-unsafe-policy.sh
	bash packaging/deb/test-linuxhello-pam.sh
	bash packaging/deb/test-linuxhello-greetd.sh
	bash scripts/ci/test-dco-check.sh

no-tpm-in-agent:
	bash scripts/ci/agent-links-no-tpm.sh

fuzz:
	scripts/ci/fuzz.sh $(FUZZ_SECONDS)

# Debian packages for the Ubuntu release this runs on, in dist/deb (docs/packages.md).
debs:
	rm -rf dist/deb
	bash packaging/deb/build-debs.sh
	bash packaging/deb/test-debs.sh dist/deb

bench:
	cargo bench -p linuxhello-agent --bench latency

docs:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
	bash scripts/ci/test-c4-docs.sh
	bash scripts/ci/c4-docs.sh

docs-site:
	scripts/docs-site.sh

hooks:
	git config core.hooksPath scripts/hooks
	@echo "pre-commit hook installed (scripts/hooks/pre-commit)."

verify-gate:
	@test -n "$(SHA)" || { echo "usage: make verify-gate SHA=<commit>"; exit 1; }
	scripts/ci/verify-quality-gate.sh "$(SHA)"

next:
	@scripts/backlog/backlog.sh next

backlog:
	@scripts/backlog/backlog.sh list

backlog-check:
	@scripts/backlog/backlog.sh check
