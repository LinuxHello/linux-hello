# AGENTS.md

Rules for every coding agent working in this repository: Claude Code (cloud or pointed at a local model), GitHub Copilot, and any other tool that reads `AGENTS.md`. Human contributors follow the same rules; see [CONTRIBUTING.md](CONTRIBUTING.md).

This file is the single source of agent rules. Tool-specific files ([CLAUDE.md](CLAUDE.md), [.github/copilot-instructions.md](.github/copilot-instructions.md)) only point here and add what is specific to that tool. Change the rules here, by pull request.

## What this is

Eggkeep is a session credential broker for the Linux desktop. The user unlocks once with face, fingerprint or PIN; passkeys then work in browsers, native and Electron apps through a virtual CTAP authenticator that presents Eggkeep as a security key ([ADR-0005](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0005-provider-path.md)); a routing policy decides per relying party whether a key is device-bound (TPM) or portable (KeePassXC).

The maintainer (@atterdag) owns the architecture, the threat model and every merge, and reviews **behaviour, tests and test results**, not Rust. Write code that can be trusted without being read: the tests and their names are the review surface.

| Path | Container | C4 element in `workspace.dsl` |
| :-- | :-- | :-- |
| `crates/eggkeep-dbus` | Shared D-Bus names and types; the only coupling between containers | component `dbusApi` |
| `crates/eggkeep-agent` | Agent: unlock and auth state, routing policy, PIN, enrolment, reset | container `agent` |
| `crates/pam-eggkeep` | PAM module: a thin synchronous client of the Agent; the Agent runs face, fingerprint and PIN in parallel ([ADR-0023](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0023-pam-module-and-login-failure.md)) | container `pamModule` |
| `crates/eggkeep-face-helper` | Face helper: runs Howdy for the Agent in systemd units and AppArmor profiles of its own, started per request through two sockets: one checks a face and writes nothing, one records and deletes face models | container `faceHelper` |
| `crates/eggkeep-tpm-provider` | Provider for device-bound passkeys, behind the virtual CTAP authenticator | container `tpmProvider` |
| `crates/eggkeep-kpxc-bridge` | Provider for portable passkeys from KeePassXC, behind the virtual CTAP authenticator | container `kpxcBridge` |
| `crates/eggkeep-ctap` | Virtual CTAP authenticator with its privileged `uhid` helper ([ADR-0005](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0005-provider-path.md), option B) | container `ctapHelper` |
| `crates/eggkeep-login-settings` | The service that turns Eggkeep's own login screen on and off and keeps its wallpaper, for the page *Login page* in System Settings ([ADR-0039](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0039-login-page-in-system-settings.md)) | container `loginSettings` |
| `crates/eggkeep-ctl` | CLI | container `cli` |
| `plasma/`, `security/`, `policy/` | Plasma integration; AppArmor, Tetragon, alerts; policy schema | `plasma`, `secProfiles`, `policyStore` |
| `architecture/` | Submodule pinning [`Eggkeep/eggkeep-architecture`](https://github.com/Eggkeep/eggkeep-architecture): Arc42 sections, the C4 model `workspace.dsl`, ADRs, spikes ([ADR-0011](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0011-architecture-repository.md)) | — |
| `docs/` | Obsidian vault for what stays with the code: threat model and security properties, policy semantics, backlog | — |

## Roles and workflow

Roles are fixed by [ADR-0004](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0004-agent-roles.md). Know which one you are playing.

| Role | Agent | Does | Does not |
| :-- | :-- | :-- | :-- |
| **Implementer** | Local model via Claude Code | Implements one issue from its brief: tests first, then code; runs `make fix` and `make gates`; opens a pull request | Pick issues without a brief; change scope; touch files the brief does not list; edit ADRs or CI |
| **Lead** | Claude | Writes briefs; keeps labels, milestones, `docs/` and `Eggkeep/eggkeep-architecture` current; reviews and fixes pull requests, pushing to their branches; opens pull requests; runs spikes; squash-merges green pull requests (`make lead-merge`, [ADR-0032](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0032-lead-merges-maintainer-certifies-after-review.md)) | Push to `main` directly; tag or release; certify (`make certify`); change repository settings; sign off a commit |
| **Assistant** | GitHub Copilot | Pull request summaries; commit messages for hand-made commits; review comments with suggested changes | Push commits unless the maintainer asks it to |
| **Maintainer** | @atterdag | Decides; merges; reviews what the lead merged and certifies it (`make certify`); releases | — |

### Issue status

Each issue carries one `status:` label; the lead moves it.

```mermaid
flowchart LR
  A[status:needs-brief] -->|lead posts brief| B[status:ready]
  B -->|implementer starts| C[status:in-progress]
  C -->|pull request opened| D[status:in-review]
  D -->|changes needed| C
  D -->|maintainer or lead merges| E[closed]
```

Spikes skip the implementer: the lead takes them from `status:needs-brief` to `status:in-review` directly.

Every open issue also carries exactly one `priority:` label (`now`, `next`, `later`), and dependencies are GitHub *blocked by* links, not prose. The next issue in a lane is the one with the highest priority and no open blocker, lowest number first; `make next` shows it. The lead keeps `make backlog-check` clean. Details: [The backlog](docs/project/backlog.md).

### The brief

The lead posts the brief as an issue comment headed `## Implementation brief`. It must fit a small context window, so it is self-contained:

1. **Goal**: one sentence of behaviour.
2. **Files**: the exact files to create or change (at most five).
3. **Properties and tests first**: the security properties involved and the test names to write before the code.
4. **Constraints**: the invariants and ADRs that apply, quoted, not referenced.
5. **Acceptance**: the exact commands that must pass.
6. **Out of scope**: what not to touch.

A task that needs more than about 300 changed lines or five files is split into several issues.

### Review

The lead reviews every pull request against its brief before the maintainer sees it:

- the brief's tests exist, are named after their property and fail without the change;
- no invariant is broken; no new `unsafe`; no new dependency without a reason;
- the gates pass when run locally (`make gates`), not just in CI;
- the `quality-gate` check passed, which means its attestation for the commit the gates tested (GitHub's merge commit of the pull request) exists and verifies; recheck with `scripts/ci/verify-quality-gate.sh <merge-sha> refs/pull/<n>/merge` when in doubt, taking the SHA from the job's predicate;
- the description follows the template: intent, process mapping, acceptance criteria met, each criterion with its proof;
- docs changed with the code.

Small faults the lead fixes by pushing to the pull request branch; larger ones go back to the implementer with a review comment. Copilot's review and the code scanners are a second opinion, not a substitute.

### Certification under the DCO

Every commit is certified under the [DCO](https://developercertificate.org/), in one of three ways ([ADR-0031](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0031-lead-works-under-standing-rules.md), [ADR-0032](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0032-lead-merges-maintainer-certifies-after-review.md)):

- **A person's commit** carries that person's own `Signed-off-by:` (`git commit -s`). This includes "Commit suggestion" on a review comment: it creates a commit by the maintainer through the web interface, and the organisation requires sign-off on web commits.
- **An agent's or a bot's commit** (the lead, the implementer loop, the Copilot coding agent, Dependabot) carries no sign-off on the branch. It is marked by an `Assisted-by:` trailer or a bot author. The maintainer certifies the whole pull request once, when he squash-merges it, with his `Signed-off-by:` at the end of the squash commit message (`make merge PR=<n>` in the workstation repository writes it). This holds only on a branch of this repository; a pull request from a fork needs its author's own sign-off on every commit.
- **A pull request the lead merges** (`make lead-merge PR=<n>`) lands on `main` as a squash commit with the `Assisted-by:` trailers and no `Signed-off-by:`. It awaits certification. After his review the maintainer certifies everything on `main` since his last certification at once, with a signed annotated tag `dco-certified-<date>` that carries his `Signed-off-by:` (`make certify`). The lead never creates that tag.

The `dco` check enforces this. On a pull request it refuses a commit without a sign-off that no rule exempts. On `main` it refuses a new commit that carries neither a `Signed-off-by:` nor an `Assisted-by:` trailer, and `quality-gate` then makes no attestation. A release requires every commit up to the released one to be covered by a certification tag that is signed by a key on the maintainer's list (`dco-check.sh certified`, in `release.yml`). A sign-off in a commit message does not count there, because anybody can type one, and neither does a tag by its name alone. The list is the repository variable `DCO_CERTIFIERS`, a setting that no pull request can change; while it is empty, nothing is released. So nothing the maintainer has not certified is released. An agent never writes a `Signed-off-by:` line for anyone.

When a pull request falls behind `main`, the lead merges `main` into the branch; that merge commit needs no new certification. `dco-signoff.sh <pr>` remains for pull requests opened before ADR-0031.

## Source of truth

Resolve conflicts in this order, and say which source you used:

1. `main`: code, tests, CI results
2. Accepted ADRs in [`Eggkeep/eggkeep-architecture`](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/README.md)
3. The architecture documentation in [`Eggkeep/eggkeep-architecture`](https://github.com/Eggkeep/eggkeep-architecture/blob/main/arc42/README.md), structured by Arc42 ([ADR-0010](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0010-arc42-architecture-documentation.md)), and its `workspace.dsl`

Items 2 and 3 count at the commit this repository pins in `architecture/` ([ADR-0011](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0011-architecture-repository.md)). A newer commit of `Eggkeep/eggkeep-architecture` is a proposal until the pin moves.
4. Upstream documentation and source (libwebauthn, the kernel `uhid` and CTAP HID documentation, Howdy, fprintd, KeePassXC, tss-esapi, zbus, KDE) at the version in `Cargo.lock`

Upstream behaviour you have not checked in source or docs is an assumption. Say so.

## Invariants

Never propose or write anything that breaks these. If a task seems to need it, stop and say so.

1. **The PIN is the root.** Keys hang off a TPM root key whose password is the PIN. A fingerprint or face match opens it only through a TPM policy that holds while the user's session is unlocked, and only once the PIN was entered since the last start; every use needs a fresh signature by the Agent's TPM key. After every reboot only the PIN unlocks, and from then on a match at the login or lock screen does what the PIN does. A compromised Agent, fprintd or Howdy can still approve uses while the window is open ([ADR-0029](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0029-biometric-unlock-tpm-policy.md)).
2. **Keys sign, never leave.** The private key of a device-bound passkey never leaves the TPM. The private key of a portable passkey is stored only in the person's KeePassXC passkey database and is used only inside the KeePassXC Provider Bridge ([ADR-0035](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0035-portable-passkeys-in-a-separate-database.md)). The Secret Service stores tokens, never passkey private keys.
3. **Fail closed.** Unparseable policy denies everything except the PIN. A daemon whose AppArmor profile is not loaded in enforce mode refuses to start. No fallback silently weakens authentication.
4. **No `unsafe`**, except in one small, audited module each in the PAM module, the Agent Link (`plasma/eggkeep-plasma/src/bridge.rs`, which holds only the cxx-qt bridge declaration, [ADR-0028](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0028-plasma-agent-backend.md)) and the face helper (`crates/eggkeep-face-helper/src/camera.rs`, which holds only the one `ioctl` that asks a camera for its picture formats, so that the policy setting `face_requires_ir` can be enforced; [ADR-0023](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0023-pam-module-and-login-failure.md), amendment of 2026-12-04). The workspace denies `unsafe_code`; every other crate root, the TPM provider's included (it has no `unsafe` of its own), sets `#![forbid(unsafe_code)]`, and the roots of the Agent Link and of the face helper's library set `#![deny(unsafe_code)]`; no Rust file outside the allow-list may contain an `unsafe` block or function or name `unsafe_code` in any other way. A module may carry `#[allow(unsafe_code)]` only if it is listed in `scripts/ci/unsafe-allowlist.txt`, and adding it needs the maintainer's review. The `unsafe-policy` CI job enforces this.
5. **Licence boundaries.** Link only to LGPL or permissive code. Reach GPL components (KeePassXC, fprintd) across a process boundary only. All code here is LGPL-3.0-or-later ([ADR-0002](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0002-licence-lgpl-3-or-later.md)).
6. **Upstream first, without waiting.** Changes to upstream projects go upstream as contributions, not into forks or vendored patches. Work here does not wait for them: with each upstream request, fill the gap in our own code, within these invariants, and say what replaces that part once upstream has the change.
7. **One-way doors need an ADR:** licence, names, D-Bus names (`io.github.Eggkeep.*`), crate and package names, the reset model ([ADR-0003](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0003-destructive-reset.md)), repository topology.
8. **Public repository.** Never write secrets, tokens, personal data, or details of anyone's machines (hostnames, home paths, hardware, local endpoints, model names) into code, docs, issues, commit messages or PR descriptions.
9. **No secrets in the loop.** Never ask for, read, print or store a token or key. The lead works in GitHub through the Claude GitHub App, whose credential the session injects unseen ([ADR-0004](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0004-agent-roles.md#amendment-2026-11-03-the-lead-works-in-github-directly)); every other GitHub operation runs through `gh` on the maintainer's machine. Produce scripts, not requests for credentials.

## How to work

- **Spikes before code.** Milestone 0 answers the unverified assumptions in the [spikes](https://github.com/Eggkeep/eggkeep-architecture/blob/main/spikes/README.md). Do not write implementation that depends on an open spike; name the spike that blocks it.
- **Security properties first.** Every security behaviour is a plain-language property in `docs/security/` with a test whose name states it, e.g. `caller_without_peer_credentials_is_refused`. Write the property and the failing test before the code.
- **Small PRs, one container where possible.** Each PR states intent, affected containers, tests added, how to verify, and rollback.
- **Document every item, and name its C4 element.** See [Code documentation](#code-documentation).
- **Docs change with code.** A change inside a component updates its doc comments, and `docs/security/` or `policy-semantics.md` where they apply, in the same PR. A change to a container, component, interface or decision has a pull request in `Eggkeep/eggkeep-architecture` (the Arc42 notes, `workspace.dsl` or an ADR); it merges first, and the code PR bumps the `architecture` pin and links it. Flag drift when you see it.
- **Check versions before trusting an API.** tss-esapi, zbus, cxx-qt, libwebauthn and the PAM crates change between versions. Read `Cargo.lock`, then the docs for that version.
- **Automate.** Prefer Makefile targets and scripts that check their own prerequisites over sequences of manual commands. Scripts are idempotent and fail closed.
- **Dependencies** must pass `cargo-deny` (licences, advisories, sources). Do not add one to work around a missing feature without saying why.

## Gates

CI runs these on every pull request. After writing code, run `make fix` (rustfmt, then clippy's machine-applicable fixes) and fix what remains by hand. Then run `make gates`, which runs exactly the CI gates, before you squash, push or call a change done:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
bash scripts/ci/cargo-audit.sh   # every Cargo.lock in the repository
bash scripts/ci/unsafe-policy.sh
scripts/ci/fuzz.sh 60          # every cargo-fuzz target, 60 s each, pinned nightly
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
bash scripts/ci/test-c4-docs.sh && bash scripts/ci/c4-docs.sh   # C4 tags (ADR-0008)
bash scripts/ci/test-repo-hygiene.sh && bash scripts/ci/repo-hygiene.sh   # no tracked build output, no file over 1 MiB
bash scripts/ci/agent-links-no-tpm.sh   # the Agent links no TPM library (it reaches the TPM through the provider)
```

**Stage files by path.** `git add <path> ...`, never `git add -A` or `git add .`, and read `git status --short` and `git diff --cached --stat` before every commit. A new fuzz crate once went into `main` with its `target/` and `corpus/` (35 MiB of build output) because of `git add -A`; every new cargo-fuzz crate gets the `.gitignore` of the others (`target`, `corpus`, `artifacts`, `coverage`) when it is created. `repo-hygiene.sh` refuses tracked build output and files over 1 MiB (list one that belongs in `scripts/ci/large-files-allowed.txt`).

The `quality-gate` check passes only when every job in [`scripts/ci/quality-gates.txt`](scripts/ci/quality-gates.txt) passed: `fmt`, `clippy`, `test`, `cargo-deny`, `cargo-audit`, `unsafe-policy`, `fuzz` and `docs` (the `docs` job runs the documentation build and the C4 check). It then signs a Sigstore attestation for the commit ([ADR-0006](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0006-attested-quality-gates-and-releases.md)), and `make verify-gate SHA=<commit>` checks the attestation for a commit on `main`.

What blocks a merge is the ruleset of `main`, not this list: at the time of writing (2026-11-23) it requires `fmt`, `clippy`, `test`, `cargo-deny`, `cargo-audit`, `fuzz`, `dco` and `quality-gate`. `repo-hygiene` (no tracked build output, no file over 1 MiB), `agent-links-no-tpm`, `confinement` and the Plasma jobs also run on every pull request and report a failure, but they do not block a merge and the attestation does not cover them; `make gates` runs the first two. Adding a job to `quality-gates.txt` changes what the attestation claims, so that is the maintainer's decision, and so is a change to the ruleset.

CI also runs CodeQL (security), dependency review (new vulnerable or disallowed dependencies) and SonarQube Cloud (code quality and coverage). Treat their findings like a failing test: fix the cause, or explain in the pull request why it is a false positive.

**Fuzzing.** Every parser of untrusted or admin-supplied input has a cargo-fuzz target in its crate's `fuzz/` directory, seeded with inputs near the limits it checks, and the `fuzz` gate runs it. A crash the fuzzer finds also gets a unit test named after the property it breaks. Never weaken, skip or bypass a gate, a lint level or a test to get green; fix the cause or stop and report it.

**Report results honestly.** Mark every change *tested* or *untested*, with the toolchain version and the exact command. "Compiles" is not "tested". A test you did not run did not pass.

## Code documentation

Every item is documented, and the code names the C4 element it implements ([ADR-0008](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0008-code-documentation-mapped-to-c4.md)). Clippy and the `docs` gate enforce it.

| C4 level | Rust | Rule |
| :-- | :-- | :-- |
| 1 System context | — | `workspace.dsl` in `Eggkeep/eggkeep-architecture` and [Arc42 section 3](https://github.com/Eggkeep/eggkeep-architecture/blob/main/arc42/03-context-and-scope.md); never in code |
| 2 Container | crate | The crate root (`lib.rs`, `main.rs`) opens with `//!` docs: what the container does, then ``//! C4 container: `<id>` `` |
| 3 Component | module declared in the crate root | Its own file, opening with `//!` docs: responsibility, collaborators, then ``//! C4 component: `<id>` ``, a component of the crate's container |
| 4 Code | nested modules, structs, enums, traits, fields, variants, functions, methods, constants | `///` on every one, private ones included |

`<id>` is the identifier in `workspace.dsl`. A new top-level module needs its component in `workspace.dsl` first: add it in an `Eggkeep/eggkeep-architecture` pull request, then bump the `architecture` pin in the code pull request. The `docs` gate reads the model at the pin. Diagrams stay in `workspace.dsl`; do not draw C4 diagrams in doc comments.

What a doc comment says:

- **Types and fields:** what the value means and its valid range or states, in the terms of the architecture notes (for policy, the words of `policy-semantics.md`).
- **Functions:** what it does and what it refuses. Add `# Errors` when it returns `Result`, `# Panics` when it can panic, `# Safety` on an `unsafe fn`, and a `// SAFETY:` comment on every `unsafe` block.
- **Security-relevant code:** the property it upholds, by the name of its test in `docs/security/`.
- Not the obvious (`/// Returns the value.`), not the history of the change, no superlatives.

Test code is exempt: a test's name is its documentation.

The code level is published from `main` at <https://eggkeep.github.io/eggkeep/>: rustdoc with private items, and per crate target a dependency graph and a structure tree generated by `cargo-modules` ([ADR-0008, amendment 2026-11-05](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0008-code-documentation-mapped-to-c4.md)). Never draw a code diagram by hand or commit one. `make docs-site` builds the same site locally.

## Commits and pull requests

- `main` is protected: branch, open a pull request, squash merge. Never push to `main`.
- The pull request description has exactly the three sections of the [template](.github/pull_request_template.md), and it becomes the squash commit message:
  1. **Intent**: the goal and the behaviour achieved, not a list of functions or parameters changed.
  2. **Process mapping**: the containers, ADRs, architecture notes, security properties and brief the change implements or relies on, linked.
  3. **Acceptance criteria met**: every criterion from the brief as a checklist item with its proof (the test that states it, or the command and its result), then the tests, how to verify and the gates.
- Every commit is certified under the [DCO](https://developercertificate.org/) as [Certification under the DCO](#certification-under-the-dco) describes: a person signs off their own commits; an agent's commits carry an `Assisted-by:` trailer and no sign-off, and the maintainer certifies the pull request at merge. An agent never adds a sign-off for anyone.
- Commits on `main` are signed.
- Name the tool that produced a substantial part of a change with a trailer, one per tool:

  ```text
  Assisted-by: Claude Code (claude-opus-5-5)
  Assisted-by: GitHub Copilot
  Assisted-by: Claude Code with a local model
  ```

  Name a local model by family and size at most; never by host or endpoint (invariant 8).

## Documentation (`docs/` and `Eggkeep/eggkeep-architecture`)

- Architecture at C4 levels 1 to 3, the ADRs and the spikes live in [`Eggkeep/eggkeep-architecture`](https://github.com/Eggkeep/eggkeep-architecture), with its own checks and no Rust gates. `docs/` here keeps what tests and code quote: security properties, policy semantics, the backlog.
- Clone with `git clone --recurse-submodules`, or run `git submodule update --init`; the `docs` gate needs the model.
- Frontmatter on every note: `type`, `subject`, `artifact`, `status`, `owner`, `concepts`, `tags`, `sources`, `date`. Templates in [docs/templates/](docs/templates/) and in `Eggkeep/eggkeep-architecture`.
- Standard relative Markdown links, never `[[wikilinks]]`, so notes render on GitHub and in Obsidian.
- Diagrams in Mermaid; C4 in Structurizr DSL (`workspace.dsl` in `Eggkeep/eggkeep-architecture`).
- ADRs: Title, Status, Context, Decision, Consequences (what becomes easier and what becomes harder).
- No preamble, closing offers or unfalsifiable superlatives ("bulletproof", "fully secure").
- Write for a reader who is new to the subject; the next section says how.

## Write for a reader who is new to the subject

The maintainer's rule: a person with no earlier knowledge of the subject must be able to read a document and understand what is going on.

**Where it applies.** Every note in `docs/` and in `Eggkeep/eggkeep-architecture` (the Arc42 sections, the ADRs, the spikes), every README and every guide. It does not apply to implementation briefs, doc comments, commit messages or pull request descriptions, which have their own rules above.

**The reader to write for.** Someone who uses Linux and has programmed, but has never worked with passkeys, a TPM, PAM, D-Bus or the inside of KDE, and has not read any other page of the project. They arrive on this page from a link or a search and read it once, from the top.

1. **Start with what and why.** The first paragraph of a note says in everyday words what the note is about, which problem it deals with and what the reader knows after reading it. It comes before any table, diagram or identifier.
2. **Explain a term where it first appears in the note.** Give one clause or one sentence, and link the [glossary](https://github.com/Eggkeep/eggkeep-architecture/blob/main/arc42/12-glossary.md). Spell an abbreviation out the first time: "the Trusted Platform Module (TPM), a chip that keeps keys so that no software can copy them". Do this in every note, because the reader may start on any page.
3. **Say what an outside program or standard is, and what Eggkeep uses it for,** the first time the note names it: "fprintd, the Linux service that reads fingerprint sensors".
4. **Give every identifier its meaning in words.** Never write a bare `P-12`, `M2`, `UX3`, `L1`, `#139`, "spike 0120", "ADR-0020" or "option B" as if it explained itself. Say what it states, then give the identifier as the reference: "a malicious program running as the same user (actor M2 in the threat model)".
5. **Give the reason and an example.** For every rule and decision say why it exists and what goes wrong without it. Show each new idea once with a concrete case: a real site, a real command, a real prompt.
6. **Write full sentences.** Use a table for things the reader compares or looks up, and prose for reasoning. No fragments, no arrows (`→`) in place of verbs, and no brackets holding three references in a row.
7. **Introduce every diagram.** One sentence before it says what it shows and how to read it; one sentence after it says what to notice. A diagram never stands alone under a heading.
8. **Say what exists today.** Mark each part as built and tested, decided but not built, or still open. A newcomer cannot tell a design from a working program unless the text says so.
9. **Describe the present design first.** What an earlier design was, and why it changed, belongs in the ADR or in one short paragraph at the end of the section, not inside the description.
10. **Stay exact.** Plain does not mean vague. Keep the names, paths, commands and numbers, and put them after the explanation. Never drop a fact to make a text simpler; add the sentence that makes the fact understandable.
11. **A new term goes into the glossary** in the same pull request.

An example of the change this asks for.

Before:

> UV=1 only for a verification of this request or within a window of at most 60 s (ADR-0020).

After:

> A website can ask for *user verification*: proof that the person was checked just now, with a fingerprint, the face or the PIN, and is not merely sitting at the machine. Eggkeep answers "verified" (the UV flag of the CTAP protocol, the language a browser speaks to a security key) only when that check was made for this request, or at most 60 seconds before it. Without the limit a website would be told "verified" hours after the user last proved who they are ([ADR-0020](https://github.com/Eggkeep/eggkeep-architecture/blob/main/adr/0020-presence-and-verification.md)).

**Before you call a document done,** read it as that reader. For every term, identifier and name, ask: is it explained on this page, or one link away? If a paragraph can only be understood by someone who took part in the work that led to it, rewrite the paragraph.

## Communication

Lead with the answer or diagnosis. Put commands in code blocks with one line on what each touches. Say what you verified and what you assumed. Disagree when the evidence says so, including with the architecture and with the maintainer. Ask one sharp question when a request is ambiguous.
