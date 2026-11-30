# Cofferpresser contributor instructions

## Read first

1. Retrieve and read the assigned role from the canonical
   [3leaps Crucible role catalog](https://github.com/3leaps/crucible/tree/daa9106d085caa3365dfb5e8e32578f5256e47b7/config/agentic/roles)
   (`v0.2.15`). Implementation uses
   [devlead](https://github.com/3leaps/crucible/blob/daa9106d085caa3365dfb5e8e32578f5256e47b7/config/agentic/roles/devlead.yaml);
   independent code and architecture review uses
   [devrev](https://github.com/3leaps/crucible/blob/daa9106d085caa3365dfb5e8e32578f5256e47b7/config/agentic/roles/devrev.yaml)
   and cryptographic/security review uses
   [secrev](https://github.com/3leaps/crucible/blob/daa9106d085caa3365dfb5e8e32578f5256e47b7/config/agentic/roles/secrev.yaml).
   Read the role contents explicitly; links alone do not load instructions.
   Record the role version and revision used. Do not vendor role copies into this
   repository.
2. Read local guidance if present.
3. Read [README.md](README.md) and [SECURITY.md](SECURITY.md).

At task start, identify the assigned role, version, and instruction sources
loaded. Implement the requested scope. The author does not become an independent
reviewer by switching role labels. Relied-upon reviews follow the canonical
[fierce-collaboration review standard](https://github.com/3leaps/crucible/blob/daa9106d085caa3365dfb5e8e32578f5256e47b7/docs/standards/fierce-collaboration-review.md).

## Repository conventions

- Coordinator language: Go; module `github.com/3leaps/cofferpresser`;
  binary/config name `cofferpresser`; environment prefix `COFFERPRESSER_`.
- **Package and crate naming rule:** export only `cofferpresser` as the Go
  module/binary or Rust workspace root — **never** export or publish a bare Go
  package or Rust crate named `coffer`.
- **Scope framing:** open public documentation with literal cryptographic
  qualification framing covering signing, verification, canonical transcript
  hashing/digests, key representations, OS/hardware key custody, and gated
  AEAD/KDF/envelope suites so the strongbox metaphor is never misread as
  storage-only.
- **Non-production boundary:** `cofferpresser` is a qualification harness
  (`class: presser` in [.fulmen/repo.yaml](.fulmen/repo.yaml)); no production
  library, CLI, or service imports it.
- Keep public documentation evergreen: describe behavior, supported
  configurations, design constraints, and usage. Keep task plans, team
  assignments, priorities, and operational coordination outside the repository.

## Architecture, oracle independence, and key hygiene

- Keep pack generation/loading, subject runner, containment supervisor, subject
  drivers, oracle, and offline verifier separate. The coordinator/oracle
  dependency graph must never import a subject under test, and independent
  oracles must have disjoint native cryptographic engine ancestry (two wrappers
  over the same native C/ASM/Rust backend count as one lineage).
- Derive expected canonical transcripts and cryptographic dispositions from
  pinned profile specifications (`3leaps/crucible`), independent dual-lineage
  encoders/engines, and attributed upstream standards corpora — never by
  snapshotting a single engine's output as truth. Variant differences across
  profiles or library defaults belong in `migration_divergence`, never silently
  collapsed into pass/fail scores.
- Every subject driver runs out-of-process with bounded framing, wall-clock
  timeouts, scrubbed environments, and explicit recording of abnormal
  termination (`SIGSEGV`, `SIGABRT`, `SIGKILL`, timeout) separately from
  cryptographic refusals (`proof-invalid`, `key-malformed`,
  `unsupported-suite`).
- **Sensitive Local Data & Key Hygiene Policy:** This repository conforms to the
  [3 Leaps Open Source — Sensitive Local Data Policy](https://github.com/3leaps/oss-policies/blob/main/SENSITIVE-LOCAL-DATA.md).
  Proprietary material, private keys, and confidential context stay outside the
  repository working tree entirely (`.gitignore` is a convenience filter, not a
  security boundary). Committed packs and retained evidence contain public
  material only, paired with [`3leaps/synthcorpus`](https://github.com/3leaps/synthcorpus)
  synthetic fixture conventions and [`3leaps/decernor`](https://github.com/3leaps/decernor)
  (`decernor scan --profile artifact`) checks. Ephemeral signing or benchmark
  keys must be created only in isolated scratch directories outside any git
  working tree.

## Public contributions

Use concise, factual commit and PR descriptions with relevant validation. Keep
private identifiers, local paths, team/bot names, non-public repository
references, and coordination narratives off public surfaces. Follow the
authorized branch/PR workflow; merge, tag, and release actions require
maintainer direction.

Every commit, tag, and PR body ends with these three lines, using the actual
model and bare role slug:

```text
Role: <assigned bare role>
Co-authored-by: <actual model> <noreply@3leaps.net>
Committer-of-Record: @3leapsdave
```
