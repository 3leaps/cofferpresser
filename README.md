# Cofferpresser

Cryptographic qualification, differential conformance, and fault-containment harness across signing, hashing/digests, key encodings, key custody, and gated AEAD/KDF/envelope suites.

**Status: experimental (pre-0.1.0 / unreleased).** Implements Wave 1 `Ed25519` qualification: deterministic pack generation from pinned public-only `RFC 8032 §7.1`, `Project Wycheproof`, and `ZIP-215` corpora, dual-encoder RFC 8785 JCS transcript canonicalization (`3leaps/canonprims` + independent Python stdlib JCS), isolated out-of-process Rust (`ed25519-dalek` strict + default `VerifyingKey::verify` modes) and pure-Go (`crypto/ed25519` + `filippo.io/edwards25519` strict, stdlib, and `ed25519consensus` ZIP-215 modes) drivers, dual-oracle authoring receipts with explicit trusted-builder assertions, and offline evidence verification across all four outcome axes. `P-256` (`ES256`), OS/hardware key-custody suites, and gated AEAD/KDF/envelope suites are planned for later waves. Releases are source-only signed tags; no prebuilt binaries are published.

## Quick Start

```sh
make check
./bin/cofferpresser verify --pack packs/ed25519-wave1-full --roster config/profiles/ed25519/wave1-roster.v0.json --run runs/wave1-ed25519-v0 --run-manifest-sha256 "$(cat runs/wave1-ed25519-v0.run-manifest-sha256)" --require-pass
./bin/cofferpresser summarize --pack packs/ed25519-wave1-full --roster config/profiles/ed25519/wave1-roster.v0.json --run runs/wave1-ed25519-v0 --run-manifest-sha256 "$(cat runs/wave1-ed25519-v0.run-manifest-sha256)" --format markdown
```

## Scope

Although *"coffer"* evokes a strongbox, `cofferpresser` is not restricted to storage or key custody: it exercises active cryptographic computation and conformance vectors across **digital signing and verification, canonical transcript hashing and digests, public-key decoding, OS and hardware key custody, and (when admitted) AEAD, KDF, and envelope suites**.

`cofferpresser` qualifies cryptographic engines and verification seams (including [`3leaps/sysprims`](https://github.com/3leaps/sysprims) transcript/digest/verifier-dispatch contracts and [`3leaps/crucible`](https://github.com/3leaps/crucible) cryptographic profiles) inside isolated out-of-process drivers, authors dual-lineage conformance vector receipts, and verifies retained qualification runs offline. No production library, CLI, or service imports `cofferpresser`.

Qualification reports preserve four distinct axes and never collapse them into a single composite score:

- **Correctness:** verdict parity against the selected profile specification (`pass`, `fail`, `unsupported`, `inconclusive`).
- **Containment:** bounded structured refusal versus process crash, hang, timeout, or memory-budget termination under malformed or hostile inputs.
- **Migration divergence:** structured behavioral differences across specification variants and library defaults (for example strict RFC 8032 Ed25519 versus ZIP-215 verification semantics), recorded without treating any single library as the specification oracle.
- **Telemetry:** signing, verification, hashing, and decoding latency, throughput, and peak memory observations bound to recorded binary, toolchain, acceleration, and host facts.

## Evidence & Trust Boundaries

- **Manifest byte pinning vs. origin authentication:** Supplying `--run-manifest-sha256` to `verify` or `summarize` pins the expected `run-manifest.json` bytes (`verification_level: "pinned-pack-and-run"`, `run_manifest_pinned: true`). Because a SHA-256 comparison identifies expected bytes without establishing producer identity, `run_origin_authenticated` remains `false` in Wave 1 until an independently verified cryptographic producer binding is evaluated.
- **Build-ledger linkage (`trusted-builder-assertion`):** `write-build-ledger` hashes each driver executable and its pinned dependency lockfile separately, recording `build_linkage_trust: "trusted-builder-assertion"` under the declared `builder_authority` (for example `local-makefile-builder` or an audited CI build workflow). `author-receipt` checks that both oracle binaries match the build ledger and pinned lineage lockfiles, and preserves that trust-boundary notice verbatim rather than claiming independent reproducible-build verification.

## Key-Material Hygiene

Committed packs and retained qualification runs hold **public material only** (public keys, canonical transcripts, digests, signatures, and published specification test vectors), paired with [`3leaps/synthcorpus`](https://github.com/3leaps/synthcorpus) synthetic fixture conventions and [`3leaps/decernor`](https://github.com/3leaps/decernor) artifact hygiene checks. Private keys are never committed; any live signing or throughput benchmark keys are ephemeral and generated strictly in external non-repository scratch directories.

## Contributing

Read [AGENTS.md](AGENTS.md) alongside the canonical [3leaps Crucible role catalog](https://github.com/3leaps/crucible/tree/daa9106d085caa3365dfb5e8e32578f5256e47b7/config/agentic/roles), [fierce-collaboration review standard](https://github.com/3leaps/crucible/blob/daa9106d085caa3365dfb5e8e32578f5256e47b7/docs/standards/fierce-collaboration-review.md), and [3 Leaps OSS Policies](https://github.com/3leaps/oss-policies).

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for project name and trademark notices.
