# Changelog

All notable changes to `cofferpresser` are documented in this file.

## [Unreleased]

### Added

- Source-only OpenPGP signed-tag release ceremony (`COFFERPRESSER_RELEASE_TAG` preflight, external tag-message preparation, isolated-keyring local signing and verification, remote push and GitHub verification, committed public signing pin and Decernor `openpgp-fingerprint-v1` anchors, and throwaway-key release-tooling test suites).
- Verbatim `LICENSE-APACHE` / `LICENSE-MIT` and `NOTICE` guard (`license-check`), committed-blob path/key/token/marker scanner (`content-check`), two-tier `limensafe` public-surface scan (`surface-scan`, `surface-scan-ci`, `surface-scan-release`, `prepush`, `pr-final`), and Keep-a-Changelog ASCII/compare-link guard (`release-guard-release-surfaces`, `sync-changelog-links`).
- Read-only SHA-pinned GitHub Actions workflows (`ci.yml` on `linux/amd64`, `darwin/arm64`, and `linux/arm64`; `surface-scan.yml` on pull requests; and `tag-verify.yml` on `v*` tags) enforced by `check-workflows.py` and `config/release/workflows.sha256`.

## [0.1.0] - 2026-11-30

### Added

- Go coordinator CLI (`cofferpresser`) implementing `version`, `generate`, `validate`, `write-build-ledger`, `author-receipt`, `run`, `verify`, and `summarize`.
- Versioned out-of-process NDJSON subject driver protocol (`cofferpresser-driver/v0`) with 256 KiB frame caps, strict environment allowlists, Unix process-group supervision, and pre/post executable SHA-256 parity checks.
- Wave 1 `Ed25519` qualification drivers in isolated module/crate builds:
  - `drivers/rust-ed25519-dalek` (`ed25519-rfc8032-strict` with explicit canonical `A`/`R` byte checks and `ed25519-dalek-default` `VerifyingKey::verify` compressed `[S]B - [k]A == R` mode, `legacy_compatibility` disabled, `#![forbid(unsafe_code)]`).
  - `drivers/go-ed25519` (`ed25519-rfc8032-strict`, `ed25519-go-stdlib`, and `ed25519-zip215` cofactored ZIP-215 modes with module-accurate engine version reporting).
  - `drivers/test-fault-driver` for deterministic containment and negative-control injection.
- Pinned public-only upstream `Ed25519` corpora (`RFC 8032 section 7.1` public KATs, `Project Wycheproof` `ed25519_test.json`, and `ZIP-215` boundary vectors) with zero committed seeds or private scalars.
- Dual-encoder RFC 8785 JCS verification (`3leaps/canonprims` `v0.1.5` + independent Python 3 stdlib JCS encoder), staged `Ed25519` purpose/profile descriptors, caller-pinned Wave 1 subject roster, curated (`39`-vector) and full (`261`-vector) packs with dual-oracle authoring receipts (`trusted-builder-assertion` linkage boundary), and retained 5-mode Wave 1 qualification run with offline JSON and 4-axis Markdown reporting (`run_manifest_pinned` distinct from `run_origin_authenticated`).
- Source-only explicit release-tag input guard (`COFFERPRESSER_RELEASE_TAG`, refusing generic `RELEASE_TAG` and pre-release `0.0.0`), version-sync guard, dependency boundary guard, no-bare-`coffer` guard, and `decernor` / `gitleaks` hygiene gates.

[Unreleased]: https://github.com/3leaps/cofferpresser/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/3leaps/cofferpresser/releases/tag/v0.1.0
