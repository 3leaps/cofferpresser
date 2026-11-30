# Changelog

All notable changes to `cofferpresser` are documented in this file.

## [0.1.0] - Unreleased

### Added

- Go coordinator CLI (`cofferpresser`) implementing `version`, `generate`, `validate`, `write-build-ledger`, `author-receipt`, `run`, `verify`, and `summarize` (`C1`–`C8`, `R1`–`R5`).
- Versioned out-of-process NDJSON subject driver protocol (`cofferpresser-driver/v0`) with 256 KiB frame caps, strict environment allowlists, Unix process-group supervision, and pre/post executable SHA-256 parity checks (`R4`).
- Wave 1 `Ed25519` qualification drivers in isolated module/crate builds:
  - `drivers/rust-ed25519-dalek` (`ed25519-rfc8032-strict` with explicit canonical `A`/`R` byte checks and `ed25519-dalek-default` `VerifyingKey::verify` compressed `[S]B - [k]A == R` mode, `legacy_compatibility` disabled, `#![forbid(unsafe_code)]`).
  - `drivers/go-ed25519` (`ed25519-rfc8032-strict`, `ed25519-go-stdlib`, and `ed25519-zip215` cofactored ZIP-215 modes).
  - `drivers/test-fault-driver` for deterministic containment and negative-control injection (`CTRL-01`..`CTRL-07`).
- Pinned public-only upstream `Ed25519` corpora (`RFC 8032 §7.1` public KATs, `Project Wycheproof` `ed25519_test.json`, and `ZIP-215` boundary vectors) with zero committed seeds or private scalars.
- Dual-encoder RFC 8785 JCS verification (`3leaps/canonprims` `v0.1.5` + independent Python 3 stdlib JCS encoder), staged `Ed25519` purpose/profile descriptors, caller-pinned Wave 1 subject roster, curated (`36`-vector) and full (`258`-vector) packs with `EPR-0005` authoring receipts, and retained 5-mode Wave 1 qualification run.
- Source-only explicit release-tag input guard (`COFFERPRESSER_RELEASE_TAG`, refusing generic `RELEASE_TAG`), dependency boundary guard, no-bare-`coffer` guard, and `decernor scan --profile artifact` hygiene gate.
