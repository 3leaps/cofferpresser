# Release Checklist (Source-Only Signed Tags)

`cofferpresser` publishes source-only annotated OpenPGP-signed tags (`vX.Y.Z`). No prebuilt binaries or archives are published.

## Preconditions

1. Set explicit `COFFERPRESSER_RELEASE_TAG=vX.Y.Z` (never set generic `RELEASE_TAG`; scripts refuse `RELEASE_TAG` even when empty and never derive a tag from `VERSION`).
2. Verify tag matches `VERSION`:
   ```sh
   COFFERPRESSER_RELEASE_TAG=v0.1.0 bash scripts/release-guard-tag-version.sh
   ```
3. Run the full non-mutating verification, negative-control, and key-hygiene gate:
   ```sh
   make check
   ```
4. Confirm `CHANGELOG.md`, `README.md`, and `.fulmen/app.yaml` match `VERSION`.
5. Maintainer (`@3leapsdave`) creates and verifies the signed annotated tag under active `Tag Publish Protection`.
