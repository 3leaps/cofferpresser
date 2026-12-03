SHELL := /usr/bin/env bash
.NOTPARALLEL:

VERSION := $(shell tr -d '[:space:]' < VERSION)
COMMIT  := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev)
MSRV    = $(shell sed -n 's/^rust-version = "\(.*\)"$$/\1/p' drivers/rust-ed25519-dalek/Cargo.toml 2>/dev/null)

BIN_DIR := $(CURDIR)/bin
DRV_DIR := $(BIN_DIR)/drivers

.PHONY: all help version version-set build fmt fmt-check lint msrv-check
.PHONY: license-check license-check-test content-check check-workflows
.PHONY: test verify-controls hygiene-check check precommit prepush pr-final clean
.PHONY: surface-scan surface-scan-ci surface-scan-release
.PHONY: release-check release-prepare release-guard-tag-input release-github-preflight release-preflight
.PHONY: release-guard-tag-name release-guard-tag-version release-guard-signing-tag
.PHONY: release-guard-release-surfaces sync-changelog-links
.PHONY: release-prepare-tag-message release-tag release-push-tag
.PHONY: release-verify-tag release-verify-published-tag release-verify-remote-tag
.PHONY: release-export-pin release-validate-pin release-insert-anchors release-anchors-check
.PHONY: release-tooling-test release-tag-tests

all: check

help: ## List available targets with descriptions
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

version: ## Print current bare semver from VERSION
	@printf '%s\n' "$(VERSION)"

version-set: ## Set VERSION to specific semver (usage: make version-set VERSION=x.y.z)
	@printf '%s\n' "$(VERSION)" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' || { \
		echo "error: VERSION must be canonical X.Y.Z" >&2; exit 1; }
	@printf '%s\n' "$(VERSION)" > VERSION
	@echo "[ok] VERSION set to $(VERSION)"

build: ## Build Go coordinator and isolated Wave 1 Go/Rust/control subject drivers
	@mkdir -p "$(DRV_DIR)"
	CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/3leaps/cofferpresser/internal/buildinfo.Version=$(VERSION) -X github.com/3leaps/cofferpresser/internal/buildinfo.Commit=$(COMMIT)" -o "$(BIN_DIR)/cofferpresser" ./cmd/cofferpresser
	cd drivers/go-ed25519 && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.driverVersion=$(VERSION)" -o "$(DRV_DIR)/go-ed25519" .
	cd drivers/test-fault-driver && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.driverVersion=$(VERSION)" -o "$(DRV_DIR)/test-fault-driver" .
	cd drivers/rust-ed25519-dalek && cargo build --release --locked && cp target/release/rust-ed25519-dalek "$(DRV_DIR)/rust-ed25519-dalek"
	"$(BIN_DIR)/cofferpresser" write-build-ledger \
		--builder-authority "local-makefile-builder" \
		--driver-bin rust-ed25519-dalek="$(DRV_DIR)/rust-ed25519-dalek" \
		--driver-bin go-ed25519="$(DRV_DIR)/go-ed25519" \
		--out "$(BIN_DIR)/build-ledger.v0.json" >/dev/null

fmt: ## Format Go and Rust sources
	gofmt -w cmd internal drivers/go-ed25519 drivers/test-fault-driver
	cd drivers/rust-ed25519-dalek && cargo fmt

fmt-check: ## Non-mutating formatting check across Go and Rust sources
	@test -z "$$(gofmt -l cmd internal drivers/go-ed25519 drivers/test-fault-driver)" || (echo "error: gofmt needed:" >&2 && gofmt -l cmd internal drivers/go-ed25519 drivers/test-fault-driver >&2 && exit 1)
	cd drivers/rust-ed25519-dalek && cargo fmt --check

lint: ## Run Go vet, Rust clippy (-D warnings), dependency boundary, naming, and version-sync guards
	CGO_ENABLED=0 go vet ./...
	cd drivers/go-ed25519 && CGO_ENABLED=0 go vet ./...
	cd drivers/test-fault-driver && CGO_ENABLED=0 go vet ./...
	cd drivers/rust-ed25519-dalek && cargo clippy --all-targets --locked -- -D warnings
	bash scripts/check-dep-boundary.sh
	bash scripts/check-no-bare-coffer.sh
	bash scripts/check-version-sync.sh

msrv-check: ## Run Rust driver fmt, clippy (-D warnings), and tests at the pinned rust-version MSRV
	cd drivers/rust-ed25519-dalek && cargo +$(MSRV) fmt --check
	cd drivers/rust-ed25519-dalek && cargo +$(MSRV) clippy --all-targets --locked -- -D warnings
	cd drivers/rust-ed25519-dalek && cargo +$(MSRV) test --locked

license-check: ## Verify verbatim LICENSE-APACHE, LICENSE-MIT, and NOTICE
	@python3 -I -B ./scripts/license-check.py

license-check-test: ## Run negative controls for license-check
	@./scripts/license-check.test.sh

content-check: ## Refuse local paths, private keys, tokens, and commit markers in committed blobs
	@python3 -I -B ./scripts/content-check.py

check-workflows: ## Verify GitHub Actions workflows match sha256 pins and read-only invariants
	@python3 -I -B ./scripts/check-workflows.py check

test: ## Run Go unit tests, Go/Rust driver unit tests, and release-tag input guard tests
	CGO_ENABLED=0 go test -v ./...
	cd drivers/go-ed25519 && CGO_ENABLED=0 go test -v ./...
	cd drivers/rust-ed25519-dalek && cargo test --locked
	bash scripts/release-guard-tag-input.test.sh

verify-controls: build ## Execute all 7 discriminating negative control suites (CTRL-01..CTRL-07)
	bash scripts/verify-controls.sh

hygiene-check: ## Run decernor artifact scan, gitleaks, and public-surface path checks
	bash scripts/check-key-hygiene.sh

check: fmt-check lint license-check license-check-test content-check check-workflows release-guard-release-surfaces build test verify-controls hygiene-check ## Run full non-mutating quality, verification, and hygiene gate
	python3 scripts/check-schemas.py --require-cli
	@set -euo pipefail; \
	RUN_SHA="$$(tr -d '[:space:]' < runs/wave1-ed25519-v0.run-manifest-sha256)"; \
	"$(BIN_DIR)/cofferpresser" verify \
		--pack "$(CURDIR)/packs/ed25519-wave1-full" \
		--roster "$(CURDIR)/config/profiles/ed25519/wave1-roster.v0.json" \
		--run "$(CURDIR)/runs/wave1-ed25519-v0" \
		--run-manifest-sha256 "$$RUN_SHA" \
		--require-pass >/dev/null
	@set -euo pipefail; \
	LIVE_TMP="$$(mktemp -d)"; trap 'rm -rf "$$LIVE_TMP"' EXIT; \
	LIVE_JSON="$$("$(BIN_DIR)/cofferpresser" run \
		--run-id live-gate-check \
		--pack "$(CURDIR)/packs/ed25519-wave1-full" \
		--subject "rust-dalek-strict=$(DRV_DIR)/rust-ed25519-dalek:ed25519-rfc8032-strict" \
		--subject "go-ed25519-strict=$(DRV_DIR)/go-ed25519:ed25519-rfc8032-strict" \
		--migration-subject "go-stdlib=$(DRV_DIR)/go-ed25519:ed25519-go-stdlib" \
		--migration-subject "rust-dalek-default=$(DRV_DIR)/rust-ed25519-dalek:ed25519-dalek-default" \
		--migration-subject "go-zip215=$(DRV_DIR)/go-ed25519:ed25519-zip215" \
		--out "$$LIVE_TMP/run")"; \
	LIVE_SHA="$$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["run_manifest_sha256"])' "$$LIVE_JSON")"; \
	"$(BIN_DIR)/cofferpresser" verify \
		--pack "$(CURDIR)/packs/ed25519-wave1-full" \
		--roster "$(CURDIR)/config/profiles/ed25519/wave1-roster.v0.json" \
		--run "$$LIVE_TMP/run" \
		--run-manifest-sha256 "$$LIVE_SHA" \
		--require-pass >/dev/null; \
	"$(BIN_DIR)/cofferpresser" author-receipt \
		--pack "$(CURDIR)/packs/ed25519-wave1-full" \
		--driver-a "$(DRV_DIR)/rust-ed25519-dalek" \
		--driver-b "$(DRV_DIR)/go-ed25519" \
		--out "$$LIVE_TMP/receipt-full.json" >/dev/null; \
	"$(BIN_DIR)/cofferpresser" author-receipt \
		--pack "$(CURDIR)/packs/identity-evidence-v0-ed25519" \
		--driver-a "$(DRV_DIR)/rust-ed25519-dalek" \
		--driver-b "$(DRV_DIR)/go-ed25519" \
		--out "$$LIVE_TMP/receipt-curated.json" >/dev/null
	"$(BIN_DIR)/cofferpresser" validate --pack "$(CURDIR)/packs/identity-evidence-v0-ed25519" >/dev/null
	"$(BIN_DIR)/cofferpresser" validate --pack "$(CURDIR)/packs/ed25519-wave1-full" >/dev/null
	@echo "ALL GATES PASSED (make check)"

precommit: fmt-check lint license-check content-check check-workflows test ## Fast pre-commit gate
	@echo "[ok] precommit"

prepush: check surface-scan ## Pre-push gate (surface-scan skips when LIMENSAFE_CATALOG_PATH is unset)
	@echo "[ok] prepush"

pr-final: check ## Maintainer PR gate: check + required PR-scope public-surface scan (needs LIMENSAFE_CATALOG_PATH and COFFERPRESSER_SURFACE_PR_TEXT)
	@COFFERPRESSER_SURFACE_SCOPE=pr COFFERPRESSER_SURFACE_SCAN_REQUIRED=1 ./scripts/surface-scan.sh
	@echo "[ok] pr-final"

surface-scan: content-check ## Run two-tier public-surface hygiene checks (PR scope; skips without catalog)
	@COFFERPRESSER_SURFACE_SCOPE=pr ./scripts/surface-scan.sh

surface-scan-ci: ## Run PR-scope public-surface scan with built-in baseline only (CI; no catalog)
	@COFFERPRESSER_SURFACE_BASELINE_ONLY=1 COFFERPRESSER_SURFACE_SCOPE=pr ./scripts/surface-scan.sh

surface-scan-release: content-check ## Run release-mode public-surface hygiene checks (requires external limensafe catalog)
	@COFFERPRESSER_SURFACE_SCAN_REQUIRED=1 COFFERPRESSER_SURFACE_SCOPE=release ./scripts/surface-scan.sh

# -----------------------------------------------------------------------------
# Signed-tag release ceremony (source-only signed tags; see RELEASE_CHECKLIST.md)
# -----------------------------------------------------------------------------

release-check: ## Run release checklist validation
	@$(MAKE) check
	@echo "[ok] release-check"

release-prepare: ## Prepare for release (non-mutating checks)
	@$(MAKE) check
	@echo "[ok] release-prepare"

release-guard-tag-input: ## Guard: refuse generic RELEASE_TAG; require canonical COFFERPRESSER_RELEASE_TAG
	$(if $(filter-out undefined,$(origin RELEASE_TAG)),$(error generic RELEASE_TAG alias is forbidden (origin: $(origin RELEASE_TAG)); use COFFERPRESSER_RELEASE_TAG))
	@./scripts/release-guard-tag-input.sh

release-github-preflight: ## Verify remote GitHub Tag Publish Protection ruleset and immutable releases
	@./scripts/release-github-preflight.sh

release-preflight: release-guard-tag-input ## Pre-tag gate: clean synced main, changelog, pins, version sync, and release surface scan
	@./scripts/release-verify-committed-anchors.sh
	@$(MAKE) surface-scan-release
	@./scripts/release-preflight.sh

release-guard-tag-name: release-guard-tag-input ## Guard: COFFERPRESSER_RELEASE_TAG set and canonical vX.Y.Z
	@if [ -z "$(COFFERPRESSER_RELEASE_TAG)" ]; then \
		echo "error: COFFERPRESSER_RELEASE_TAG not set (example: COFFERPRESSER_RELEASE_TAG=v$(VERSION))." >&2; \
		exit 1; \
	fi
	@printf '%s\n' "$(COFFERPRESSER_RELEASE_TAG)" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' || { \
		echo "error: COFFERPRESSER_RELEASE_TAG must be canonical vX.Y.Z" >&2; exit 1; }
	@echo "[ok] release tag name $(COFFERPRESSER_RELEASE_TAG) is canonical"

release-guard-tag-version: release-guard-tag-input ## Guard: COFFERPRESSER_RELEASE_TAG canonical, matches VERSION and multi-module version sync
	@if [ -z "$(COFFERPRESSER_RELEASE_TAG)" ]; then \
		echo "error: COFFERPRESSER_RELEASE_TAG not set (example: COFFERPRESSER_RELEASE_TAG=v$(VERSION))." >&2; \
		exit 1; \
	fi
	@COFFERPRESSER_RELEASE_TAG="$(COFFERPRESSER_RELEASE_TAG)" ./scripts/release-guard-tag-version.sh
	@./scripts/check-version-sync.sh

release-guard-signing-tag: release-guard-tag-version ## Guard: COFFERPRESSER_RELEASE_TAG matches VERSION and synced artifacts
	@:

release-guard-release-surfaces: ## Verify CHANGELOG.md section and compare links match VERSION
	@./scripts/release-guard-release-surfaces.sh

sync-changelog-links: ## Sync CHANGELOG compare-link footers to VERSION
	@./scripts/sync-changelog-links.sh

release-prepare-tag-message: release-guard-tag-input ## Maintainer-only: prepare and review the external per-cut tag message
	@./scripts/release-tag-operator.sh prepare-message

release-tag: release-guard-tag-input ## Maintainer-only: create and verify a local signed version tag (no push)
	@./scripts/release-tag-operator.sh local-tag

release-push-tag: release-guard-tag-input ## Maintainer-only: publish and verify the signed version tag
	@./scripts/release-tag-operator.sh remote-push

release-verify-tag: release-guard-tag-input ## Verify the local tag using only the committed public pin
	@./scripts/release-verify-tag.sh

release-verify-published-tag: release-guard-tag-input release-guard-tag-name ## Verify the published tag object and signature against its committed pin
	@COFFERPRESSER_RELEASE_TAG="$(COFFERPRESSER_RELEASE_TAG)" ./scripts/release-verify-published-tag.sh

release-verify-remote-tag: release-guard-tag-input ## Compare local and remote tag objects and GitHub verification
	@./scripts/release-verify-remote-tag.sh

release-export-pin: ## Maintainer-only: export the approved public key when no pin exists
	@./scripts/release-export-pin.sh

release-validate-pin: ## Maintainer-only: read-only validation of the existing public pin
	@./scripts/release-validate-pin.sh

release-insert-anchors: release-validate-pin ## Maintainer-only: validate pin, then generate absent public anchors
	@./scripts/release-insert-anchors.sh

release-anchors-check: ## Check the committed public key against both fingerprint anchors (needs gpg, COFFERPRESSER_DECERNOR_BIN)
	@./scripts/release-verify-committed-anchors.sh
	@./scripts/validate-release-anchors.sh

release-tooling-test: ## Run all release and surface-hygiene tooling test suites
	@./scripts/release-tooling-test.sh

release-tag-tests: release-tooling-test ## Signed-tag tooling tests (throwaway keys only; needs gpg, git, python3, jq, make, decernor)
	@echo "[ok] release-tag-tests"

clean: ## Remove reproducible build artifacts
	rm -rf bin/ dist/ coverage.* drivers/rust-ed25519-dalek/target/
