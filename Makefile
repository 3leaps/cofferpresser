SHELL := /usr/bin/env bash

VERSION := $(shell tr -d '[:space:]' < VERSION)
COMMIT  := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev)

BIN_DIR := $(CURDIR)/bin
DRV_DIR := $(BIN_DIR)/drivers

.PHONY: help version build fmt fmt-check lint test verify-controls hygiene-check check clean

help: ## List available targets with descriptions
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-18s\033[0m %s\n", $$1, $$2}'

version: ## Print current bare semver from VERSION
	@printf '%s\n' "$(VERSION)"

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

lint: ## Run Go vet, Rust clippy (-D warnings), dependency boundary, and naming guardrails
	CGO_ENABLED=0 go vet ./...
	cd drivers/go-ed25519 && CGO_ENABLED=0 go vet ./...
	cd drivers/test-fault-driver && CGO_ENABLED=0 go vet ./...
	cd drivers/rust-ed25519-dalek && cargo clippy --all-targets --locked -- -D warnings
	bash scripts/check-dep-boundary.sh
	bash scripts/check-no-bare-coffer.sh
	bash scripts/check-version-sync.sh

test: ## Run Go unit tests, Go/Rust driver unit tests, and release-tag guard script tests
	CGO_ENABLED=0 go test -v ./...
	cd drivers/go-ed25519 && CGO_ENABLED=0 go test -v ./...
	cd drivers/rust-ed25519-dalek && cargo test --locked
	bash scripts/release-guard-tag-input.test.sh

verify-controls: build ## Execute all 7 discriminating negative control suites (CTRL-01..CTRL-07)
	bash scripts/verify-controls.sh

hygiene-check: ## Run decernor artifact scan, gitleaks, and public-surface path checks
	bash scripts/check-key-hygiene.sh

check: fmt-check lint build test verify-controls hygiene-check ## Run full non-mutating quality, verification, and hygiene gate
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

clean: ## Remove reproducible build artifacts
	rm -rf bin/ dist/ coverage.* drivers/rust-ed25519-dalek/target/
