package strictjson

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseExactObjectRejectsTrailingDelimitersDuplicatesAndNulls(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"trailing-close-brace", `{"a":1}}`},
		{"trailing-close-bracket", `{"a":1}]`},
		{"trailing-close-brace-and-garbage", `{"a":1}}trailing`},
		{"trailing-second-object", `{"a":1}{"b":2}`},
		{"duplicate-key", `{"a":1,"a":2}`},
		{"null-scalar", `{"a":null}`},
		{"null-in-array", `{"a":["ok",null]}`},
		{"null-in-nested-object", `{"a":{"k":null}}`},
	}
	for _, tc := range badInputs {
		if _, err := ParseExactObject([]byte(tc.raw)); err == nil {
			t.Fatalf("expected %s (%s) to be rejected, but it succeeded", tc.name, tc.raw)
		}
	}
}

func TestDecodePackManifestSupportsFullUint64SeedAndRejectsCaseFoldedAliases(t *testing.T) {
	sha := "sha256:" + strings.Repeat("a", 64)
	for _, seed := range []uint64{0, math.MaxInt64, uint64(math.MaxInt64) + 1, math.MaxUint64} {
		doc := `{"schema":"cofferpresser/pack-manifest/v0","pack_id":"p1","pack_tier":"curated-candidate","suite":"ed25519","seed":` + strconv.FormatUint(seed, 10) + `,"status":"experimental","payload_fixture_scope":"transcript-interoperability-only","purpose_profile_id":"prof","purpose_profile_sha256":"` + sha + `","resolved_revisions":{"r1":"` + sha + `"},"upstream_provenance_sha256":"` + sha + `","vectors_file":"vectors.ndjson","vectors_sha256":"` + sha + `","case_count":1,"class_counts":{"POS":1},"pack_sha256":"` + sha + `"}`
		pm, err := DecodePackManifest([]byte(doc))
		if err != nil {
			t.Fatalf("expected uint64 seed %d to succeed, got: %v", seed, err)
		}
		if pm.Seed != seed {
			t.Fatalf("seed roundtrip mismatch: got %d, want %d", pm.Seed, seed)
		}
	}

	// Case-folded extra alias "SUITE" alongside "suite" MUST be rejected.
	aliasDoc := `{"schema":"cofferpresser/pack-manifest/v0","pack_id":"p1","pack_tier":"curated-candidate","suite":"ed25519","SUITE":"ed25519","seed":1,"status":"experimental","payload_fixture_scope":"transcript-interoperability-only","purpose_profile_id":"prof","purpose_profile_sha256":"` + sha + `","resolved_revisions":{"r1":"` + sha + `"},"upstream_provenance_sha256":"` + sha + `","vectors_file":"vectors.ndjson","vectors_sha256":"` + sha + `","case_count":1,"class_counts":{"POS":1},"pack_sha256":"` + sha + `"}`
	if _, err := DecodePackManifest([]byte(aliasDoc)); err == nil {
		t.Fatal("expected case-folded SUITE alias to be rejected")
	}
}

func TestParseExactObjectEnforcesNestingAndSizeBudgets(t *testing.T) {
	// 1. Deep object nesting (> MaxNestingDepth) rejected before DOM completion.
	deepObj := strings.Repeat(`{"k":`, MaxNestingDepth+2) + "1" + strings.Repeat("}", MaxNestingDepth+2)
	if _, err := ParseExactObject([]byte(deepObj)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected deep object nesting rejection, got: %v", err)
	}

	// 2. Deep array nesting inside root object (> MaxNestingDepth) rejected.
	deepArr := `{"arr":` + strings.Repeat("[", MaxNestingDepth+2) + "1" + strings.Repeat("]", MaxNestingDepth+2) + `}`
	if _, err := ParseExactObject([]byte(deepArr)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected deep array nesting rejection, got: %v", err)
	}

	// 3. Mixed object/array nesting (> MaxNestingDepth) rejected.
	mixed := strings.Repeat(`{"a":[`, (MaxNestingDepth/2)+2) + "1" + strings.Repeat(`]}`, (MaxNestingDepth/2)+2)
	if _, err := ParseExactObject([]byte(mixed)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected mixed nesting rejection, got: %v", err)
	}

	// 4. Document exceeding MaxDocumentBytes rejected immediately.
	oversize := `{"pad":"` + strings.Repeat("x", MaxDocumentBytes) + `"}`
	if _, err := ParseExactObject([]byte(oversize)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversize document rejection, got: %v", err)
	}

	// 5. ReadBoundedFile rejects oversized file on disk AND rejects invalid/MaxInt64 ceilings without overflow.
	tmp, err := os.MkdirTemp("", "strictjson-bounded-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	fpath := filepath.Join(tmp, "big.json")
	if err := os.WriteFile(fpath, []byte(strings.Repeat("x", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedFile(fpath, 512); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected ReadBoundedFile to reject oversized file, got: %v", err)
	}
	if _, err := ReadBoundedFile(fpath, math.MaxInt64); err == nil || !strings.Contains(err.Error(), "invalid file read ceiling") {
		t.Fatalf("expected ReadBoundedFile to reject MaxInt64 ceiling without overflow, got: %v", err)
	}
}

func TestDecodeBuildLedgerEnforcesTrustedBuilderAssertionContract(t *testing.T) {
	sha := "sha256:" + strings.Repeat("b", 64)
	valid := `{"schema":"cofferpresser/build-ledger/v0","build_linkage_trust":"trusted-builder-assertion","builder_authority":"local-makefile-builder","trust_boundary_notice":"trusted builder assertion","lineage_manifest_sha256":"` + sha + `","binaries":{"go-ed25519":{"driver_id":"go-ed25519","source_dir":"drivers/go-ed25519","binary_sha256":"` + sha + `","lockfile_path":"drivers/go-ed25519/go.sum","lockfile_sha256":"` + sha + `"}}}`
	bl, err := DecodeBuildLedger([]byte(valid))
	if err != nil {
		t.Fatalf("expected valid build ledger to decode, got: %v", err)
	}
	if bl.BuildLinkageTrust != "trusted-builder-assertion" || bl.BuilderAuthority != "local-makefile-builder" {
		t.Fatalf("unexpected build ledger metadata: %+v", bl)
	}

	overclaim := strings.Replace(valid, `"trusted-builder-assertion"`, `"reproducible-verified"`, 1)
	if _, err := DecodeBuildLedger([]byte(overclaim)); err == nil {
		t.Fatal("expected unsupported build_linkage_trust to be rejected")
	}
}
