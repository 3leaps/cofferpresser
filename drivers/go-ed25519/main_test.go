package main

import (
	"encoding/hex"
	"fmt"
	"testing"
)

const (
	rfcTest1PK  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfcTest1Sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	identityHex = "0100000000000000000000000000000000000000000000000000000000000000"
	offCurveHex = "0200000000000000000000000000000000000000000000000000000000000000"
)

func TestEvaluateCaseStrictAndMigrationModes(t *testing.T) {
	// 1. Valid RFC 8032 Test 1 accepted across all 3 modes
	for _, m := range []string{modeStrict, modeStdlib, modeZIP215} {
		resp := evaluateCase(m, caseRequest{
			Seq:                 1,
			CaseID:              "rfc-test-1",
			CaseLayer:           "L1",
			Operation:           "verify-detached",
			ProofSuiteID:        acceptedSuite,
			KeyRepresentationID: acceptedKeyRep,
			PublicKeyHex:        rfcTest1PK,
			TranscriptHex:       "",
			SignatureHex:        rfcTest1Sig,
		})
		if resp.Disposition != "accepted" {
			t.Fatalf("mode %s rejected valid RFC 8032 KAT: %+v", m, resp)
		}
	}

	// 2. Small-order A=I, R=I, S=0 rejected by strict (key-malformed), accepted by stdlib & zip215
	zeroScalar := "0000000000000000000000000000000000000000000000000000000000000000"
	reqSmallA := caseRequest{
		Seq:                 2,
		CaseID:              "small-a",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		ProofSuiteID:        acceptedSuite,
		KeyRepresentationID: acceptedKeyRep,
		PublicKeyHex:        identityHex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        identityHex + zeroScalar,
	}
	if r := evaluateCase(modeStrict, reqSmallA); r.Disposition != "rejected" || r.RefusalCode != "key-malformed" {
		t.Fatalf("strict failed to reject small-order A with key-malformed: %+v", r)
	}
	if r := evaluateCase(modeStdlib, reqSmallA); r.Disposition != "accepted" {
		t.Fatalf("stdlib expected to accept A=I,R=I,S=0: %+v", r)
	}
	if r := evaluateCase(modeZIP215, reqSmallA); r.Disposition != "accepted" {
		t.Fatalf("zip215 expected to accept A=I,R=I,S=0: %+v", r)
	}

	// 3. decode-public-key rejects off-curve y=2 across all 3 modes (including ZIP-215)
	for _, m := range []string{modeStrict, modeStdlib, modeZIP215} {
		r := evaluateCase(m, caseRequest{
			Seq:                 3,
			CaseID:              "decode-off-curve",
			CaseLayer:           "L1",
			Operation:           "decode-public-key",
			KeyRepresentationID: acceptedKeyRep,
			PublicKeyHex:        offCurveHex,
		})
		if r.Disposition != "rejected" || r.RefusalCode != "key-malformed" {
			t.Fatalf("mode %s failed to reject off-curve decode-public-key: %+v", m, r)
		}
	}

	// 4. L2 envelope omitting signed public_key_digest is rejected even when sideband digest matches
	pkBytes, _ := hex.DecodeString(rfcTest1PK)
	validDig := computePublicKeyDigest(acceptedKeyRep, pkBytes)
	envNoDig := fmt.Sprintf(`{"domain":"3leaps.identity-evidence.evaluator.v0","key_representation_id":%q,"payload":{"fixture_only":true},"proof_suite_id":%q}`, acceptedKeyRep, acceptedSuite)
	rL2 := evaluateCase(modeStrict, caseRequest{
		Seq:                 4,
		CaseID:              "l2-missing-signed-digest",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		ProofSuiteID:        acceptedSuite,
		KeyRepresentationID: acceptedKeyRep,
		ExpectedDomain:      "3leaps.identity-evidence.evaluator.v0",
		PublicKeyHex:        rfcTest1PK,
		PublicKeyDigest:     validDig,
		TranscriptHex:       hex.EncodeToString([]byte(envNoDig)),
		SignatureHex:        rfcTest1Sig,
	})
	if rL2.Disposition != "rejected" || rL2.RefusalCode != "public-key-digest-mismatch" {
		t.Fatalf("expected public-key-digest-mismatch on missing signed digest, got: %+v", rL2)
	}

	// 5. engineForMode reports module versions accurately per mode (e.g. v0.2.0 for ed25519consensus).
	zipEng := engineForMode(modeZIP215)
	if zipEng.LibraryName != "github.com/hdevalence/ed25519consensus" || zipEng.LibraryVersion != "v0.2.0" {
		t.Fatalf("unexpected go-zip215 engine identity: %+v", zipEng)
	}
	stdEng := engineForMode(modeStdlib)
	if stdEng.LibraryName != "crypto/ed25519" || stdEng.LibraryVersion != stdEng.Toolchain {
		t.Fatalf("unexpected go-stdlib engine identity: %+v", stdEng)
	}
	strictEng := engineForMode(modeStrict)
	if strictEng.LibraryName != "crypto/ed25519+filippo.io/edwards25519" || strictEng.CurveBackend != "filippo.io/edwards25519/v1.1.0" {
		t.Fatalf("unexpected strict engine identity: %+v", strictEng)
	}

	// 6. 0000...0080 (y = 0, sign = 1) is canonical order-4 torsion, rejected via small-order check rather than -0.
	order4Bytes, _ := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000000080")
	if ok, reason := isCanonicalNonSmallOrderPoint(order4Bytes); ok || reason != "small-order point ([8]P == identity)" {
		t.Fatalf("expected order-4 torsion rejection reason, got ok=%v reason=%q", ok, reason)
	}

	// 7. True RFC 8032 §5.1.3 -0 encodings (y = 1, sign = 1 and y = p - 1, sign = 1) and non-small-order y = 3 + p < 2^255
	// are rejected by strict decode-public-key, while accepted by SetBytes-based migration modes.
	for _, nonCanonHex := range []string{
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		rs := evaluateCase(modeStrict, caseRequest{
			Seq:                 10,
			CaseID:              "decode-noncanon",
			CaseLayer:           "L1",
			Operation:           "decode-public-key",
			KeyRepresentationID: acceptedKeyRep,
			PublicKeyHex:        nonCanonHex,
		})
		if rs.Disposition != "rejected" || rs.RefusalCode != "key-malformed" {
			t.Fatalf("strict failed to reject %s: %+v", nonCanonHex, rs)
		}
		for _, mig := range []string{modeStdlib, modeZIP215} {
			rm := evaluateCase(mig, caseRequest{
				Seq:                 11,
				CaseID:              "decode-noncanon-mig",
				CaseLayer:           "L1",
				Operation:           "decode-public-key",
				KeyRepresentationID: acceptedKeyRep,
				PublicKeyHex:        nonCanonHex,
			})
			if rm.Disposition != "accepted" {
				t.Fatalf("migration mode %s unexpectedly rejected %s: %+v", mig, nonCanonHex, rm)
			}
		}
	}
}
