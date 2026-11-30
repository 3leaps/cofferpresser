package oracle

import (
	"testing"

	"github.com/3leaps/cofferpresser/internal/model"
)

func TestGradeObservationPrecedenceAndUnsupported(t *testing.T) {
	caps := []string{
		"proof-suite:urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0",
		"key-rep:urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0",
	}
	vec := model.PackVector{
		CaseID:              "neg-1",
		ProofSuiteID:        "urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0",
		KeyRepresentationID: "urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0",
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	}

	if ok, _ := GradeObservation(vec, model.CaseObservation{CaseID: "neg-1", Disposition: "rejected", RefusalCode: "key-malformed"}, caps); !ok {
		t.Fatal("expected exact refusal_code match to pass")
	}
	if ok, diag := GradeObservation(vec, model.CaseObservation{CaseID: "neg-1", Disposition: "rejected", RefusalCode: "proof-invalid"}, caps); ok || diag == nil || diag.Code != "refusal-code-mismatch" {
		t.Fatalf("expected refusal-code-mismatch, got ok=%v diag=%+v", ok, diag)
	}
	if ok, diag := GradeObservation(vec, model.CaseObservation{CaseID: "neg-1", Disposition: "unsupported"}, caps); ok || diag == nil || diag.Code != "unexpected-unsupported-on-applicable-case" {
		t.Fatalf("expected unexpected-unsupported-on-applicable-case, got ok=%v diag=%+v", ok, diag)
	}
}
