package oracle

import (
	"fmt"
	"strings"

	"github.com/3leaps/cofferpresser/internal/model"
)

// GradeObservation is a pure disposition oracle: it compares a driver's observed
// (disposition, refusal_code) against the pinned vector expectation and active purpose profile.
// It NEVER imports or executes any cryptographic signature or curve equation.
func GradeObservation(
	vec model.PackVector,
	obs model.CaseObservation,
	declaredCapabilities []string,
) (passed bool, diag *model.Diagnostic) {
	if obs.FaultCode != "" {
		return false, &model.Diagnostic{
			Code:       obs.FaultCode,
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("containment/protocol fault on case %s: %s", vec.CaseID, obs.Detail),
		}
	}

	if vec.ExpectedDisposition == "unsupported" {
		if obs.Disposition != "unsupported" {
			return false, &model.Diagnostic{
				Code:       "unexpected-disposition",
				SubjectKey: obs.SubjectKey,
				CaseID:     vec.CaseID,
				Message:    fmt.Sprintf("expected unsupported (%s), got %s (%s)", vec.ExpectedRefusalCode, obs.Disposition, obs.RefusalCode),
			}
		}
		if vec.ExpectedRefusalCode != "" && obs.RefusalCode != vec.ExpectedRefusalCode {
			return false, &model.Diagnostic{
				Code:       "refusal-code-mismatch",
				SubjectKey: obs.SubjectKey,
				CaseID:     vec.CaseID,
				Message:    fmt.Sprintf("expected refusal_code %q, got %q", vec.ExpectedRefusalCode, obs.RefusalCode),
			}
		}
		return true, nil
	}

	isSuiteApplicable := hasCapability(declaredCapabilities, "proof-suite:"+vec.ProofSuiteID) ||
		(vec.Operation == "decode-public-key" && hasCapability(declaredCapabilities, "key-rep:"+vec.KeyRepresentationID)) ||
		vec.ExpectedRefusalCode == "unsupported-crypto-suite" ||
		vec.ExpectedRefusalCode == "unsupported-key-representation"

	if obs.Disposition == "unsupported" && isSuiteApplicable {
		return false, &model.Diagnostic{
			Code:       "unexpected-unsupported-on-applicable-case",
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("driver reported unsupported on applicable case %s", vec.CaseID),
		}
	}

	if vec.ExpectedDisposition == "accepted" {
		if obs.Disposition != "accepted" {
			return false, &model.Diagnostic{
				Code:       "unexpected-reject-on-positive-case",
				SubjectKey: obs.SubjectKey,
				CaseID:     vec.CaseID,
				Message:    fmt.Sprintf("expected accepted, got %s (%s)", obs.Disposition, obs.RefusalCode),
			}
		}
		return true, nil
	}

	if vec.ExpectedDisposition != "rejected" {
		return false, &model.Diagnostic{
			Code:       "class-invariant-violation",
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("invalid expected_disposition %q", vec.ExpectedDisposition),
		}
	}

	// ExpectedDisposition == "rejected"
	if obs.Disposition == "accepted" {
		return false, &model.Diagnostic{
			Code:       "unexpected-accept-on-negative-case",
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("expected rejected (%s), got accepted", vec.ExpectedRefusalCode),
		}
	}
	if obs.Disposition != "rejected" {
		return false, &model.Diagnostic{
			Code:       "unexpected-disposition",
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("expected rejected, got %s", obs.Disposition),
		}
	}
	if obs.RefusalCode != vec.ExpectedRefusalCode {
		return false, &model.Diagnostic{
			Code:       "refusal-code-mismatch",
			SubjectKey: obs.SubjectKey,
			CaseID:     vec.CaseID,
			Message:    fmt.Sprintf("expected refusal_code %q, got %q", vec.ExpectedRefusalCode, obs.RefusalCode),
		}
	}
	return true, nil
}

func hasCapability(caps []string, needle string) bool {
	for _, c := range caps {
		if strings.TrimSpace(c) == needle {
			return true
		}
	}
	return false
}
