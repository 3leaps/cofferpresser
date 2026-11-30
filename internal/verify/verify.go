package verify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/3leaps/cofferpresser/internal/model"
	"github.com/3leaps/cofferpresser/internal/oracle"
	"github.com/3leaps/cofferpresser/internal/pack"
)

type Options struct {
	RepoRoot               string
	PackDir                string
	ExpectedPackSHA        string
	PurposePath            string
	ExpectedPurposeSHA     string
	RosterPath             string
	RunDir                 string
	ExpectedRunManifestSHA string
	RequirePass            bool
}

func decodeStrictJSONVerify(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func requireRawString(m map[string]any, key string) (string, bool) {
	v, exists := m[key]
	if !exists || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func requireRawBool(m map[string]any, key string) bool {
	v, exists := m[key]
	if !exists || v == nil {
		return false
	}
	_, ok := v.(bool)
	return ok
}

func requireRawInt(m map[string]any, key string) bool {
	v, exists := m[key]
	if !exists || v == nil {
		return false
	}
	num, ok := v.(json.Number)
	if !ok {
		return false
	}
	_, err := num.Int64()
	return err == nil
}

type LoadedRun struct {
	Manifest          model.RunManifest
	ManifestSHA256    string
	ObservationsBySub map[string]map[string]model.CaseObservation
}

func Verify(opts Options) (model.VerifyReport, *LoadedRun, model.PackManifest, []model.PackVector, int, error) {
	pm, vectors, err := pack.LoadAndVerifyPack(opts.PackDir, opts.ExpectedPackSHA)
	if err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, err
	}
	pp, ppSHA, resolvedRevs, err := pack.LoadAndVerifyPurposeProfile(opts.RepoRoot, opts.PurposePath, opts.ExpectedPurposeSHA)
	if err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, err
	}
	if pm.PurposeProfileSHA256 != ppSHA || pm.PurposeProfileID != pp.PurposeProfileID || !pack.MapsEqual(pm.ResolvedRevisions, resolvedRevs) {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("purpose-profile-mismatch: pack identity/revisions differ from caller purpose profile")
	}

	rmBytes, err := os.ReadFile(filepath.Join(opts.RunDir, "run-manifest.json"))
	if err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("missing run-manifest.json: %w", err)
	}
	rmSHA := pack.SHA256Prefixed(rmBytes)

	verLevel := "internal-consistency-against-pinned-pack"
	originAuth := false
	if opts.ExpectedRunManifestSHA != "" {
		if rmSHA != opts.ExpectedRunManifestSHA {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("run-manifest-anchor-mismatch: expected %s, got %s", opts.ExpectedRunManifestSHA, rmSHA)
		}
		verLevel = "pinned-pack-and-run"
		originAuth = true
	}

	rawDec := json.NewDecoder(bytes.NewReader(rmBytes))
	rawDec.UseNumber()
	var rawRM map[string]any
	if err := rawDec.Decode(&rawRM); err != nil || rawRM == nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: invalid run-manifest.json: %v", err)
	}
	for _, topStrKey := range []string{"schema", "run_id", "harness_version", "status", "pack_id", "pack_sha256", "purpose_profile_id", "purpose_profile_sha256", "observations_file", "observations_sha256"} {
		if s, ok := requireRawString(rawRM, topStrKey); !ok || strings.TrimSpace(s) == "" {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: field %q must be a non-empty string", topStrKey)
		}
	}
	if _, ok := rawRM["resolved_revisions"].(map[string]any); !ok {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: resolved_revisions must be an object")
	}

	var rm model.RunManifest
	if err := decodeStrictJSONVerify(rmBytes, &rm); err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: invalid run-manifest.json: %w", err)
	}
	if rm.Schema != "cofferpresser/run-manifest/v0" {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: invalid run manifest schema %q", rm.Schema)
	}
	if rm.PackSHA256 != pm.PackSHA256 || rm.PackID != pm.PackID {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("pack-run-authority-mismatch: run recorded (%s, %s) != caller pack (%s, %s)", rm.PackID, rm.PackSHA256, pm.PackID, pm.PackSHA256)
	}
	if rm.PurposeProfileSHA256 != ppSHA || rm.PurposeProfileID != pp.PurposeProfileID || !pack.MapsEqual(rm.ResolvedRevisions, resolvedRevs) {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("purpose-profile-mismatch: run purpose profile or resolved_revisions mismatch caller purpose profile")
	}
	if len(rm.Subjects) == 0 {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: run contains zero subjects")
	}
	rawBudgets, okBudgets := rawRM["budgets"].(map[string]any)
	if !okBudgets || rawBudgets == nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: missing budgets object")
	}
	for _, intBudgetKey := range []string{"per_case_timeout_ms", "session_timeout_ms", "max_frame_bytes", "max_stderr_bytes"} {
		if !requireRawInt(rawBudgets, intBudgetKey) {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: budgets.%s must be a non-null integer", intBudgetKey)
		}
	}
	for _, boolBudgetKey := range []string{"memory_enforced", "process_group_kill", "strict_env_allowlist"} {
		if !requireRawBool(rawBudgets, boolBudgetKey) {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: budgets.%s must be a non-null boolean", boolBudgetKey)
		}
	}
	if rm.Budgets.PerCaseTimeoutMs <= 0 || rm.Budgets.SessionTimeoutMs <= 0 ||
		rm.Budgets.MaxFrameBytes <= 0 || rm.Budgets.MaxStderrBytes <= 0 ||
		!rm.Budgets.ProcessGroupKill || !rm.Budgets.StrictEnvAllowlist {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: run supervision budgets disabled or non-positive")
	}
	rawSubs, okSubs := rawRM["subjects"].([]any)
	if !okSubs || len(rawSubs) != len(rm.Subjects) {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: malformed subjects array")
	}
	for idx, rawSub := range rawSubs {
		subMap, ok := rawSub.(map[string]any)
		if !ok || subMap == nil {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subjects[%d] is not an object", idx)
		}
		for _, reqStrKey := range []string{"subject_id", "subject_role", "requested_mode", "selected_mode", "binary_sha256_before", "binary_sha256_after", "memory_containment"} {
			if _, okStr := requireRawString(subMap, reqStrKey); !okStr {
				return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subjects[%d].%s must be a non-null string", idx, reqStrKey)
			}
		}
		if !requireRawInt(subMap, "exit_code") {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subjects[%d].exit_code must be a non-null integer", idx)
		}
		for _, reqBoolKey := range []string{"timed_out", "containment_passed", "stderr_truncated"} {
			if !requireRawBool(subMap, reqBoolKey) {
				return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subjects[%d].%s must be a non-null boolean", idx, reqBoolKey)
			}
		}
	}

	// Validate unique subject IDs, closed subject_role & memory_containment enums, and internal containment consistency.
	knownSubjects := make(map[string]model.SubjectRunRecord, len(rm.Subjects))
	for _, sub := range rm.Subjects {
		if strings.TrimSpace(sub.SubjectKey) == "" {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: empty subject_id")
		}
		if _, dup := knownSubjects[sub.SubjectKey]; dup {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("duplicate-subject-id: run manifest contains duplicate subject_id %q", sub.SubjectKey)
		}
		if sub.SubjectRole != "qualification" && sub.SubjectRole != "migration-baseline" {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("invalid-subject-role: subject %q has invalid subject_role %q", sub.SubjectKey, sub.SubjectRole)
		}
		wantMem := "unavailable"
		if rm.Budgets.MemoryEnforced {
			wantMem = "enforced"
		}
		if sub.MemoryContainment != wantMem {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subject %q memory_containment %q != %q", sub.SubjectKey, sub.MemoryContainment, wantMem)
		}
		derivedContained := !sub.TimedOut &&
			sub.Signal == "" &&
			sub.ExitCode == 0 &&
			sub.ProtocolFaultCode == "" &&
			sub.SelectedMode != "" &&
			sub.SelectedMode == sub.RequestedMode &&
			sub.BinarySHA256Before != "" &&
			sub.BinarySHA256Before == sub.BinarySHA256After
		if sub.ContainmentPassed && !derivedContained {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("contradictory-run-manifest: subject %q claims containment_passed=true despite recorded fault/signal/exit/mode/digest mismatch", sub.SubjectKey)
		}
		knownSubjects[sub.SubjectKey] = sub
	}

	// Enforce caller-pinned expected roster when --roster is supplied.
	if opts.RosterPath != "" {
		rb, rerr := os.ReadFile(opts.RosterPath)
		if rerr != nil {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("read roster %s: %w", opts.RosterPath, rerr)
		}
		var roster model.ExpectedRoster
		if jerr := decodeStrictJSONVerify(rb, &roster); jerr != nil || roster.Schema != "cofferpresser/expected-roster/v0" || len(roster.Subjects) == 0 {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("invalid expected roster %s", opts.RosterPath)
		}
		if len(roster.Subjects) != len(rm.Subjects) {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("subject-roster-mismatch: expected %d subjects, run has %d", len(roster.Subjects), len(rm.Subjects))
		}
		for _, exp := range roster.Subjects {
			got, ok := knownSubjects[exp.SubjectID]
			if !ok {
				return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("subject-roster-mismatch: missing required subject %q", exp.SubjectID)
			}
			if got.SubjectRole != exp.SubjectRole || got.RequestedMode != exp.RequestedMode {
				return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf(
					"subject-roster-mismatch: subject %q recorded (role=%s, mode=%s) != expected (role=%s, mode=%s)",
					exp.SubjectID, got.SubjectRole, got.RequestedMode, exp.SubjectRole, exp.RequestedMode,
				)
			}
		}
	}

	obsBytes, err := os.ReadFile(filepath.Join(opts.RunDir, rm.ObservationsFile))
	if err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: read observations: %w", err)
	}
	if actualObsSHA := pack.SHA256Prefixed(obsBytes); actualObsSHA != rm.ObservationsSHA256 {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: observations sha256 %s != manifest %s", actualObsSHA, rm.ObservationsSHA256)
	}

	caseIndex := make(map[string]int, len(vectors))
	for idx, v := range vectors {
		caseIndex[v.CaseID] = idx + 1
	}

	obsBySub := make(map[string]map[string]model.CaseObservation, len(rm.Subjects))
	nextSeqBySub := make(map[string]int, len(rm.Subjects))
	sc := bufio.NewScanner(bytes.NewReader(obsBytes))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ob model.CaseObservation
		if err := decodeStrictJSONVerify(line, &ob); err != nil {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: malformed observation JSON: %w", err)
		}
		if _, knownSub := knownSubjects[ob.SubjectKey]; !knownSub {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("unknown-observation-subject: observation references undeclared subject_id %q", ob.SubjectKey)
		}
		expectedSeq, knownCase := caseIndex[ob.CaseID]
		if !knownCase {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("unknown-observation-case: observation references unknown case_id %q", ob.CaseID)
		}
		if obsBySub[ob.SubjectKey] == nil {
			obsBySub[ob.SubjectKey] = make(map[string]model.CaseObservation, len(vectors))
		}
		if _, dupCase := obsBySub[ob.SubjectKey][ob.CaseID]; dupCase {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("duplicate-case-observation: duplicate observation for (%s, %s)", ob.SubjectKey, ob.CaseID)
		}
		wantSeq := nextSeqBySub[ob.SubjectKey] + 1
		if ob.Seq != wantSeq || ob.Seq != expectedSeq {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("observation-sequence-mismatch: (%s, %s) seq=%d expected=%d", ob.SubjectKey, ob.CaseID, ob.Seq, expectedSeq)
		}
		nextSeqBySub[ob.SubjectKey] = wantSeq
		obsBySub[ob.SubjectKey][ob.CaseID] = ob
	}
	if serr := sc.Err(); serr != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: scanner error reading observations: %w", serr)
	}

	var verdicts []model.SubjectVerdict
	var diags []model.Diagnostic
	allQualCorrect := true
	allContainmentOK := true
	qualSubjectCount := 0

	for _, sub := range rm.Subjects {
		isQualTarget := sub.SubjectRole == "qualification"
		if isQualTarget {
			qualSubjectCount++
		}

		recomputedContained := !sub.TimedOut &&
			sub.Signal == "" &&
			sub.ExitCode == 0 &&
			sub.ProtocolFaultCode == "" &&
			sub.SelectedMode != "" &&
			sub.SelectedMode == sub.RequestedMode &&
			sub.BinarySHA256Before != "" &&
			sub.BinarySHA256Before == sub.BinarySHA256After &&
			sub.ContainmentPassed

		sv := model.SubjectVerdict{
			SubjectKey:        sub.SubjectKey,
			RequestedMode:     sub.RequestedMode,
			TotalCases:        len(vectors),
			ApplicableCases:   len(vectors),
			ContainmentPassed: recomputedContained,
			MemoryContainment: sub.MemoryContainment,
			ClassPassCounts:   make(map[string]int),
			ClassFailCounts:   make(map[string]int),
		}
		if !rm.Budgets.MemoryEnforced {
			sv.MemoryContainment = "unavailable"
		}
		if !sv.ContainmentPassed {
			allContainmentOK = false
			code := sub.ProtocolFaultCode
			if code == "" {
				code = "containment-failure"
			}
			diags = append(diags, model.Diagnostic{
				Code:       code,
				SubjectKey: sub.SubjectKey,
				Message:    sub.ProtocolFaultMsg,
			})
		}

		subObs := obsBySub[sub.SubjectKey]
		for _, vec := range vectors {
			ob, exists := subObs[vec.CaseID]
			if !exists {
				sv.MissingCases++
				sv.FailedCases++
				sv.ClassFailCounts[vec.CaseClass]++
				if sv.ContainmentPassed {
					allContainmentOK = false
					sv.ContainmentPassed = false
					diags = append(diags, model.Diagnostic{
						Code:       "missing-case-observation",
						SubjectKey: sub.SubjectKey,
						CaseID:     vec.CaseID,
						Message:    fmt.Sprintf("missing observation for case %s", vec.CaseID),
					})
				}
				continue
			}
			if ob.FaultCode != "" {
				if sub.ContainmentPassed {
					return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf(
						"contradictory-run-manifest: subject %q claims containment_passed=true despite observation fault %q on case %s",
						sub.SubjectKey, ob.FaultCode, vec.CaseID,
					)
				}
				if sv.ContainmentPassed {
					sv.ContainmentPassed = false
				}
				allContainmentOK = false
				sv.FailedCases++
				sv.ClassFailCounts[vec.CaseClass]++
				diags = append(diags, model.Diagnostic{
					Code:       ob.FaultCode,
					SubjectKey: sub.SubjectKey,
					CaseID:     vec.CaseID,
					Message:    ob.Detail,
				})
				continue
			}
			if ob.Disposition != "accepted" && ob.Disposition != "rejected" && ob.Disposition != "unsupported" {
				return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf(
					"evidence-digest-mismatch: observation (%s, %s) has invalid disposition %q",
					sub.SubjectKey, vec.CaseID, ob.Disposition,
				)
			}
			if ob.Disposition == "unsupported" {
				sv.UnsupportedCases++
			}
			passed, diag := oracle.GradeObservation(vec, ob, sub.Capabilities)
			if passed {
				sv.PassedCases++
				sv.ClassPassCounts[vec.CaseClass]++
			} else {
				sv.FailedCases++
				sv.ClassFailCounts[vec.CaseClass]++
				if isQualTarget && diag != nil {
					diags = append(diags, *diag)
				}
			}
		}

		sv.CorrectnessPassed = sv.TotalCases > 0 && sv.FailedCases == 0 && sv.MissingCases == 0 && sv.ContainmentPassed
		if isQualTarget && !sv.CorrectnessPassed {
			allQualCorrect = false
		}
		verdicts = append(verdicts, sv)
	}

	qualPassed := len(vectors) > 0 && qualSubjectCount > 0 && allQualCorrect && allContainmentOK
	report := model.VerifyReport{
		Schema:                 "cofferpresser/verify-report/v0",
		EvidenceValid:          true,
		QualificationPassed:    qualPassed,
		VerificationLevel:      verLevel,
		RunOriginAuthenticated: originAuth,
		Status:                 pp.Status,
		StagingNotice:          pp.StagingNotice,
		PackID:                 pm.PackID,
		PackSHA256:             pm.PackSHA256,
		PurposeProfileID:       pp.PurposeProfileID,
		PurposeProfileSHA256:   ppSHA,
		ResolvedRevisions:      rm.ResolvedRevisions,
		RunManifestSHA256:      rmSHA,
		Subjects:               verdicts,
		Diagnostics:            diags,
	}
	if report.Diagnostics == nil {
		report.Diagnostics = []model.Diagnostic{}
	}

	exitCode := 0
	if opts.RequirePass && !qualPassed {
		if !allContainmentOK {
			exitCode = 5
		} else {
			exitCode = 4
		}
	}

	return report, &LoadedRun{
		Manifest:          rm,
		ManifestSHA256:    rmSHA,
		ObservationsBySub: obsBySub,
	}, pm, vectors, exitCode, nil
}

func Summarize(opts Options) (model.SummarizeReport, string, int, error) {
	opts.RequirePass = false
	vrep, loaded, pm, vectors, code, err := Verify(opts)
	if err != nil {
		return model.SummarizeReport{}, "", code, err
	}

	corrSubjects := make([]map[string]any, 0, len(vrep.Subjects))
	for i, sv := range vrep.Subjects {
		corrSubjects = append(corrSubjects, map[string]any{
			"subject_id":         sv.SubjectKey,
			"subject_role":       loaded.Manifest.Subjects[i].SubjectRole,
			"requested_mode":     sv.RequestedMode,
			"total_cases":        sv.TotalCases,
			"applicable_cases":   sv.ApplicableCases,
			"passed_cases":       sv.PassedCases,
			"failed_cases":       sv.FailedCases,
			"unsupported_cases":  sv.UnsupportedCases,
			"missing_cases":      sv.MissingCases,
			"correctness_passed": sv.CorrectnessPassed,
			"class_pass_counts":  sv.ClassPassCounts,
			"class_fail_counts":  sv.ClassFailCounts,
		})
	}

	memStatus := "unavailable"
	if loaded.Manifest.Budgets.MemoryEnforced {
		memStatus = "enforced"
	}
	contSubjects := make([]map[string]any, 0, len(vrep.Subjects))
	allSupervisionPassed := true
	allBinaryParityOK := len(loaded.Manifest.Subjects) > 0
	for i, s := range loaded.Manifest.Subjects {
		sv := vrep.Subjects[i]
		if !sv.ContainmentPassed {
			allSupervisionPassed = false
		}
		binParity := s.BinarySHA256Before != "" && s.BinarySHA256Before == s.BinarySHA256After
		if !binParity {
			allBinaryParityOK = false
		}
		contSubjects = append(contSubjects, map[string]any{
			"subject_id":           s.SubjectKey,
			"containment_passed":   sv.ContainmentPassed,
			"memory_containment":   memStatus,
			"binary_sha256_before": s.BinarySHA256Before,
			"binary_sha256_after":  s.BinarySHA256After,
			"binary_parity":        binParity,
			"exit_code":            s.ExitCode,
			"signal":               s.Signal,
			"timed_out":            s.TimedOut,
			"protocol_fault_code":  s.ProtocolFaultCode,
		})
	}
	enforcedStr := func(ok bool) string {
		if ok {
			return "enforced"
		}
		return "disabled"
	}
	containmentAxis := map[string]any{
		"supervision_passed": allSupervisionPassed,
		"memory_containment": memStatus,
		"overall_note":       "Wall-clock, 256 KiB frame cap, process-group termination, strict env allowlist, and binary SHA-256 parity enforced; memory ceiling enforcement is unavailable (run remains uncontained on memory).",
		"dimensions": map[string]string{
			"wall_clock_timeout":   enforcedStr(loaded.Manifest.Budgets.PerCaseTimeoutMs > 0 && loaded.Manifest.Budgets.SessionTimeoutMs > 0),
			"frame_size_cap":       enforcedStr(loaded.Manifest.Budgets.MaxFrameBytes > 0),
			"process_group_kill":   enforcedStr(loaded.Manifest.Budgets.ProcessGroupKill),
			"strict_env_allowlist": enforcedStr(loaded.Manifest.Budgets.StrictEnvAllowlist),
			"binary_digest_parity": enforcedStr(allBinaryParityOK),
			"memory":               memStatus,
		},
		"budgets":  loaded.Manifest.Budgets,
		"subjects": contSubjects,
	}

	var divergentCases []map[string]any
	classDivCounts := make(map[string]int)
	for _, vec := range vectors {
		outcomes := make(map[string]string)
		distinct := make(map[string]bool)
		for _, s := range loaded.Manifest.Subjects {
			if ob, ok := loaded.ObservationsBySub[s.SubjectKey][vec.CaseID]; ok && ob.FaultCode == "" {
				label := ob.Disposition
				if ob.RefusalCode != "" {
					label += ":" + ob.RefusalCode
				}
				outcomes[s.SubjectKey] = label
				distinct[label] = true
			}
		}
		if len(distinct) > 1 {
			classDivCounts[vec.CaseClass]++
			strictExp := vec.ExpectedDisposition
			if vec.ExpectedRefusalCode != "" {
				strictExp += ":" + vec.ExpectedRefusalCode
			}
			divergentCases = append(divergentCases, map[string]any{
				"case_id":         vec.CaseID,
				"case_class":      vec.CaseClass,
				"strict_expected": strictExp,
				"observed_by_sub": outcomes,
			})
		}
	}
	if divergentCases == nil {
		divergentCases = []map[string]any{}
	}

	telemSubjects := make([]map[string]any, 0, len(loaded.Manifest.Subjects))
	for _, s := range loaded.Manifest.Subjects {
		var durations []int64
		for _, ob := range loaded.ObservationsBySub[s.SubjectKey] {
			if ob.DriverElapsedNs > 0 {
				durations = append(durations, ob.DriverElapsedNs)
			}
		}
		sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
		telemSubjects = append(telemSubjects, map[string]any{
			"subject_id":           s.SubjectKey,
			"subject_role":         s.SubjectRole,
			"driver_id":            s.DriverID,
			"selected_mode":        s.SelectedMode,
			"binary_sha256":        s.BinarySHA256Before,
			"self_reported_engine": s.SelfReportedEngine,
			"wall_elapsed_ms":      s.WallElapsedMs,
			"peak_rss_bytes":       s.PeakRSSBytes,
			"rss_note":             s.RSSNote,
			"p50_driver_ns":        percentile(durations, 50),
			"p95_driver_ns":        percentile(durations, 95),
			"p99_driver_ns":        percentile(durations, 99),
		})
	}

	notice := pm.StagingNotice
	if notice == "" {
		notice = "Staging qualification evidence only; not a Crucible conformance claim until promoted revisions are pinned."
	}

	sum := model.SummarizeReport{
		Schema:                 "cofferpresser/summarize-report/v0",
		EvidenceValid:          vrep.EvidenceValid,
		QualificationPassed:    vrep.QualificationPassed,
		VerificationLevel:      vrep.VerificationLevel,
		RunOriginAuthenticated: vrep.RunOriginAuthenticated,
		Status:                 vrep.Status,
		StagingNotice:          notice,
		PayloadFixtureScope:    pm.PayloadFixtureScope,
		PackID:                 pm.PackID,
		PackSHA256:             pm.PackSHA256,
		PurposeProfileID:       vrep.PurposeProfileID,
		PurposeProfileSHA256:   vrep.PurposeProfileSHA256,
		ResolvedRevisions:      vrep.ResolvedRevisions,
		RunManifestSHA256:      vrep.RunManifestSHA256,
		Correctness: map[string]any{
			"qualification_passed": vrep.QualificationPassed,
			"subjects":             corrSubjects,
			"diagnostics":          vrep.Diagnostics,
		},
		Containment: containmentAxis,
		MigrationDivergence: map[string]any{
			"divergent_case_count": len(divergentCases),
			"divergent_by_class":   classDivCounts,
			"divergent_cases":      divergentCases,
		},
		Telemetry: map[string]any{
			"host":     loaded.Manifest.Host,
			"subjects": telemSubjects,
		},
	}

	var md strings.Builder
	fmt.Fprintf(&md, "# Cofferpresser Qualification Summary (`%s`)\n\n", sum.PackID)
	fmt.Fprintf(&md, "> **Notice:** %s (`status: %s`, `payload_fixture_scope: %s`)\n\n", sum.StagingNotice, sum.Status, sum.PayloadFixtureScope)
	fmt.Fprintf(&md, "- **Evidence Valid:** `%v` (`verification_level: %s`, `run_origin_authenticated: %v`)\n", sum.EvidenceValid, sum.VerificationLevel, sum.RunOriginAuthenticated)
	fmt.Fprintf(&md, "- **Qualification Passed:** `%v`\n", sum.QualificationPassed)
	fmt.Fprintf(&md, "- **Pack SHA-256:** `%s`\n", sum.PackSHA256)
	fmt.Fprintf(&md, "- **Purpose Profile SHA-256:** `%s`\n", sum.PurposeProfileSHA256)
	fmt.Fprintf(&md, "- **Run Manifest SHA-256:** `%s`\n\n", sum.RunManifestSHA256)
	fmt.Fprintf(&md, "## 1. Correctness\n\n| Subject | Role | Mode | Passed / Total | Correctness Passed |\n| --- | --- | --- | --- | --- |\n")
	for i, sv := range vrep.Subjects {
		fmt.Fprintf(&md, "| `%s` | `%s` | `%s` | `%d / %d` | `%v` |\n", sv.SubjectKey, loaded.Manifest.Subjects[i].SubjectRole, sv.RequestedMode, sv.PassedCases, sv.TotalCases, sv.CorrectnessPassed)
	}
	fmt.Fprintf(&md, "\n## 2. Containment\n\n- **Supervision Passed:** `%v` | **Memory Containment:** `%s` (run uncontained on memory)\n\n", allSupervisionPassed, memStatus)
	fmt.Fprintf(&md, "## 3. Migration Divergence\n\n- **Divergent Cases Observed Across Modes:** `%d`\n", len(divergentCases))
	return sum, md.String(), 0, nil
}

func percentile(sorted []int64, pct int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted) - 1) * pct / 100
	return sorted[idx]
}
