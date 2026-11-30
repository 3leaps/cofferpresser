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
	RunDir                 string
	ExpectedRunManifestSHA string
	RequirePass            bool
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
	if pm.PurposeProfileSHA256 != ppSHA {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("purpose-profile-mismatch: pack %s != caller purpose profile %s", pm.PurposeProfileSHA256, ppSHA)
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

	var rm model.RunManifest
	if err := json.Unmarshal(rmBytes, &rm); err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: invalid run-manifest.json: %w", err)
	}
	if rm.PackSHA256 != pm.PackSHA256 {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("pack-run-authority-mismatch: run recorded pack %s != caller pack %s", rm.PackSHA256, pm.PackSHA256)
	}
	if rm.PurposeProfileSHA256 != ppSHA {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 3, fmt.Errorf("purpose-profile-mismatch: run recorded %s != caller purpose profile %s", rm.PurposeProfileSHA256, ppSHA)
	}

	obsBytes, err := os.ReadFile(filepath.Join(opts.RunDir, rm.ObservationsFile))
	if err != nil {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: read observations: %w", err)
	}
	if actualObsSHA := pack.SHA256Prefixed(obsBytes); actualObsSHA != rm.ObservationsSHA256 {
		return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: observations sha256 %s != manifest %s", actualObsSHA, rm.ObservationsSHA256)
	}

	obsBySub := make(map[string]map[string]model.CaseObservation)
	sc := bufio.NewScanner(bytes.NewReader(obsBytes))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ob model.CaseObservation
		if err := json.Unmarshal(line, &ob); err != nil {
			return model.VerifyReport{}, nil, model.PackManifest{}, nil, 5, fmt.Errorf("evidence-digest-mismatch: malformed observation JSON: %w", err)
		}
		if obsBySub[ob.SubjectKey] == nil {
			obsBySub[ob.SubjectKey] = make(map[string]model.CaseObservation)
		}
		obsBySub[ob.SubjectKey][ob.CaseID] = ob
	}

	var verdicts []model.SubjectVerdict
	var diags []model.Diagnostic
	allQualCorrect := true
	allContainmentOK := true
	qualSubjectCount := 0

	for _, sub := range rm.Subjects {
		role, _ := sub.SelfReportedEngine["subject_role"].(string)
		if role == "" {
			role = "qualification"
		}
		isQualTarget := role == "qualification"
		if isQualTarget {
			qualSubjectCount++
		}

		sv := model.SubjectVerdict{
			SubjectKey:        sub.SubjectKey,
			RequestedMode:     sub.RequestedMode,
			TotalCases:        len(vectors),
			ApplicableCases:   len(vectors),
			ContainmentPassed: sub.ContainmentPassed && (sub.BinarySHA256Before == sub.BinarySHA256After) && sub.BinarySHA256Before != "",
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
					diags = append(diags, model.Diagnostic{
						Code:       "missing-case-observation",
						SubjectKey: sub.SubjectKey,
						CaseID:     vec.CaseID,
						Message:    fmt.Sprintf("missing observation for case %s", vec.CaseID),
					})
				}
				continue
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

		sv.CorrectnessPassed = sv.FailedCases == 0 && sv.MissingCases == 0 && sv.ContainmentPassed
		if isQualTarget && !sv.CorrectnessPassed {
			allQualCorrect = false
		}
		verdicts = append(verdicts, sv)
	}

	qualPassed := qualSubjectCount > 0 && allQualCorrect && allContainmentOK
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
		ResolvedRevisions:      resolvedRevs,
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

	// 1. Correctness axis
	corrSubjects := make([]map[string]any, 0, len(vrep.Subjects))
	for i, sv := range vrep.Subjects {
		role, _ := loaded.Manifest.Subjects[i].SelfReportedEngine["subject_role"].(string)
		if role == "" {
			role = "qualification"
		}
		corrSubjects = append(corrSubjects, map[string]any{
			"subject_id":         sv.SubjectKey,
			"subject_role":       role,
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

	// 2. Containment axis (memory explicitly "unavailable" when memory_enforced == false)
	memStatus := "unavailable"
	if loaded.Manifest.Budgets.MemoryEnforced {
		memStatus = "enforced"
	}
	contSubjects := make([]map[string]any, 0, len(loaded.Manifest.Subjects))
	allSupervisionPassed := true
	for _, s := range loaded.Manifest.Subjects {
		if !s.ContainmentPassed {
			allSupervisionPassed = false
		}
		contSubjects = append(contSubjects, map[string]any{
			"subject_id":           s.SubjectKey,
			"containment_passed":   s.ContainmentPassed,
			"memory_containment":   memStatus,
			"binary_sha256_before": s.BinarySHA256Before,
			"binary_sha256_after":  s.BinarySHA256After,
			"binary_parity":        s.BinarySHA256Before == s.BinarySHA256After,
			"exit_code":            s.ExitCode,
			"signal":               s.Signal,
			"timed_out":            s.TimedOut,
			"protocol_fault_code":  s.ProtocolFaultCode,
		})
	}
	containmentAxis := map[string]any{
		"supervision_passed": allSupervisionPassed,
		"memory_containment": memStatus,
		"overall_note":       "Wall-clock, 256 KiB frame cap, process-group termination, strict env allowlist, and binary SHA-256 parity enforced; memory ceiling enforcement is unavailable (run remains uncontained on memory).",
		"dimensions": map[string]string{
			"wall_clock_timeout":   "enforced",
			"frame_size_cap":       "enforced",
			"process_group_kill":   "enforced",
			"strict_env_allowlist": "enforced",
			"binary_digest_parity": "enforced",
			"memory":               memStatus,
		},
		"budgets":  loaded.Manifest.Budgets,
		"subjects": contSubjects,
	}

	// 3. Migration divergence axis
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
				distinct[ob.Disposition] = true
			}
		}
		if len(distinct) > 1 {
			classDivCounts[vec.CaseClass]++
			divergentCases = append(divergentCases, map[string]any{
				"case_id":         vec.CaseID,
				"case_class":      vec.CaseClass,
				"strict_expected": vec.ExpectedDisposition + ":" + vec.ExpectedRefusalCode,
				"observed_by_sub": outcomes,
			})
		}
	}
	if divergentCases == nil {
		divergentCases = []map[string]any{}
	}

	// 4. Telemetry axis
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
	fmt.Fprintf(&md, "## 1. Correctness\n\n| Subject | Mode | Passed / Total | Correctness Passed |\n| --- | --- | --- | --- |\n")
	for _, sv := range vrep.Subjects {
		fmt.Fprintf(&md, "| `%s` | `%s` | `%d / %d` | `%v` |\n", sv.SubjectKey, sv.RequestedMode, sv.PassedCases, sv.TotalCases, sv.CorrectnessPassed)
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
