package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/3leaps/cofferpresser/internal/buildinfo"
	"github.com/3leaps/cofferpresser/internal/containment"
	"github.com/3leaps/cofferpresser/internal/driver"
	"github.com/3leaps/cofferpresser/internal/model"
	"github.com/3leaps/cofferpresser/internal/pack"
)

type SubjectSpec struct {
	Key           string
	Role          string // "qualification" or "migration-baseline"
	ExecPath      string
	RequestedMode string
	Args          []string
}

// ParseSubjectSpec parses "<key>=<abs_exec_path>:<requested_mode>[;<arg1>;<arg2>]".
func ParseSubjectSpec(raw string, role string) (SubjectSpec, error) {
	if role != "qualification" && role != "migration-baseline" {
		return SubjectSpec{}, fmt.Errorf("invalid subject role %q", role)
	}
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 {
		return SubjectSpec{}, fmt.Errorf("invalid subject spec %q (expected key=/abs/path:mode)", raw)
	}
	key := strings.TrimSpace(raw[:eq])
	if key == "" {
		return SubjectSpec{}, fmt.Errorf("empty subject_id in %q", raw)
	}
	rest := raw[eq+1:]
	var extraArgs []string
	if semi := strings.IndexByte(rest, ';'); semi >= 0 {
		argPart := rest[semi+1:]
		rest = rest[:semi]
		for _, a := range strings.Split(argPart, ";") {
			if a != "" {
				extraArgs = append(extraArgs, a)
			}
		}
	}
	colon := strings.LastIndexByte(rest, ':')
	if colon <= 0 {
		return SubjectSpec{}, fmt.Errorf("invalid subject spec %q (missing :requested_mode)", raw)
	}
	execPath := rest[:colon]
	mode := rest[colon+1:]
	if !filepath.IsAbs(execPath) {
		return SubjectSpec{}, fmt.Errorf("subject %q executable path must be absolute: %q", key, execPath)
	}
	return SubjectSpec{
		Key:           key,
		Role:          role,
		ExecPath:      execPath,
		RequestedMode: mode,
		Args:          extraArgs,
	}, nil
}

type RunOptions struct {
	RepoRoot           string
	RunID              string
	PackDir            string
	ExpectedPackSHA    string
	PurposePath        string
	ExpectedPurposeSHA string
	Subjects           []SubjectSpec
	PerCaseTimeoutMs   int64
	SessionTimeoutMs   int64
	OutDir             string
	DecernorBin        string
}

type RunReceipt struct {
	RunID             string `json:"run_id"`
	OutDir            string `json:"out_dir"`
	PackID            string `json:"pack_id"`
	PackSHA256        string `json:"pack_sha256"`
	PurposeSHA256     string `json:"purpose_profile_sha256"`
	ObservationsSHA   string `json:"observations_sha256"`
	RunManifestSHA256 string `json:"run_manifest_sha256"`
}

func ExecuteRun(opts RunOptions) (RunReceipt, int, error) {
	if len(opts.Subjects) == 0 {
		return RunReceipt{}, 2, fmt.Errorf("at least one --subject is required")
	}
	// Reject duplicate subject IDs before execution.
	seenIDs := make(map[string]bool, len(opts.Subjects))
	for _, sp := range opts.Subjects {
		if sp.Role != "qualification" && sp.Role != "migration-baseline" {
			return RunReceipt{}, 2, fmt.Errorf("invalid subject role %q for %q", sp.Role, sp.Key)
		}
		if seenIDs[sp.Key] {
			return RunReceipt{}, 2, fmt.Errorf("duplicate-subject-id: subject %q specified more than once", sp.Key)
		}
		seenIDs[sp.Key] = true
	}

	if _, err := os.Stat(opts.OutDir); err == nil {
		return RunReceipt{}, 2, fmt.Errorf("output directory %q already exists (refusing to overwrite)", opts.OutDir)
	}

	pm, vectors, err := pack.LoadAndVerifyPack(opts.PackDir, opts.ExpectedPackSHA)
	if err != nil {
		return RunReceipt{}, 3, err
	}
	pp, ppSHA, resolvedRevs, err := pack.LoadAndVerifyPurposeProfile(opts.RepoRoot, opts.PurposePath, opts.ExpectedPurposeSHA)
	if err != nil {
		return RunReceipt{}, 3, err
	}
	if pm.PurposeProfileSHA256 != ppSHA || pm.PurposeProfileID != pp.PurposeProfileID || !pack.MapsEqual(pm.ResolvedRevisions, resolvedRevs) {
		return RunReceipt{}, 3, fmt.Errorf("purpose-profile-mismatch: pack revisions/profile do not match caller purpose profile")
	}

	budgets := model.ContainmentBudgets{
		PerCaseTimeoutMs:   opts.PerCaseTimeoutMs,
		SessionTimeoutMs:   opts.SessionTimeoutMs,
		MaxFrameBytes:      containment.DefaultMaxFrameBytes,
		MaxStderrBytes:     containment.DefaultMaxStderrBytes,
		MemoryEnforced:     false,
		ProcessGroupKill:   true,
		StrictEnvAllowlist: true,
	}
	if budgets.PerCaseTimeoutMs <= 0 {
		budgets.PerCaseTimeoutMs = 5000
	}
	if budgets.SessionTimeoutMs <= 0 {
		budgets.SessionTimeoutMs = 60000
	}

	runID := opts.RunID
	if runID == "" {
		runID = "run-" + pm.PackID
	}

	var subjectRecords []model.SubjectRunRecord
	var allObs []model.CaseObservation

	for _, sp := range opts.Subjects {
		rec, obs, rerr := driver.RunSession(sp.Key, sp.Role, sp.ExecPath, sp.Args, runID, sp.RequestedMode, vectors, budgets)
		if rerr != nil {
			return RunReceipt{}, 1, rerr
		}
		subjectRecords = append(subjectRecords, rec)
		allObs = append(allObs, obs...)
	}

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return RunReceipt{}, 1, err
	}

	var obsBuf bytes.Buffer
	for _, ob := range allObs {
		line, merr := json.Marshal(ob)
		if merr != nil {
			return RunReceipt{}, 1, merr
		}
		obsBuf.Write(line)
		obsBuf.WriteByte('\n')
	}
	obsBytes := obsBuf.Bytes()
	obsSHA := pack.SHA256Prefixed(obsBytes)
	if err := os.WriteFile(filepath.Join(opts.OutDir, "observations.ndjson"), obsBytes, 0o644); err != nil {
		return RunReceipt{}, 1, err
	}

	rm := model.RunManifest{
		Schema:               "cofferpresser/run-manifest/v0",
		RunID:                runID,
		HarnessVersion:       buildinfo.Version,
		Status:               pp.Status,
		StagingNotice:        pp.StagingNotice,
		PackID:               pm.PackID,
		PackSHA256:           pm.PackSHA256,
		PurposeProfileID:     pp.PurposeProfileID,
		PurposeProfileSHA256: ppSHA,
		ResolvedRevisions:    resolvedRevs,
		Host: model.HostFacts{
			GOOS:      runtime.GOOS,
			GOARCH:    runtime.GOARCH,
			GoVersion: runtime.Version(),
			NumCPU:    runtime.NumCPU(),
		},
		Budgets:            budgets,
		Subjects:           subjectRecords,
		ObservationsFile:   "observations.ndjson",
		ObservationsSHA256: obsSHA,
	}
	rmBytes, err := json.MarshalIndent(rm, "", "  ")
	if err != nil {
		return RunReceipt{}, 1, err
	}
	rmBytes = append(rmBytes, '\n')
	if err := os.WriteFile(filepath.Join(opts.OutDir, "run-manifest.json"), rmBytes, 0o644); err != nil {
		return RunReceipt{}, 1, err
	}
	rmSHA := pack.SHA256Prefixed(rmBytes)

	decBin := strings.TrimSpace(opts.DecernorBin)
	if decBin == "" {
		decBin = os.Getenv("COFFERPRESSER_DECERNOR_BIN")
	}
	if decBin == "" {
		if p, lookErr := exec.LookPath("decernor"); lookErr == nil {
			decBin = p
		}
	}
	if decBin != "" {
		cmd := exec.Command(decBin, "scan", opts.OutDir, "--profile", "artifact", "--fail-on", "warn", "--format", "json")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return RunReceipt{}, 5, fmt.Errorf("decernor-hygiene-failure: %v (%s)", err, stderr.String())
		}
	}

	return RunReceipt{
		RunID:             runID,
		OutDir:            opts.OutDir,
		PackID:            pm.PackID,
		PackSHA256:        pm.PackSHA256,
		PurposeSHA256:     ppSHA,
		ObservationsSHA:   obsSHA,
		RunManifestSHA256: rmSHA,
	}, 0, nil
}
