package model

// PurposeProfile binds logical key-representation and proof-suite URNs to exact immutable descriptor revisions.
type PurposeProfile struct {
	Schema              string                     `json:"schema"`
	PurposeProfileID    string                     `json:"purpose_profile_id"`
	Status              string                     `json:"status"`
	StagingNotice       string                     `json:"staging_notice,omitempty"`
	PayloadFixtureScope string                     `json:"payload_fixture_scope"`
	AcceptedKeyReps     map[string]RevisionBinding `json:"accepted_key_representations"`
	AcceptedProofSuites map[string]RevisionBinding `json:"accepted_proof_suites"`
	AcceptedDomains     []string                   `json:"accepted_domains"`
}

type RevisionBinding struct {
	DescriptorPath string `json:"descriptor_path"`
	RevisionSHA256 string `json:"revision_sha256"`
}

type PackManifest struct {
	Schema                   string            `json:"schema"`
	PackID                   string            `json:"pack_id"`
	PackTier                 string            `json:"pack_tier"`
	Suite                    string            `json:"suite"`
	Seed                     uint64            `json:"seed"`
	Status                   string            `json:"status"`
	StagingNotice            string            `json:"staging_notice,omitempty"`
	PayloadFixtureScope      string            `json:"payload_fixture_scope"`
	PurposeProfileID         string            `json:"purpose_profile_id"`
	PurposeProfileSHA256     string            `json:"purpose_profile_sha256"`
	ResolvedRevisions        map[string]string `json:"resolved_revisions"`
	UpstreamProvenanceSHA256 string            `json:"upstream_provenance_sha256"`
	VectorsFile              string            `json:"vectors_file"`
	VectorsSHA256            string            `json:"vectors_sha256"`
	CaseCount                int               `json:"case_count"`
	ClassCounts              map[string]int    `json:"class_counts"`
	PackSHA256               string            `json:"pack_sha256"`
}

// PackVector is a single public-only test vector in vectors.ndjson.
type PackVector struct {
	CaseID              string `json:"case_id"`
	CaseClass           string `json:"case_class"`
	CaseLayer           string `json:"case_layer"` // "L1" or "L2"
	Operation           string `json:"operation"`  // "verify-detached" or "decode-public-key"
	SourceID            string `json:"source_id"`
	SourceCaseRef       string `json:"source_case_ref"`
	ProofSuiteID        string `json:"proof_suite_id"`
	KeyRepresentationID string `json:"key_representation_id"`
	ExpectedDomain      string `json:"expected_domain,omitempty"`
	PublicKeyHex        string `json:"public_key_hex"`
	PublicKeyDigest     string `json:"public_key_digest,omitempty"`
	TranscriptHex       string `json:"transcript_hex"`
	SignatureHex        string `json:"signature_hex"`
	ExpectedDisposition string `json:"expected_disposition"`            // "accepted" or "rejected"
	ExpectedRefusalCode string `json:"expected_refusal_code,omitempty"` // single exact refusal code when rejected
	FixtureScope        string `json:"fixture_scope,omitempty"`
	Notes               string `json:"notes,omitempty"`
}

type LineageManifest struct {
	Schema   string                        `json:"schema"`
	Encoders map[string]EncoderLineageSpec `json:"encoders"`
	Drivers  map[string]DriverLineageSpec  `json:"drivers"`
}

type EncoderLineageSpec struct {
	EncoderLineageID  string `json:"encoder_lineage_id"`
	Kind              string `json:"kind"` // "builtin-canonprims" or "python-script"
	ArtifactPath      string `json:"artifact_path"`
	LockfileOrPinPath string `json:"lockfile_or_pin_path"`
	LockfileSHA256    string `json:"lockfile_sha256"`
	DependencyPin     string `json:"dependency_pin"`
	AuthoringEligible bool   `json:"authoring_eligible"`
}

type DriverLineageSpec struct {
	EngineLineageID   string   `json:"engine_lineage_id"`
	SourceDir         string   `json:"source_dir"`
	LockfilePath      string   `json:"lockfile_path"`
	LockfileSHA256    string   `json:"lockfile_sha256"`
	BackendPins       []string `json:"backend_pins"`
	CargoFeatures     []string `json:"cargo_features,omitempty"`
	LegacyCompatOff   bool     `json:"legacy_compatibility_off"`
	AuthoringEligible bool     `json:"authoring_eligible"`
}

const (
	BuildLinkageTrustedBuilderAssertion = "trusted-builder-assertion"
	DefaultBuildLinkageNotice           = "Executable and lockfile SHA-256 digests are hashed separately; mapping a driver executable digest to reviewed source and lockfile inputs is a trusted builder assertion produced by the invoking build workflow, not an independent reproducible-build proof."
)

type BuildLedger struct {
	Schema                string                   `json:"schema"`
	BuildLinkageTrust     string                   `json:"build_linkage_trust"`
	BuilderAuthority      string                   `json:"builder_authority"`
	TrustBoundaryNotice   string                   `json:"trust_boundary_notice"`
	LineageManifestSHA256 string                   `json:"lineage_manifest_sha256"`
	Binaries              map[string]BuiltArtifact `json:"binaries"`
}

type BuiltArtifact struct {
	DriverID       string `json:"driver_id"`
	SourceDir      string `json:"source_dir"`
	BinarySHA256   string `json:"binary_sha256"`
	LockfilePath   string `json:"lockfile_path"`
	LockfileSHA256 string `json:"lockfile_sha256"`
}

type AuthoringReceipt struct {
	Schema                string                  `json:"schema"`
	PackID                string                  `json:"pack_id"`
	PackSHA256            string                  `json:"pack_sha256"`
	PurposeProfileID      string                  `json:"purpose_profile_id"`
	PurposeProfileSHA256  string                  `json:"purpose_profile_sha256"`
	ResolvedRevisions     map[string]string       `json:"resolved_revisions"`
	LineageManifestSHA256 string                  `json:"lineage_manifest_sha256"`
	BuildLedgerSHA256     string                  `json:"build_ledger_sha256"`
	BuildLinkageTrust     string                  `json:"build_linkage_trust"`
	BuilderAuthority      string                  `json:"builder_authority"`
	TrustBoundaryNotice   string                  `json:"trust_boundary_notice"`
	Encoders              []AttestedEncoderRecord `json:"encoders"`
	StrictOracles         []AttestedDriverRecord  `json:"strict_oracles"`
	LaxWitnesses          LaxWitnessSummary       `json:"lax_witnesses"`
	CaseCount             int                     `json:"case_count"`
	L2TranscriptCount     int                     `json:"l2_transcript_count"`
	Verified              bool                    `json:"verified"`
}

type AttestedEncoderRecord struct {
	EncoderID        string `json:"encoder_id"`
	EncoderLineageID string `json:"encoder_lineage_id"`
	LockfileSHA256   string `json:"lockfile_sha256"`
	ArtifactSHA256   string `json:"artifact_sha256"`
}

type AttestedDriverRecord struct {
	DriverID        string `json:"driver_id"`
	Mode            string `json:"mode"`
	EngineLineageID string `json:"engine_lineage_id"`
	BinarySHA256    string `json:"binary_sha256"`
	LockfileSHA256  string `json:"lockfile_sha256"`
}

type LaxWitnessSummary struct {
	StdlibSmallOrderAcceptedCases  []string `json:"stdlib_small_order_accepted_cases"`
	NonSmallOrderRSmallOrderACases []string `json:"non_small_order_r_small_order_a_cases"`
	SmallOrderREquationValidCases  []string `json:"small_order_r_equation_valid_cases"`
	DalekDefaultAcceptedCases      []string `json:"dalek_default_accepted_cases"`
	GoZIP215AcceptedCases          []string `json:"go_zip215_accepted_cases"`
}

type ExpectedRoster struct {
	Schema   string                `json:"schema"`
	Subjects []ExpectedRosterEntry `json:"subjects"`
}

type ExpectedRosterEntry struct {
	SubjectID     string `json:"subject_id"`
	SubjectRole   string `json:"subject_role"`
	RequestedMode string `json:"requested_mode"`
}

type HostFacts struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	GoVersion string `json:"go_version"`
	NumCPU    int    `json:"num_cpu"`
}

type ContainmentBudgets struct {
	PerCaseTimeoutMs   int64 `json:"per_case_timeout_ms"`
	SessionTimeoutMs   int64 `json:"session_timeout_ms"`
	MaxFrameBytes      int   `json:"max_frame_bytes"`
	MaxStderrBytes     int   `json:"max_stderr_bytes"`
	MemoryEnforced     bool  `json:"memory_enforced"`
	ProcessGroupKill   bool  `json:"process_group_kill"`
	StrictEnvAllowlist bool  `json:"strict_env_allowlist"`
}

type SubjectRunRecord struct {
	SubjectKey         string         `json:"subject_id"`
	SubjectRole        string         `json:"subject_role"`
	DriverID           string         `json:"driver_id"`
	DriverVersion      string         `json:"driver_version"`
	RequestedMode      string         `json:"requested_mode"`
	SelectedMode       string         `json:"selected_mode"`
	BinarySHA256Before string         `json:"binary_sha256_before"`
	BinarySHA256After  string         `json:"binary_sha256_after"`
	SelfReportedEngine map[string]any `json:"self_reported_engine"`
	Capabilities       []string       `json:"capabilities"`
	ExitCode           int            `json:"exit_code"`
	Signal             string         `json:"signal,omitempty"`
	TimedOut           bool           `json:"timed_out"`
	ProtocolFaultCode  string         `json:"protocol_fault_code,omitempty"`
	ProtocolFaultMsg   string         `json:"protocol_fault_msg,omitempty"`
	PeakRSSBytes       int64          `json:"peak_rss_bytes"`
	RSSNote            string         `json:"rss_note,omitempty"`
	WallElapsedMs      int64          `json:"wall_elapsed_ms"`
	StderrPreview      string         `json:"stderr_preview,omitempty"`
	StderrTruncated    bool           `json:"stderr_truncated"`
	ContainmentPassed  bool           `json:"containment_passed"`
	MemoryContainment  string         `json:"memory_containment"` // "unavailable" when memory_enforced == false
}

type RunManifest struct {
	Schema               string             `json:"schema"`
	RunID                string             `json:"run_id"`
	HarnessVersion       string             `json:"harness_version"`
	Status               string             `json:"status"`
	StagingNotice        string             `json:"staging_notice,omitempty"`
	PackID               string             `json:"pack_id"`
	PackSHA256           string             `json:"pack_sha256"`
	PurposeProfileID     string             `json:"purpose_profile_id"`
	PurposeProfileSHA256 string             `json:"purpose_profile_sha256"`
	ResolvedRevisions    map[string]string  `json:"resolved_revisions"`
	Host                 HostFacts          `json:"host"`
	Budgets              ContainmentBudgets `json:"budgets"`
	Subjects             []SubjectRunRecord `json:"subjects"`
	ObservationsFile     string             `json:"observations_file"`
	ObservationsSHA256   string             `json:"observations_sha256"`
}

type CaseObservation struct {
	SubjectKey      string `json:"subject_id"`
	Seq             int    `json:"seq"`
	CaseID          string `json:"case_id"`
	Disposition     string `json:"disposition"`
	RefusalCode     string `json:"refusal_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
	DriverElapsedNs int64  `json:"driver_elapsed_ns"`
	ParentElapsedNs int64  `json:"parent_elapsed_ns"`
	FaultCode       string `json:"fault_code,omitempty"`
}

type Diagnostic struct {
	Code       string `json:"code"`
	SubjectKey string `json:"subject_id,omitempty"`
	CaseID     string `json:"case_id,omitempty"`
	Message    string `json:"message"`
}

type SubjectVerdict struct {
	SubjectKey        string         `json:"subject_id"`
	RequestedMode     string         `json:"requested_mode"`
	TotalCases        int            `json:"total_cases"`
	ApplicableCases   int            `json:"applicable_cases"`
	PassedCases       int            `json:"passed_cases"`
	FailedCases       int            `json:"failed_cases"`
	UnsupportedCases  int            `json:"unsupported_cases"`
	MissingCases      int            `json:"missing_cases"`
	CorrectnessPassed bool           `json:"correctness_passed"`
	ContainmentPassed bool           `json:"containment_passed"`
	MemoryContainment string         `json:"memory_containment"`
	ClassPassCounts   map[string]int `json:"class_pass_counts"`
	ClassFailCounts   map[string]int `json:"class_fail_counts"`
}

type VerifyReport struct {
	Schema                 string            `json:"schema"`
	EvidenceValid          bool              `json:"evidence_valid"`
	QualificationPassed    bool              `json:"qualification_passed"`
	VerificationLevel      string            `json:"verification_level"`
	RunManifestPinned      bool              `json:"run_manifest_pinned"`
	RunOriginAuthenticated bool              `json:"run_origin_authenticated"`
	Status                 string            `json:"status"`
	StagingNotice          string            `json:"staging_notice,omitempty"`
	PackID                 string            `json:"pack_id"`
	PackSHA256             string            `json:"pack_sha256"`
	PurposeProfileID       string            `json:"purpose_profile_id"`
	PurposeProfileSHA256   string            `json:"purpose_profile_sha256"`
	ResolvedRevisions      map[string]string `json:"resolved_revisions"`
	RunManifestSHA256      string            `json:"run_manifest_sha256"`
	Subjects               []SubjectVerdict  `json:"subjects"`
	Diagnostics            []Diagnostic      `json:"diagnostics"`
}

type SummarizeReport struct {
	Schema                 string            `json:"schema"`
	EvidenceValid          bool              `json:"evidence_valid"`
	QualificationPassed    bool              `json:"qualification_passed"`
	VerificationLevel      string            `json:"verification_level"`
	RunManifestPinned      bool              `json:"run_manifest_pinned"`
	RunOriginAuthenticated bool              `json:"run_origin_authenticated"`
	Status                 string            `json:"status"`
	StagingNotice          string            `json:"staging_notice"`
	PayloadFixtureScope    string            `json:"payload_fixture_scope"`
	PackID                 string            `json:"pack_id"`
	PackSHA256             string            `json:"pack_sha256"`
	PurposeProfileID       string            `json:"purpose_profile_id"`
	PurposeProfileSHA256   string            `json:"purpose_profile_sha256"`
	ResolvedRevisions      map[string]string `json:"resolved_revisions"`
	RunManifestSHA256      string            `json:"run_manifest_sha256"`
	Correctness            map[string]any    `json:"correctness"`
	Containment            map[string]any    `json:"containment"`
	MigrationDivergence    map[string]any    `json:"migration_divergence"`
	Telemetry              map[string]any    `json:"telemetry"`
}
