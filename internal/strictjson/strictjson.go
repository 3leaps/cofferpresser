package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/3leaps/cofferpresser/internal/model"
)

const (
	MaxDocumentBytes = 4 * 1024 * 1024  // 4 MiB max single JSON document
	MaxStreamBytes   = 32 * 1024 * 1024 // 32 MiB max NDJSON stream file
	MaxNestingDepth  = 16               // Maximum object/array nesting depth
)

// ReadBoundedFile reads path up to maxBytes, failing closed before allocating unbounded memory on oversized files.
func ReadBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes >= math.MaxInt64 {
		return nil, fmt.Errorf("invalid file read ceiling %d", maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, serr := f.Stat(); serr == nil && info.Mode().IsRegular() && info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds %d byte ceiling", path, info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte ceiling", path, maxBytes)
	}
	return data, nil
}

// IsSHA256Prefixed reports whether s matches ^sha256:[0-9a-f]{64}$.
func IsSHA256Prefixed(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != 71 {
		return false
	}
	for i := 7; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ParseExactObject parses data into an exact case-sensitive JSON object DOM while rejecting:
// - documents exceeding MaxDocumentBytes or MaxNestingDepth,
// - invalid UTF-8 or invalid/trailing JSON bytes (including trailing '}' or ']'),
// - duplicate object keys at any depth,
// - JSON null values at any depth.
func ParseExactObject(data []byte) (map[string]any, error) {
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("JSON document size %d exceeds %d byte limit", len(data), MaxDocumentBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in JSON input")
	}
	if !json.Valid(data) {
		return nil, errors.New("malformed JSON syntax or trailing bytes")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var trail []string
	val, err := readValue(dec, 0, &trail)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected trailing JSON token %v (err=%v)", tok, err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("root JSON value must be an object")
	}
	return obj, nil
}

func formatTrail(trail []string) string {
	if len(trail) == 0 {
		return "$"
	}
	return "$." + strings.Join(trail, ".")
}

func readValue(dec *json.Decoder, depth int, trail *[]string) (any, error) {
	if depth > MaxNestingDepth {
		return nil, fmt.Errorf("%s: JSON nesting depth exceeds limit %d", formatTrail(*trail), MaxNestingDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", formatTrail(*trail), err)
	}
	if tok == nil {
		return nil, fmt.Errorf("%s: null value is forbidden", formatTrail(*trail))
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			if depth+1 > MaxNestingDepth {
				return nil, fmt.Errorf("%s: JSON nesting depth exceeds limit %d", formatTrail(*trail), MaxNestingDepth)
			}
			out := make(map[string]any)
			for dec.More() {
				ktok, kerr := dec.Token()
				if kerr != nil {
					return nil, fmt.Errorf("%s: read key: %w", formatTrail(*trail), kerr)
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("%s: object key must be string", formatTrail(*trail))
				}
				if _, dup := out[key]; dup {
					return nil, fmt.Errorf("%s: duplicate object key %q", formatTrail(*trail), key)
				}
				*trail = append(*trail, key)
				elem, verr := readValue(dec, depth+1, trail)
				*trail = (*trail)[:len(*trail)-1]
				if verr != nil {
					return nil, verr
				}
				out[key] = elem
			}
			endTok, eerr := dec.Token()
			if eerr != nil || endTok != json.Delim('}') {
				return nil, fmt.Errorf("%s: expected closing '}'", formatTrail(*trail))
			}
			return out, nil
		case '[':
			if depth+1 > MaxNestingDepth {
				return nil, fmt.Errorf("%s: JSON nesting depth exceeds limit %d", formatTrail(*trail), MaxNestingDepth)
			}
			out := make([]any, 0)
			idx := 0
			for dec.More() {
				*trail = append(*trail, strconv.Itoa(idx))
				elem, verr := readValue(dec, depth+1, trail)
				*trail = (*trail)[:len(*trail)-1]
				if verr != nil {
					return nil, verr
				}
				out = append(out, elem)
				idx++
			}
			endTok, eerr := dec.Token()
			if eerr != nil || endTok != json.Delim(']') {
				return nil, fmt.Errorf("%s: expected closing ']'", formatTrail(*trail))
			}
			return out, nil
		default:
			return nil, fmt.Errorf("%s: unexpected delimiter %q", formatTrail(*trail), v)
		}
	case string, bool, json.Number:
		return v, nil
	default:
		return nil, fmt.Errorf("%s: unsupported token type %T", formatTrail(*trail), tok)
	}
}

type objCheck struct {
	m    map[string]any
	path string
	err  error
}

func newObjCheck(m map[string]any, path string, allowedKeys []string) *objCheck {
	c := &objCheck{m: m, path: path}
	allowed := make(map[string]bool, len(allowedKeys))
	for _, k := range allowedKeys {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			c.err = fmt.Errorf("%s: unknown or non-canonical property %q", path, k)
			return c
		}
	}
	return c
}

func (c *objCheck) reqStr(key string, minLen int) string {
	if c.err != nil {
		return ""
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required string %q", c.path, key)
		return ""
	}
	s, ok := v.(string)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected string, got %T", c.path, key, v)
		return ""
	}
	if len(s) < minLen || (minLen > 0 && strings.TrimSpace(s) == "") {
		c.err = fmt.Errorf("%s.%s: string must have length >= %d and not be blank", c.path, key, minLen)
		return ""
	}
	return s
}

func (c *objCheck) optStr(key string, minLenWhenPresent int) (string, bool) {
	if c.err != nil {
		return "", false
	}
	v, ok := c.m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected string, got %T", c.path, key, v)
		return "", false
	}
	if len(s) < minLenWhenPresent || (minLenWhenPresent > 0 && strings.TrimSpace(s) == "") {
		c.err = fmt.Errorf("%s.%s: optional string when present must have length >= %d", c.path, key, minLenWhenPresent)
		return "", false
	}
	return s, true
}

func (c *objCheck) reqSHA256(key string) string {
	s := c.reqStr(key, 71)
	if c.err == nil && !IsSHA256Prefixed(s) {
		c.err = fmt.Errorf("%s.%s: invalid sha256 digest %q", c.path, key, s)
	}
	return s
}

func (c *objCheck) reqBool(key string) bool {
	if c.err != nil {
		return false
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required boolean %q", c.path, key)
		return false
	}
	b, ok := v.(bool)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected boolean, got %T", c.path, key, v)
		return false
	}
	return b
}

func (c *objCheck) reqInt64(key string, minVal int64) int64 {
	if c.err != nil {
		return 0
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required integer %q", c.path, key)
		return 0
	}
	num, ok := v.(json.Number)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected integer, got %T", c.path, key, v)
		return 0
	}
	iv, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		c.err = fmt.Errorf("%s.%s: invalid int64 %q: %w", c.path, key, num.String(), err)
		return 0
	}
	if iv < minVal {
		c.err = fmt.Errorf("%s.%s: %d < minimum %d", c.path, key, iv, minVal)
		return 0
	}
	return iv
}

func (c *objCheck) reqInt(key string, minVal int) int {
	iv := c.reqInt64(key, int64(minVal))
	if c.err == nil && (iv > math.MaxInt || iv < math.MinInt) {
		c.err = fmt.Errorf("%s.%s: integer out of range", c.path, key)
		return 0
	}
	return int(iv)
}

func (c *objCheck) reqUint64(key string) uint64 {
	if c.err != nil {
		return 0
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required uint64 %q", c.path, key)
		return 0
	}
	num, ok := v.(json.Number)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected uint64 integer, got %T", c.path, key, v)
		return 0
	}
	uv, err := strconv.ParseUint(num.String(), 10, 64)
	if err != nil {
		c.err = fmt.Errorf("%s.%s: invalid uint64 %q: %w", c.path, key, num.String(), err)
		return 0
	}
	return uv
}

func (c *objCheck) reqObj(key string) map[string]any {
	if c.err != nil {
		return nil
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required object %q", c.path, key)
		return nil
	}
	om, ok := v.(map[string]any)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected object, got %T", c.path, key, v)
		return nil
	}
	return om
}

func (c *objCheck) reqArr(key string, minItems int) []any {
	if c.err != nil {
		return nil
	}
	v, ok := c.m[key]
	if !ok {
		c.err = fmt.Errorf("%s: missing required array %q", c.path, key)
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		c.err = fmt.Errorf("%s.%s: expected array, got %T", c.path, key, v)
		return nil
	}
	if len(arr) < minItems {
		c.err = fmt.Errorf("%s.%s: array length %d < minItems %d", c.path, key, len(arr), minItems)
		return nil
	}
	return arr
}

func DecodePackManifest(data []byte) (model.PackManifest, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.PackManifest{}, err
	}
	c := newObjCheck(root, "pack_manifest", []string{
		"schema", "pack_id", "pack_tier", "suite", "seed", "status", "staging_notice",
		"payload_fixture_scope", "purpose_profile_id", "purpose_profile_sha256",
		"resolved_revisions", "upstream_provenance_sha256", "vectors_file",
		"vectors_sha256", "case_count", "class_counts", "pack_sha256",
	})
	var m model.PackManifest
	m.Schema = c.reqStr("schema", 1)
	m.PackID = c.reqStr("pack_id", 1)
	m.PackTier = c.reqStr("pack_tier", 1)
	m.Suite = c.reqStr("suite", 1)
	m.Seed = c.reqUint64("seed")
	m.Status = c.reqStr("status", 1)
	m.StagingNotice, _ = c.optStr("staging_notice", 1)
	m.PayloadFixtureScope = c.reqStr("payload_fixture_scope", 1)
	m.PurposeProfileID = c.reqStr("purpose_profile_id", 1)
	m.PurposeProfileSHA256 = c.reqSHA256("purpose_profile_sha256")
	rawRevs := c.reqObj("resolved_revisions")
	m.UpstreamProvenanceSHA256 = c.reqSHA256("upstream_provenance_sha256")
	m.VectorsFile = c.reqStr("vectors_file", 1)
	m.VectorsSHA256 = c.reqSHA256("vectors_sha256")
	m.CaseCount = c.reqInt("case_count", 0)
	rawClasses := c.reqObj("class_counts")
	m.PackSHA256 = c.reqSHA256("pack_sha256")
	if c.err != nil {
		return model.PackManifest{}, c.err
	}

	if len(rawRevs) == 0 {
		return model.PackManifest{}, errors.New("pack_manifest.resolved_revisions must not be empty")
	}
	m.ResolvedRevisions = make(map[string]string, len(rawRevs))
	for k, v := range rawRevs {
		s, ok := v.(string)
		if strings.TrimSpace(k) == "" || !ok || !IsSHA256Prefixed(s) {
			return model.PackManifest{}, fmt.Errorf("pack_manifest.resolved_revisions[%q]: invalid sha256 value", k)
		}
		m.ResolvedRevisions[k] = s
	}

	m.ClassCounts = make(map[string]int, len(rawClasses))
	for k, v := range rawClasses {
		num, ok := v.(json.Number)
		if strings.TrimSpace(k) == "" || !ok {
			return model.PackManifest{}, fmt.Errorf("pack_manifest.class_counts[%q]: expected integer", k)
		}
		iv, err := strconv.ParseInt(num.String(), 10, 64)
		if err != nil || iv < 1 || iv > math.MaxInt {
			return model.PackManifest{}, fmt.Errorf("pack_manifest.class_counts[%q]: count must be >= 1", k)
		}
		m.ClassCounts[k] = int(iv)
	}
	return m, nil
}

func DecodePackVector(data []byte) (model.PackVector, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.PackVector{}, err
	}
	c := newObjCheck(root, "pack_vector", []string{
		"case_id", "case_class", "case_layer", "operation", "source_id", "source_case_ref",
		"proof_suite_id", "key_representation_id", "expected_domain", "public_key_hex",
		"public_key_digest", "transcript_hex", "signature_hex", "expected_disposition",
		"expected_refusal_code", "fixture_scope", "notes",
	})
	var v model.PackVector
	v.CaseID = c.reqStr("case_id", 1)
	v.CaseClass = c.reqStr("case_class", 1)
	v.CaseLayer = c.reqStr("case_layer", 1)
	v.Operation = c.reqStr("operation", 1)
	v.SourceID = c.reqStr("source_id", 1)
	v.SourceCaseRef = c.reqStr("source_case_ref", 1)
	v.ProofSuiteID = c.reqStr("proof_suite_id", 0)
	v.KeyRepresentationID = c.reqStr("key_representation_id", 1)
	v.ExpectedDomain, _ = c.optStr("expected_domain", 1)
	v.PublicKeyHex = c.reqStr("public_key_hex", 0)
	v.PublicKeyDigest, _ = c.optStr("public_key_digest", 1)
	v.TranscriptHex = c.reqStr("transcript_hex", 0)
	v.SignatureHex = c.reqStr("signature_hex", 0)
	v.ExpectedDisposition = c.reqStr("expected_disposition", 1)
	v.ExpectedRefusalCode, _ = c.optStr("expected_refusal_code", 1)
	v.FixtureScope, _ = c.optStr("fixture_scope", 1)
	v.Notes, _ = c.optStr("notes", 0)
	if c.err != nil {
		return model.PackVector{}, c.err
	}
	if v.Operation == "verify-detached" && strings.TrimSpace(v.ProofSuiteID) == "" {
		return model.PackVector{}, fmt.Errorf("pack_vector %q: verify-detached requires non-empty proof_suite_id", v.CaseID)
	}
	if v.CaseLayer == "L2" {
		if strings.TrimSpace(v.ExpectedDomain) == "" {
			return model.PackVector{}, fmt.Errorf("pack_vector %q: L2 case requires non-empty expected_domain", v.CaseID)
		}
	}
	return v, nil
}

func DecodeRunManifest(data []byte) (model.RunManifest, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.RunManifest{}, err
	}
	c := newObjCheck(root, "run_manifest", []string{
		"schema", "run_id", "harness_version", "status", "staging_notice",
		"pack_id", "pack_sha256", "purpose_profile_id", "purpose_profile_sha256",
		"resolved_revisions", "host", "budgets", "subjects",
		"observations_file", "observations_sha256",
	})
	var rm model.RunManifest
	rm.Schema = c.reqStr("schema", 1)
	rm.RunID = c.reqStr("run_id", 1)
	rm.HarnessVersion = c.reqStr("harness_version", 1)
	rm.Status = c.reqStr("status", 1)
	rm.StagingNotice, _ = c.optStr("staging_notice", 1)
	rm.PackID = c.reqStr("pack_id", 1)
	rm.PackSHA256 = c.reqSHA256("pack_sha256")
	rm.PurposeProfileID = c.reqStr("purpose_profile_id", 1)
	rm.PurposeProfileSHA256 = c.reqSHA256("purpose_profile_sha256")
	rawRevs := c.reqObj("resolved_revisions")
	rawHost := c.reqObj("host")
	rawBudgets := c.reqObj("budgets")
	rawSubjects := c.reqArr("subjects", 1)
	rm.ObservationsFile = c.reqStr("observations_file", 1)
	rm.ObservationsSHA256 = c.reqSHA256("observations_sha256")
	if c.err != nil {
		return model.RunManifest{}, c.err
	}

	rm.ResolvedRevisions = make(map[string]string, len(rawRevs))
	for k, v := range rawRevs {
		s, ok := v.(string)
		if strings.TrimSpace(k) == "" || !ok || !IsSHA256Prefixed(s) {
			return model.RunManifest{}, fmt.Errorf("run_manifest.resolved_revisions[%q]: invalid sha256 value", k)
		}
		rm.ResolvedRevisions[k] = s
	}

	hc := newObjCheck(rawHost, "run_manifest.host", []string{"goos", "goarch", "go_version", "num_cpu"})
	rm.Host = model.HostFacts{
		GOOS:      hc.reqStr("goos", 1),
		GOARCH:    hc.reqStr("goarch", 1),
		GoVersion: hc.reqStr("go_version", 1),
		NumCPU:    hc.reqInt("num_cpu", 1),
	}
	if hc.err != nil {
		return model.RunManifest{}, hc.err
	}

	bc := newObjCheck(rawBudgets, "run_manifest.budgets", []string{
		"per_case_timeout_ms", "session_timeout_ms", "max_frame_bytes", "max_stderr_bytes",
		"memory_enforced", "process_group_kill", "strict_env_allowlist",
	})
	rm.Budgets = model.ContainmentBudgets{
		PerCaseTimeoutMs:   bc.reqInt64("per_case_timeout_ms", math.MinInt64),
		SessionTimeoutMs:   bc.reqInt64("session_timeout_ms", math.MinInt64),
		MaxFrameBytes:      bc.reqInt("max_frame_bytes", math.MinInt),
		MaxStderrBytes:     bc.reqInt("max_stderr_bytes", math.MinInt),
		MemoryEnforced:     bc.reqBool("memory_enforced"),
		ProcessGroupKill:   bc.reqBool("process_group_kill"),
		StrictEnvAllowlist: bc.reqBool("strict_env_allowlist"),
	}
	if bc.err != nil {
		return model.RunManifest{}, bc.err
	}

	rm.Subjects = make([]model.SubjectRunRecord, 0, len(rawSubjects))
	for i, elem := range rawSubjects {
		sm, ok := elem.(map[string]any)
		if !ok {
			return model.RunManifest{}, fmt.Errorf("run_manifest.subjects[%d]: expected object", i)
		}
		sc := newObjCheck(sm, fmt.Sprintf("run_manifest.subjects[%d]", i), []string{
			"subject_id", "subject_role", "driver_id", "driver_version",
			"requested_mode", "selected_mode", "binary_sha256_before", "binary_sha256_after",
			"self_reported_engine", "capabilities", "exit_code", "signal",
			"timed_out", "protocol_fault_code", "protocol_fault_msg",
			"peak_rss_bytes", "rss_note", "wall_elapsed_ms",
			"stderr_preview", "stderr_truncated", "containment_passed", "memory_containment",
		})
		var rec model.SubjectRunRecord
		rec.SubjectKey = sc.reqStr("subject_id", 1)
		rec.SubjectRole = sc.reqStr("subject_role", 1)
		rec.DriverID = sc.reqStr("driver_id", 0)
		rec.DriverVersion = sc.reqStr("driver_version", 0)
		rec.RequestedMode = sc.reqStr("requested_mode", 1)
		rec.SelectedMode = sc.reqStr("selected_mode", 0)
		rec.BinarySHA256Before = sc.reqSHA256("binary_sha256_before")
		rec.BinarySHA256After = sc.reqStr("binary_sha256_after", 0)
		rawEng := sc.reqObj("self_reported_engine")
		rawCaps := sc.reqArr("capabilities", 0)
		rec.ExitCode = sc.reqInt("exit_code", math.MinInt)
		rec.Signal, _ = sc.optStr("signal", 1)
		rec.TimedOut = sc.reqBool("timed_out")
		rec.ProtocolFaultCode, _ = sc.optStr("protocol_fault_code", 1)
		rec.ProtocolFaultMsg, _ = sc.optStr("protocol_fault_msg", 1)
		rec.PeakRSSBytes = sc.reqInt64("peak_rss_bytes", 0)
		rec.RSSNote, _ = sc.optStr("rss_note", 1)
		rec.WallElapsedMs = sc.reqInt64("wall_elapsed_ms", 0)
		rec.StderrPreview, _ = sc.optStr("stderr_preview", 0)
		rec.StderrTruncated = sc.reqBool("stderr_truncated")
		rec.ContainmentPassed = sc.reqBool("containment_passed")
		rec.MemoryContainment = sc.reqStr("memory_containment", 1)
		if sc.err != nil {
			return model.RunManifest{}, sc.err
		}
		if rec.BinarySHA256After != "" && !IsSHA256Prefixed(rec.BinarySHA256After) {
			return model.RunManifest{}, fmt.Errorf("run_manifest.subjects[%d].binary_sha256_after: invalid sha256 digest %q", i, rec.BinarySHA256After)
		}
		rec.SelfReportedEngine = rawEng
		rec.Capabilities = make([]string, 0, len(rawCaps))
		for ci, cv := range rawCaps {
			cs, ok := cv.(string)
			if !ok || strings.TrimSpace(cs) == "" {
				return model.RunManifest{}, fmt.Errorf("run_manifest.subjects[%d].capabilities[%d]: expected non-empty string", i, ci)
			}
			rec.Capabilities = append(rec.Capabilities, cs)
		}
		rm.Subjects = append(rm.Subjects, rec)
	}
	return rm, nil
}

func DecodeExpectedRoster(data []byte) (model.ExpectedRoster, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.ExpectedRoster{}, err
	}
	c := newObjCheck(root, "expected_roster", []string{"schema", "subjects"})
	var r model.ExpectedRoster
	r.Schema = c.reqStr("schema", 1)
	rawSubs := c.reqArr("subjects", 1)
	if c.err != nil {
		return model.ExpectedRoster{}, c.err
	}
	if r.Schema != "cofferpresser/expected-roster/v0" {
		return model.ExpectedRoster{}, fmt.Errorf("invalid expected roster schema %q", r.Schema)
	}
	r.Subjects = make([]model.ExpectedRosterEntry, 0, len(rawSubs))
	for i, elem := range rawSubs {
		sm, ok := elem.(map[string]any)
		if !ok {
			return model.ExpectedRoster{}, fmt.Errorf("expected_roster.subjects[%d]: expected object", i)
		}
		sc := newObjCheck(sm, fmt.Sprintf("expected_roster.subjects[%d]", i), []string{"subject_id", "subject_role", "requested_mode"})
		ent := model.ExpectedRosterEntry{
			SubjectID:     sc.reqStr("subject_id", 1),
			SubjectRole:   sc.reqStr("subject_role", 1),
			RequestedMode: sc.reqStr("requested_mode", 1),
		}
		if sc.err != nil {
			return model.ExpectedRoster{}, sc.err
		}
		if ent.SubjectRole != "qualification" && ent.SubjectRole != "migration-baseline" {
			return model.ExpectedRoster{}, fmt.Errorf("expected_roster.subjects[%d]: invalid subject_role %q", i, ent.SubjectRole)
		}
		r.Subjects = append(r.Subjects, ent)
	}
	return r, nil
}

func DecodeCaseObservation(data []byte) (model.CaseObservation, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.CaseObservation{}, err
	}
	c := newObjCheck(root, "case_observation", []string{
		"subject_id", "seq", "case_id", "disposition", "refusal_code",
		"detail", "driver_elapsed_ns", "parent_elapsed_ns", "fault_code",
	})
	var ob model.CaseObservation
	ob.SubjectKey = c.reqStr("subject_id", 1)
	ob.Seq = c.reqInt("seq", 1)
	ob.CaseID = c.reqStr("case_id", 1)
	ob.Disposition = c.reqStr("disposition", 0)
	ob.RefusalCode, _ = c.optStr("refusal_code", 1)
	ob.Detail, _ = c.optStr("detail", 0)
	ob.DriverElapsedNs = c.reqInt64("driver_elapsed_ns", 0)
	ob.ParentElapsedNs = c.reqInt64("parent_elapsed_ns", 0)
	ob.FaultCode, _ = c.optStr("fault_code", 1)
	if c.err != nil {
		return model.CaseObservation{}, c.err
	}
	return ob, nil
}

func DecodePurposeProfile(data []byte) (model.PurposeProfile, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.PurposeProfile{}, err
	}
	c := newObjCheck(root, "purpose_profile", []string{
		"schema", "purpose_profile_id", "status", "staging_notice",
		"payload_fixture_scope", "accepted_key_representations",
		"accepted_proof_suites", "accepted_domains",
	})
	var pp model.PurposeProfile
	pp.Schema = c.reqStr("schema", 1)
	pp.PurposeProfileID = c.reqStr("purpose_profile_id", 1)
	pp.Status = c.reqStr("status", 1)
	pp.StagingNotice, _ = c.optStr("staging_notice", 1)
	pp.PayloadFixtureScope = c.reqStr("payload_fixture_scope", 1)
	rawKeyReps := c.reqObj("accepted_key_representations")
	rawSuites := c.reqObj("accepted_proof_suites")
	rawDomains := c.reqArr("accepted_domains", 1)
	if c.err != nil {
		return model.PurposeProfile{}, c.err
	}

	parseBindings := func(m map[string]any, label string) (map[string]model.RevisionBinding, error) {
		if len(m) == 0 {
			return nil, fmt.Errorf("%s must not be empty", label)
		}
		out := make(map[string]model.RevisionBinding, len(m))
		for k, v := range m {
			if strings.TrimSpace(k) == "" {
				return nil, fmt.Errorf("%s: empty key", label)
			}
			bm, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%q]: expected object", label, k)
			}
			bc := newObjCheck(bm, fmt.Sprintf("%s[%q]", label, k), []string{"descriptor_path", "revision_sha256"})
			bind := model.RevisionBinding{
				DescriptorPath: bc.reqStr("descriptor_path", 1),
				RevisionSHA256: bc.reqSHA256("revision_sha256"),
			}
			if bc.err != nil {
				return nil, bc.err
			}
			out[k] = bind
		}
		return out, nil
	}

	var berr error
	if pp.AcceptedKeyReps, berr = parseBindings(rawKeyReps, "purpose_profile.accepted_key_representations"); berr != nil {
		return model.PurposeProfile{}, berr
	}
	if pp.AcceptedProofSuites, berr = parseBindings(rawSuites, "purpose_profile.accepted_proof_suites"); berr != nil {
		return model.PurposeProfile{}, berr
	}
	pp.AcceptedDomains = make([]string, 0, len(rawDomains))
	for i, dv := range rawDomains {
		ds, ok := dv.(string)
		if !ok || strings.TrimSpace(ds) == "" {
			return model.PurposeProfile{}, fmt.Errorf("purpose_profile.accepted_domains[%d]: expected non-empty string", i)
		}
		pp.AcceptedDomains = append(pp.AcceptedDomains, ds)
	}
	return pp, nil
}

func DecodeLineageManifest(data []byte) (model.LineageManifest, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.LineageManifest{}, err
	}
	c := newObjCheck(root, "lineage_manifest", []string{"schema", "encoders", "drivers"})
	var lm model.LineageManifest
	lm.Schema = c.reqStr("schema", 1)
	rawEncs := c.reqObj("encoders")
	rawDrvs := c.reqObj("drivers")
	if c.err != nil {
		return model.LineageManifest{}, c.err
	}
	if lm.Schema != "cofferpresser/lineage-manifest/v0" {
		return model.LineageManifest{}, fmt.Errorf("invalid lineage manifest schema %q", lm.Schema)
	}
	if len(rawEncs) == 0 || len(rawDrvs) == 0 {
		return model.LineageManifest{}, errors.New("lineage_manifest encoders and drivers must be non-empty")
	}

	lm.Encoders = make(map[string]model.EncoderLineageSpec, len(rawEncs))
	for k, v := range rawEncs {
		if strings.TrimSpace(k) == "" {
			return model.LineageManifest{}, errors.New("lineage_manifest.encoders: empty key")
		}
		em, ok := v.(map[string]any)
		if !ok {
			return model.LineageManifest{}, fmt.Errorf("lineage_manifest.encoders[%q]: expected object", k)
		}
		ec := newObjCheck(em, fmt.Sprintf("lineage_manifest.encoders[%q]", k), []string{
			"encoder_lineage_id", "kind", "artifact_path", "lockfile_or_pin_path",
			"lockfile_sha256", "dependency_pin", "authoring_eligible",
		})
		spec := model.EncoderLineageSpec{
			EncoderLineageID:  ec.reqStr("encoder_lineage_id", 1),
			Kind:              ec.reqStr("kind", 1),
			ArtifactPath:      ec.reqStr("artifact_path", 1),
			LockfileOrPinPath: ec.reqStr("lockfile_or_pin_path", 1),
			LockfileSHA256:    ec.reqSHA256("lockfile_sha256"),
			DependencyPin:     ec.reqStr("dependency_pin", 1),
			AuthoringEligible: ec.reqBool("authoring_eligible"),
		}
		if ec.err != nil {
			return model.LineageManifest{}, ec.err
		}
		lm.Encoders[k] = spec
	}

	lm.Drivers = make(map[string]model.DriverLineageSpec, len(rawDrvs))
	for k, v := range rawDrvs {
		if strings.TrimSpace(k) == "" {
			return model.LineageManifest{}, errors.New("lineage_manifest.drivers: empty key")
		}
		dm, ok := v.(map[string]any)
		if !ok {
			return model.LineageManifest{}, fmt.Errorf("lineage_manifest.drivers[%q]: expected object", k)
		}
		dc := newObjCheck(dm, fmt.Sprintf("lineage_manifest.drivers[%q]", k), []string{
			"engine_lineage_id", "source_dir", "lockfile_path", "lockfile_sha256",
			"backend_pins", "cargo_features", "legacy_compatibility_off", "authoring_eligible",
		})
		var spec model.DriverLineageSpec
		spec.EngineLineageID = dc.reqStr("engine_lineage_id", 1)
		spec.SourceDir = dc.reqStr("source_dir", 1)
		spec.LockfilePath = dc.reqStr("lockfile_path", 1)
		spec.LockfileSHA256 = dc.reqSHA256("lockfile_sha256")
		rawPins := dc.reqArr("backend_pins", 1)
		spec.LegacyCompatOff = dc.reqBool("legacy_compatibility_off")
		spec.AuthoringEligible = dc.reqBool("authoring_eligible")
		if dc.err != nil {
			return model.LineageManifest{}, dc.err
		}
		spec.BackendPins = make([]string, 0, len(rawPins))
		for i, pv := range rawPins {
			ps, ok := pv.(string)
			if !ok || strings.TrimSpace(ps) == "" {
				return model.LineageManifest{}, fmt.Errorf("lineage_manifest.drivers[%q].backend_pins[%d]: expected string", k, i)
			}
			spec.BackendPins = append(spec.BackendPins, ps)
		}
		if cfRaw, hasCF := dm["cargo_features"]; hasCF {
			cfArr, ok := cfRaw.([]any)
			if !ok {
				return model.LineageManifest{}, fmt.Errorf("lineage_manifest.drivers[%q].cargo_features: expected array", k)
			}
			for i, fv := range cfArr {
				fs, ok := fv.(string)
				if !ok || strings.TrimSpace(fs) == "" {
					return model.LineageManifest{}, fmt.Errorf("lineage_manifest.drivers[%q].cargo_features[%d]: expected string", k, i)
				}
				spec.CargoFeatures = append(spec.CargoFeatures, fs)
			}
		}
		lm.Drivers[k] = spec
	}
	return lm, nil
}

func DecodeBuildLedger(data []byte) (model.BuildLedger, error) {
	root, err := ParseExactObject(data)
	if err != nil {
		return model.BuildLedger{}, err
	}
	c := newObjCheck(root, "build_ledger", []string{
		"schema", "build_linkage_trust", "builder_authority",
		"trust_boundary_notice", "lineage_manifest_sha256", "binaries",
	})
	var bl model.BuildLedger
	bl.Schema = c.reqStr("schema", 1)
	bl.BuildLinkageTrust = c.reqStr("build_linkage_trust", 1)
	bl.BuilderAuthority = c.reqStr("builder_authority", 1)
	bl.TrustBoundaryNotice = c.reqStr("trust_boundary_notice", 1)
	bl.LineageManifestSHA256 = c.reqSHA256("lineage_manifest_sha256")
	rawBins := c.reqObj("binaries")
	if c.err != nil {
		return model.BuildLedger{}, c.err
	}
	if bl.Schema != "cofferpresser/build-ledger/v0" {
		return model.BuildLedger{}, fmt.Errorf("invalid build ledger schema %q", bl.Schema)
	}
	if bl.BuildLinkageTrust != model.BuildLinkageTrustedBuilderAssertion {
		return model.BuildLedger{}, fmt.Errorf("unsupported build_linkage_trust %q", bl.BuildLinkageTrust)
	}
	if len(rawBins) == 0 {
		return model.BuildLedger{}, errors.New("build_ledger.binaries must not be empty")
	}
	bl.Binaries = make(map[string]model.BuiltArtifact, len(rawBins))
	for k, v := range rawBins {
		if strings.TrimSpace(k) == "" {
			return model.BuildLedger{}, errors.New("build_ledger.binaries: empty key")
		}
		bm, ok := v.(map[string]any)
		if !ok {
			return model.BuildLedger{}, fmt.Errorf("build_ledger.binaries[%q]: expected object", k)
		}
		bc := newObjCheck(bm, fmt.Sprintf("build_ledger.binaries[%q]", k), []string{
			"driver_id", "source_dir", "binary_sha256", "lockfile_path", "lockfile_sha256",
		})
		art := model.BuiltArtifact{
			DriverID:       bc.reqStr("driver_id", 1),
			SourceDir:      bc.reqStr("source_dir", 1),
			BinarySHA256:   bc.reqSHA256("binary_sha256"),
			LockfilePath:   bc.reqStr("lockfile_path", 1),
			LockfileSHA256: bc.reqSHA256("lockfile_sha256"),
		}
		if bc.err != nil {
			return model.BuildLedger{}, bc.err
		}
		if art.DriverID != k {
			return model.BuildLedger{}, fmt.Errorf("build_ledger.binaries[%q]: driver_id %q != key", k, art.DriverID)
		}
		bl.Binaries[k] = art
	}
	return bl, nil
}
