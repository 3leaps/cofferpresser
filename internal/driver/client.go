package driver

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/3leaps/cofferpresser/internal/containment"
	"github.com/3leaps/cofferpresser/internal/model"
)

const ProtocolVersion = "cofferpresser-driver/v0"

type ProtocolFault struct {
	Code    string
	Message string
}

func (e *ProtocolFault) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

type Hello struct {
	Protocol      string `json:"protocol"`
	Type          string `json:"type"`
	RunID         string `json:"run_id"`
	RequestedMode string `json:"requested_mode"`
	MaxFrameBytes int    `json:"max_frame_bytes"`
}

type HelloAck struct {
	Protocol     string         `json:"protocol"`
	Type         string         `json:"type"`
	DriverID     string         `json:"driver_id"`
	DriverVer    string         `json:"driver_version"`
	SelectedMode string         `json:"selected_mode"`
	Engine       map[string]any `json:"engine"`
	Capabilities []string       `json:"capabilities"`
}

type CaseRequest struct {
	Type                string `json:"type"`
	Seq                 int    `json:"seq"`
	CaseID              string `json:"case_id"`
	CaseLayer           string `json:"case_layer"`
	Operation           string `json:"operation"`
	ProofSuiteID        string `json:"proof_suite_id"`
	KeyRepresentationID string `json:"key_representation_id"`
	ExpectedDomain      string `json:"expected_domain,omitempty"`
	PublicKeyHex        string `json:"public_key_hex"`
	PublicKeyDigest     string `json:"public_key_digest,omitempty"`
	TranscriptHex       string `json:"transcript_hex"`
	SignatureHex        string `json:"signature_hex,omitempty"`
	Iterations          int    `json:"iterations"`
}

type CaseResponse struct {
	Type            string `json:"type"`
	Seq             int    `json:"seq"`
	CaseID          string `json:"case_id"`
	Disposition     string `json:"disposition"`
	RefusalCode     string `json:"refusal_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
	DriverElapsedNs int64  `json:"driver_elapsed_ns"`
}

// readBoundedLine reads one LF-terminated line up to maxBytes without unbounded allocation.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		out = append(out, frag...)
		if len(out) > maxBytes {
			return nil, &ProtocolFault{
				Code:    "protocol-frame-oversize",
				Message: fmt.Sprintf("driver frame exceeded %d bytes", maxBytes),
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(out) > 0 {
					return nil, &ProtocolFault{
						Code:    "protocol-eof-truncated",
						Message: "truncated NDJSON line before newline at EOF",
					}
				}
				return nil, &ProtocolFault{
					Code:    "protocol-eof-truncated",
					Message: "unexpected EOF waiting for driver response",
				}
			}
			return nil, &ProtocolFault{
				Code:    "protocol-read-error",
				Message: err.Error(),
			}
		}
		if !isPrefix {
			return out, nil
		}
	}
}

type lineResult struct {
	line []byte
	err  error
}

// RunSession supervises one subject driver across all cases in vectors, enforcing frame caps,
// selected_mode == requested_mode, per-case and session deadlines, and pre/post binary SHA-256 parity.
func RunSession(
	subjectKey string,
	execPath string,
	args []string,
	runID string,
	requestedMode string,
	vectors []model.PackVector,
	budgets model.ContainmentBudgets,
) (model.SubjectRunRecord, []model.CaseObservation, error) {
	shaBefore, err := containment.HashRegularExecutable(execPath)
	if err != nil {
		return model.SubjectRunRecord{}, nil, err
	}

	rec := model.SubjectRunRecord{
		SubjectKey:         subjectKey,
		RequestedMode:      requestedMode,
		BinarySHA256Before: shaBefore,
		ContainmentPassed:  true,
		MemoryContainment:  "unavailable",
	}
	if budgets.MemoryEnforced {
		rec.MemoryContainment = "enforced"
	}

	sess, err := containment.SpawnIsolated(execPath, args, budgets.MaxStderrBytes)
	if err != nil {
		return model.SubjectRunRecord{}, nil, err
	}

	reader := bufio.NewReaderSize(sess.Stdout(), 64*1024)
	lineCh := make(chan lineResult, 1)
	requestRead := func() {
		go func() {
			b, rerr := readBoundedLine(reader, budgets.MaxFrameBytes)
			lineCh <- lineResult{line: b, err: rerr}
		}()
	}

	sessionDeadline := time.Now().Add(time.Duration(budgets.SessionTimeoutMs) * time.Millisecond)
	caseTimeout := time.Duration(budgets.PerCaseTimeoutMs) * time.Millisecond

	writeJSONLine := func(v any) error {
		b, merr := json.Marshal(v)
		if merr != nil {
			return merr
		}
		b = append(b, '\n')
		_, werr := sess.Stdin().Write(b)
		return werr
	}

	var observations []model.CaseObservation
	parentKilled := false

	abortFault := func(code, msg string, timedOut bool, killChild bool) {
		rec.ContainmentPassed = false
		rec.TimedOut = timedOut
		rec.ProtocolFaultCode = code
		rec.ProtocolFaultMsg = msg
		if killChild {
			parentKilled = true
			sess.KillGroup()
		}
	}

	// 1. Handshake
	if err := writeJSONLine(Hello{
		Protocol:      ProtocolVersion,
		Type:          "hello",
		RunID:         runID,
		RequestedMode: requestedMode,
		MaxFrameBytes: budgets.MaxFrameBytes,
	}); err != nil {
		abortFault("protocol-write-error", err.Error(), false, true)
	} else {
		requestRead()
		select {
		case res := <-lineCh:
			if res.err != nil {
				var pf *ProtocolFault
				if errors.As(res.err, &pf) {
					abortFault(pf.Code, pf.Message, false, pf.Code != "protocol-eof-truncated")
				} else {
					abortFault("protocol-handshake-error", res.err.Error(), false, true)
				}
			} else {
				var ack HelloAck
				if jerr := json.Unmarshal(res.line, &ack); jerr != nil {
					abortFault("protocol-malformed-json", jerr.Error(), false, true)
				} else if ack.Protocol != ProtocolVersion || ack.Type != "hello_ack" {
					abortFault("protocol-handshake-error", "invalid protocol or type in hello_ack", false, true)
				} else if ack.SelectedMode != requestedMode {
					abortFault("protocol-mode-mismatch", fmt.Sprintf("selected_mode %q != requested_mode %q", ack.SelectedMode, requestedMode), false, true)
				} else {
					rec.DriverID = ack.DriverID
					rec.DriverVersion = ack.DriverVer
					rec.SelectedMode = ack.SelectedMode
					rec.SelfReportedEngine = ack.Engine
					rec.Capabilities = ack.Capabilities
				}
			}
		case <-time.After(caseTimeout):
			abortFault("subject-timeout", "handshake timed out", true, true)
		}
	}

	// 2. Case loop
	if rec.ContainmentPassed {
		for idx, vec := range vectors {
			if time.Now().After(sessionDeadline) {
				abortFault("subject-timeout", "session deadline exceeded", true, true)
				break
			}
			seq := idx + 1
			req := CaseRequest{
				Type:                "case_request",
				Seq:                 seq,
				CaseID:              vec.CaseID,
				CaseLayer:           vec.CaseLayer,
				Operation:           vec.Operation,
				ProofSuiteID:        vec.ProofSuiteID,
				KeyRepresentationID: vec.KeyRepresentationID,
				ExpectedDomain:      vec.ExpectedDomain,
				PublicKeyHex:        vec.PublicKeyHex,
				PublicKeyDigest:     vec.PublicKeyDigest,
				TranscriptHex:       vec.TranscriptHex,
				SignatureHex:        vec.SignatureHex,
				Iterations:          1,
			}
			cStart := time.Now()
			if werr := writeJSONLine(req); werr != nil {
				abortFault("protocol-write-error", werr.Error(), false, false)
				observations = append(observations, model.CaseObservation{
					SubjectKey: subjectKey,
					Seq:        seq,
					CaseID:     vec.CaseID,
					FaultCode:  "protocol-write-error",
				})
				break
			}
			requestRead()
			select {
			case res := <-lineCh:
				parentNs := time.Since(cStart).Nanoseconds()
				if res.err != nil {
					code := "protocol-read-error"
					msg := res.err.Error()
					var pf *ProtocolFault
					if errors.As(res.err, &pf) {
						code = pf.Code
						msg = pf.Message
					}
					abortFault(code, msg, false, code != "protocol-eof-truncated")
					observations = append(observations, model.CaseObservation{
						SubjectKey:      subjectKey,
						Seq:             seq,
						CaseID:          vec.CaseID,
						ParentElapsedNs: parentNs,
						FaultCode:       code,
						Detail:          msg,
					})
					break
				}
				var cresp CaseResponse
				if jerr := json.Unmarshal(res.line, &cresp); jerr != nil {
					abortFault("protocol-eof-truncated", fmt.Sprintf("malformed JSON frame: %v", jerr), false, false)
					observations = append(observations, model.CaseObservation{
						SubjectKey:      subjectKey,
						Seq:             seq,
						CaseID:          vec.CaseID,
						ParentElapsedNs: parentNs,
						FaultCode:       "protocol-eof-truncated",
					})
					break
				}
				if cresp.Type != "case_response" || cresp.Seq != seq || cresp.CaseID != vec.CaseID {
					abortFault("protocol-sequence-mismatch", "mismatched case_response seq or case_id", false, true)
					break
				}
				observations = append(observations, model.CaseObservation{
					SubjectKey:      subjectKey,
					Seq:             seq,
					CaseID:          vec.CaseID,
					Disposition:     cresp.Disposition,
					RefusalCode:     cresp.RefusalCode,
					Detail:          cresp.Detail,
					DriverElapsedNs: cresp.DriverElapsedNs,
					ParentElapsedNs: parentNs,
				})
			case <-time.After(caseTimeout):
				parentNs := time.Since(cStart).Nanoseconds()
				abortFault("subject-timeout", fmt.Sprintf("case %s exceeded %v", vec.CaseID, caseTimeout), true, true)
				observations = append(observations, model.CaseObservation{
					SubjectKey:      subjectKey,
					Seq:             seq,
					CaseID:          vec.CaseID,
					ParentElapsedNs: parentNs,
					FaultCode:       "subject-timeout",
				})
			}
			if !rec.ContainmentPassed {
				break
			}
		}
	}

	// 3. Clean goodbye if still healthy
	if rec.ContainmentPassed {
		_ = writeJSONLine(map[string]string{"type": "goodbye"})
		_ = sess.Stdin().Close()
	}

	exitOut := sess.WaitAndCleanup(2 * time.Second)
	rec.ExitCode = exitOut.ExitCode
	rec.Signal = exitOut.Signal
	rec.PeakRSSBytes = exitOut.PeakRSSBytes
	rec.RSSNote = exitOut.RSSNote
	rec.WallElapsedMs = exitOut.WallElapsedMs
	rec.StderrPreview = exitOut.StderrPreview
	rec.StderrTruncated = exitOut.StderrTruncated

	// Classify genuine child signal crashes (SIGABRT, SIGSEGV, etc.) distinctly from parent-initiated SIGKILL.
	if !parentKilled && !rec.TimedOut && exitOut.Signal != "" {
		rec.ContainmentPassed = false
		rec.ProtocolFaultCode = "subject-crashed-signal"
		rec.ProtocolFaultMsg = "driver terminated by signal: " + exitOut.Signal
		if len(observations) > 0 && observations[len(observations)-1].FaultCode != "" {
			observations[len(observations)-1].FaultCode = "subject-crashed-signal"
		}
	} else if rec.ContainmentPassed && exitOut.ExitCode != 0 {
		rec.ContainmentPassed = false
		rec.ProtocolFaultCode = "subject-nonzero-exit"
		rec.ProtocolFaultMsg = fmt.Sprintf("driver exited with code %d", exitOut.ExitCode)
	}

	shaAfter, err := containment.HashRegularExecutable(execPath)
	if err != nil {
		rec.ContainmentPassed = false
		rec.ProtocolFaultCode = "binary-digest-drift-unrecorded"
		rec.ProtocolFaultMsg = err.Error()
	} else {
		rec.BinarySHA256After = shaAfter
		if shaAfter != shaBefore {
			rec.ContainmentPassed = false
			rec.ProtocolFaultCode = "binary-digest-drift-unrecorded"
			rec.ProtocolFaultMsg = "driver binary sha256 mutated during run"
		}
	}

	return rec, observations, nil
}
