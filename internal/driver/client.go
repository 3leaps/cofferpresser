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

// readBoundedLFLine reads one strictly LF-terminated ('\n') frame up to maxBytes (excluding '\n')
// without unbounded allocation. An unterminated final frame at EOF is rejected even if valid JSON.
func readBoundedLFLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		slice, err := r.ReadSlice('\n')
		if len(slice) > 0 && slice[len(slice)-1] == '\n' {
			payload := slice[:len(slice)-1]
			if len(payload) > 0 && payload[len(payload)-1] == '\r' {
				payload = payload[:len(payload)-1]
			}
			if len(out)+len(payload) > maxBytes {
				return nil, &ProtocolFault{
					Code:    "protocol-frame-oversize",
					Message: fmt.Sprintf("driver frame exceeded %d bytes", maxBytes),
				}
			}
			out = append(out, payload...)
			return out, nil
		}
		if len(out)+len(slice) > maxBytes {
			return nil, &ProtocolFault{
				Code:    "protocol-frame-oversize",
				Message: fmt.Sprintf("driver frame exceeded %d bytes", maxBytes),
			}
		}
		out = append(out, slice...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, &ProtocolFault{
					Code:    "protocol-eof-truncated",
					Message: "unterminated NDJSON frame or unexpected EOF before newline",
				}
			}
			return nil, &ProtocolFault{
				Code:    "protocol-read-error",
				Message: err.Error(),
			}
		}
	}
}

type lineResult struct {
	line []byte
	err  error
}

// effectiveBudget computes min(caseTimeout, remaining sessionDeadline), returning <= 0 if expired.
func effectiveBudget(caseTimeout time.Duration, sessionDeadline time.Time) time.Duration {
	rem := time.Until(sessionDeadline)
	if rem < caseTimeout {
		return rem
	}
	return caseTimeout
}

// RunSession supervises one subject driver across all cases in vectors, enforcing frame caps,
// bounded deadlines across writes, reads, and shutdown, selected_mode == requested_mode,
// and pre/post binary SHA-256 parity.
func RunSession(
	subjectKey string,
	subjectRole string,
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

	if subjectRole == "" {
		subjectRole = "qualification"
	}

	rec := model.SubjectRunRecord{
		SubjectKey:         subjectKey,
		SubjectRole:        subjectRole,
		RequestedMode:      requestedMode,
		BinarySHA256Before: shaBefore,
		SelfReportedEngine: map[string]any{},
		Capabilities:       []string{},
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
	sessionDeadline := time.Now().Add(time.Duration(budgets.SessionTimeoutMs) * time.Millisecond)
	caseTimeout := time.Duration(budgets.PerCaseTimeoutMs) * time.Millisecond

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

	writeBoundedJSON := func(v any, budget time.Duration) error {
		if budget <= 0 {
			return &ProtocolFault{Code: "subject-timeout", Message: "deadline expired before write"}
		}
		b, merr := json.Marshal(v)
		if merr != nil {
			return merr
		}
		b = append(b, '\n')
		errCh := make(chan error, 1)
		go func() {
			_, werr := sess.Stdin().Write(b)
			errCh <- werr
		}()
		select {
		case werr := <-errCh:
			if werr != nil {
				return &ProtocolFault{Code: "protocol-write-error", Message: werr.Error()}
			}
			return nil
		case <-time.After(budget):
			return &ProtocolFault{Code: "subject-timeout", Message: "stdin write timed out"}
		}
	}

	readBoundedWithDeadline := func(budget time.Duration) ([]byte, error) {
		if budget <= 0 {
			return nil, &ProtocolFault{Code: "subject-timeout", Message: "deadline expired before read"}
		}
		ch := make(chan lineResult, 1)
		go func() {
			b, rerr := readBoundedLFLine(reader, budgets.MaxFrameBytes)
			ch <- lineResult{line: b, err: rerr}
		}()
		select {
		case res := <-ch:
			return res.line, res.err
		case <-time.After(budget):
			return nil, &ProtocolFault{Code: "subject-timeout", Message: "stdout read timed out"}
		}
	}

	// 1. Handshake
	hsBudget := effectiveBudget(caseTimeout, sessionDeadline)
	if werr := writeBoundedJSON(Hello{
		Protocol:      ProtocolVersion,
		Type:          "hello",
		RunID:         runID,
		RequestedMode: requestedMode,
		MaxFrameBytes: budgets.MaxFrameBytes,
	}, hsBudget); werr != nil {
		var pf *ProtocolFault
		if errors.As(werr, &pf) {
			abortFault(pf.Code, pf.Message, pf.Code == "subject-timeout", true)
		} else {
			abortFault("protocol-write-error", werr.Error(), false, true)
		}
	} else {
		line, rerr := readBoundedWithDeadline(effectiveBudget(caseTimeout, sessionDeadline))
		if rerr != nil {
			var pf *ProtocolFault
			if errors.As(rerr, &pf) {
				abortFault(pf.Code, pf.Message, pf.Code == "subject-timeout", pf.Code != "protocol-eof-truncated")
			} else {
				abortFault("protocol-handshake-error", rerr.Error(), false, true)
			}
		} else {
			var ack HelloAck
			if jerr := json.Unmarshal(line, &ack); jerr != nil {
				abortFault("protocol-malformed-json", jerr.Error(), false, true)
			} else if ack.Protocol != ProtocolVersion || ack.Type != "hello_ack" {
				abortFault("protocol-handshake-error", "invalid protocol or type in hello_ack", false, true)
			} else if ack.SelectedMode != requestedMode {
				abortFault("protocol-mode-mismatch", fmt.Sprintf("selected_mode %q != requested_mode %q", ack.SelectedMode, requestedMode), false, true)
			} else {
				rec.DriverID = ack.DriverID
				rec.DriverVersion = ack.DriverVer
				rec.SelectedMode = ack.SelectedMode
				if ack.Engine != nil {
					rec.SelfReportedEngine = ack.Engine
				}
				if ack.Capabilities != nil {
					rec.Capabilities = ack.Capabilities
				}
			}
		}
	}

	// 2. Case loop (strict synchronous 1-request -> 1-response lockstep, bounded by both caseTimeout and sessionDeadline)
	if rec.ContainmentPassed {
		for idx, vec := range vectors {
			seq := idx + 1
			caseDeadline := time.Now().Add(effectiveBudget(caseTimeout, sessionDeadline))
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
			if werr := writeBoundedJSON(req, time.Until(caseDeadline)); werr != nil {
				code := "protocol-write-error"
				msg := werr.Error()
				var pf *ProtocolFault
				if errors.As(werr, &pf) {
					code = pf.Code
					msg = pf.Message
				}
				abortFault(code, msg, code == "subject-timeout", code == "subject-timeout")
				observations = append(observations, model.CaseObservation{
					SubjectKey:      subjectKey,
					Seq:             seq,
					CaseID:          vec.CaseID,
					ParentElapsedNs: time.Since(cStart).Nanoseconds(),
					FaultCode:       code,
					Detail:          msg,
				})
				break
			}

			line, rerr := readBoundedWithDeadline(time.Until(caseDeadline))
			parentNs := time.Since(cStart).Nanoseconds()
			if rerr != nil {
				code := "protocol-read-error"
				msg := rerr.Error()
				var pf *ProtocolFault
				if errors.As(rerr, &pf) {
					code = pf.Code
					msg = pf.Message
				}
				abortFault(code, msg, code == "subject-timeout", code != "protocol-eof-truncated")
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
			if jerr := json.Unmarshal(line, &cresp); jerr != nil {
				abortFault("protocol-eof-truncated", fmt.Sprintf("malformed JSON frame: %v", jerr), false, true)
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
				observations = append(observations, model.CaseObservation{
					SubjectKey:      subjectKey,
					Seq:             seq,
					CaseID:          vec.CaseID,
					ParentElapsedNs: parentNs,
					FaultCode:       "protocol-sequence-mismatch",
				})
				break
			}
			if cresp.Disposition != "accepted" && cresp.Disposition != "rejected" && cresp.Disposition != "unsupported" {
				abortFault("protocol-malformed-json", fmt.Sprintf("invalid case_response disposition %q", cresp.Disposition), false, true)
				observations = append(observations, model.CaseObservation{
					SubjectKey:      subjectKey,
					Seq:             seq,
					CaseID:          vec.CaseID,
					ParentElapsedNs: parentNs,
					FaultCode:       "protocol-malformed-json",
					Detail:          "invalid disposition",
				})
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
		}
	}

	// 3. Bounded goodbye & stdin close
	if rec.ContainmentPassed {
		gbBudget := effectiveBudget(caseTimeout, sessionDeadline)
		if gbBudget <= 0 {
			gbBudget = 200 * time.Millisecond
		}
		if werr := writeBoundedJSON(map[string]string{"type": "goodbye"}, gbBudget); werr != nil {
			abortFault("protocol-write-error", fmt.Sprintf("goodbye write failed: %v", werr), false, true)
		}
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

	if exitOut.CleanupKilled {
		parentKilled = true
		if rec.ContainmentPassed {
			rec.ContainmentPassed = false
			rec.TimedOut = true
			rec.ProtocolFaultCode = "subject-timeout"
			rec.ProtocolFaultMsg = "driver did not exit after goodbye within cleanup deadline"
		}
	}
	if exitOut.WaitDelayExpired {
		rec.ContainmentPassed = false
		if rec.ProtocolFaultCode == "" {
			rec.ProtocolFaultCode = "subject-descendant-pipe-leak"
			rec.ProtocolFaultMsg = "driver descendant retained stdio pipes open past WaitDelay after leader exit"
		}
	} else if exitOut.WaitErr != "" && rec.ContainmentPassed {
		rec.ContainmentPassed = false
		rec.ProtocolFaultCode = "subject-wait-error"
		rec.ProtocolFaultMsg = exitOut.WaitErr
	}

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
