package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

var driverVersion = "0.1.1"

const (
	protocolVersion = "cofferpresser-driver/v0"
	driverID        = "go-ed25519"

	edwards25519PinnedVer     = "v1.1.0"
	ed25519ConsensusPinnedVer = "v0.2.0"

	acceptedSuite  = "urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0"
	acceptedKeyRep = "urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0"

	modeStrict = "ed25519-rfc8032-strict"
	modeStdlib = "ed25519-go-stdlib"
	modeZIP215 = "ed25519-zip215"
)

type helloMsg struct {
	Protocol      string `json:"protocol"`
	Type          string `json:"type"`
	RunID         string `json:"run_id"`
	RequestedMode string `json:"requested_mode"`
	MaxFrameBytes int    `json:"max_frame_bytes"`
}

type engineInfo struct {
	LibraryName      string `json:"library_name"`
	LibraryVersion   string `json:"library_version"`
	CurveBackend     string `json:"curve_backend"`
	NativeLineage    string `json:"native_lineage"`
	AccelerationPath string `json:"acceleration_path"`
	Toolchain        string `json:"toolchain"`
}

func depVersion(modulePath, fallback string) string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
		for _, dep := range bi.Deps {
			if dep != nil && dep.Path == modulePath && dep.Version != "" && dep.Version != "(devel)" {
				return dep.Version
			}
		}
	}
	return fallback
}

func engineForMode(mode string) engineInfo {
	edVer := depVersion("filippo.io/edwards25519", edwards25519PinnedVer)
	libName := "crypto/ed25519+filippo.io/edwards25519"
	libVer := runtime.Version() + "+" + edVer
	switch mode {
	case modeStdlib:
		libName = "crypto/ed25519"
		libVer = runtime.Version()
	case modeZIP215:
		libName = "github.com/hdevalence/ed25519consensus"
		libVer = depVersion("github.com/hdevalence/ed25519consensus", ed25519ConsensusPinnedVer)
	}
	return engineInfo{
		LibraryName:      libName,
		LibraryVersion:   libVer,
		CurveBackend:     "filippo.io/edwards25519/" + edVer,
		NativeLineage:    "go-edwards25519",
		AccelerationPath: "pure-go-64bit",
		Toolchain:        runtime.Version(),
	}
}

type helloAck struct {
	Protocol     string     `json:"protocol"`
	Type         string     `json:"type"`
	DriverID     string     `json:"driver_id"`
	DriverVer    string     `json:"driver_version"`
	SelectedMode string     `json:"selected_mode"`
	Engine       engineInfo `json:"engine"`
	Capabilities []string   `json:"capabilities"`
}

type caseRequest struct {
	Type                string `json:"type"`
	Seq                 int    `json:"seq"`
	CaseID              string `json:"case_id"`
	CaseLayer           string `json:"case_layer"`
	Operation           string `json:"operation"`
	ProofSuiteID        string `json:"proof_suite_id"`
	KeyRepresentationID string `json:"key_representation_id"`
	ExpectedDomain      string `json:"expected_domain"`
	PublicKeyHex        string `json:"public_key_hex"`
	PublicKeyDigest     string `json:"public_key_digest"`
	TranscriptHex       string `json:"transcript_hex"`
	SignatureHex        string `json:"signature_hex"`
	Iterations          int    `json:"iterations"`
}

type caseResponse struct {
	Type            string `json:"type"`
	Seq             int    `json:"seq"`
	CaseID          string `json:"case_id"`
	Disposition     string `json:"disposition"`
	RefusalCode     string `json:"refusal_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
	DriverElapsedNs int64  `json:"driver_elapsed_ns"`
}

type strictL2Envelope struct {
	Domain              string
	ProofSuiteID        string
	KeyRepresentationID string
	PublicKeyDigest     string
}

// parseStrictL2Envelope requires msgBytes to be a JSON object carrying strict string values
// (not null/missing/non-string) for domain, proof_suite_id, key_representation_id, and public_key_digest.
func parseStrictL2Envelope(msgBytes []byte) (strictL2Envelope, bool) {
	var raw map[string]any
	if err := json.Unmarshal(msgBytes, &raw); err != nil || raw == nil {
		return strictL2Envelope{}, false
	}
	getStr := func(k string) (string, bool) {
		v, exists := raw[k]
		if !exists || v == nil {
			return "", false
		}
		s, ok := v.(string)
		return s, ok
	}
	dom, okDom := getStr("domain")
	if !okDom || dom == "" {
		return strictL2Envelope{}, false
	}
	suite, _ := getStr("proof_suite_id")
	keyRep, _ := getStr("key_representation_id")
	pkDig, _ := getStr("public_key_digest")
	return strictL2Envelope{
		Domain:              dom,
		ProofSuiteID:        suite,
		KeyRepresentationID: keyRep,
		PublicKeyDigest:     pkDig,
	}, true
}

func computePublicKeyDigest(keyRepID string, pubkey []byte) string {
	h := sha256.New()
	h.Write([]byte("3leaps-public-key-digest-v0\x00"))
	h.Write([]byte(keyRepID))
	h.Write([]byte{0x00})
	h.Write(pubkey)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func sha512Sum(parts ...[]byte) [64]byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

func isCanonicalNonSmallOrderPoint(b []byte) (bool, string) {
	if len(b) != 32 {
		return false, "public key length != 32"
	}
	// SetBytes rejects off-curve points; recompressing via pt.Bytes() rejects both y >= p
	// and RFC 8032 §5.1.3 non-canonical -0 (x == 0 with sign bit 1: y = 1 or y = p - 1).
	pt, err := edwards25519.NewIdentityPoint().SetBytes(b)
	if err != nil || !bytes.Equal(pt.Bytes(), b) {
		return false, "non-canonical or off-curve point"
	}
	cof := new(edwards25519.Point).MultByCofactor(pt)
	if cof.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false, "small-order point ([8]P == identity)"
	}
	return true, ""
}

func evaluateCase(mode string, req caseRequest) caseResponse {
	start := time.Now()
	resp := caseResponse{
		Type:   "case_response",
		Seq:    req.Seq,
		CaseID: req.CaseID,
	}
	finish := func(disp, code, detail string) caseResponse {
		resp.Disposition = disp
		resp.RefusalCode = code
		resp.Detail = detail
		resp.DriverElapsedNs = time.Since(start).Nanoseconds()
		return resp
	}

	if req.Operation != "verify-detached" && req.Operation != "decode-public-key" {
		return finish("unsupported", "unsupported-operation", "operation not supported")
	}

	// Precedence Step 1: Request suite and key-representation pins.
	if req.Operation == "verify-detached" && req.ProofSuiteID != acceptedSuite {
		return finish("rejected", "unsupported-crypto-suite", "unaccepted proof_suite_id")
	}
	if req.KeyRepresentationID != acceptedKeyRep {
		return finish("rejected", "unsupported-key-representation", "unaccepted key_representation_id")
	}

	// Precedence Step 2 (Layer-2): Decode signed envelope, verify domain == expected_domain,
	// and bind signed proof_suite_id and key_representation_id to request context.
	var l2Env strictL2Envelope
	var msgBytes []byte
	if req.CaseLayer == "L2" {
		var err error
		msgBytes, err = hex.DecodeString(req.TranscriptHex)
		if err != nil {
			return finish("rejected", "domain-mismatch", "invalid L2 transcript hex")
		}
		var ok bool
		l2Env, ok = parseStrictL2Envelope(msgBytes)
		if !ok {
			return finish("rejected", "domain-mismatch", "invalid L2 envelope JSON or missing domain")
		}
		if l2Env.Domain != req.ExpectedDomain {
			return finish("rejected", "domain-mismatch", "transcript.domain != expected_domain")
		}
		if req.Operation == "verify-detached" && l2Env.ProofSuiteID != req.ProofSuiteID {
			return finish("rejected", "unsupported-crypto-suite", "signed transcript.proof_suite_id != request proof_suite_id")
		}
		if l2Env.KeyRepresentationID != req.KeyRepresentationID {
			return finish("rejected", "unsupported-key-representation", "signed transcript.key_representation_id != request key_representation_id")
		}
	}

	// Precedence Step 3: Public key representation check (evaluated BEFORE signature or L1 message hex).
	pkBytes, err := hex.DecodeString(req.PublicKeyHex)
	if err != nil || len(pkBytes) != 32 {
		return finish("rejected", "key-malformed", "public key length != 32")
	}

	switch mode {
	case modeStrict:
		if ok, reason := isCanonicalNonSmallOrderPoint(pkBytes); !ok {
			return finish("rejected", "key-malformed", reason)
		}
	case modeStdlib:
		if _, err := edwards25519.NewIdentityPoint().SetBytes(pkBytes); err != nil {
			return finish("rejected", "key-malformed", "go stdlib SetBytes rejected A")
		}
	case modeZIP215:
		if _, err := edwards25519.NewIdentityPoint().SetBytes(pkBytes); err != nil {
			return finish("rejected", "key-malformed", "ZIP-215 SetBytes rejected off-curve A")
		}
	}

	if req.Operation == "decode-public-key" {
		return finish("accepted", "", "")
	}

	// Precedence Step 4 (Layer-2): Require non-empty signed public_key_digest AND sideband public_key_digest
	// to both equal the computed domain-separated digest (no empty-string exemption).
	if req.CaseLayer == "L2" {
		expectedDigest := computePublicKeyDigest(req.KeyRepresentationID, pkBytes)
		if req.PublicKeyDigest != expectedDigest || l2Env.PublicKeyDigest != expectedDigest {
			return finish("rejected", "public-key-digest-mismatch", "public_key_digest mismatch or missing in signed envelope")
		}
	}

	// Precedence Step 5: Signature length check.
	sigBytes, err := hex.DecodeString(req.SignatureHex)
	if err != nil || len(sigBytes) != 64 {
		return finish("rejected", "proof-malformed", "signature length != 64")
	}

	// Precedence Step 6: Decode L1 message bytes and evaluate R, S, and verification equation.
	if req.CaseLayer != "L2" {
		msgBytes, err = hex.DecodeString(req.TranscriptHex)
		if err != nil {
			return finish("rejected", "proof-invalid", "invalid L1 transcript hex")
		}
	}

	iters := req.Iterations
	if iters < 1 {
		iters = 1
	}

	verifyStart := time.Now()
	var verified bool
	var failDetail string
	for i := 0; i < iters; i++ {
		switch mode {
		case modeStrict:
			if ok, reason := isCanonicalNonSmallOrderPoint(sigBytes[:32]); !ok {
				verified = false
				failDetail = "R invalid: " + reason
				break
			}
			if _, err := edwards25519.NewScalar().SetCanonicalBytes(sigBytes[32:]); err != nil {
				verified = false
				failDetail = "S >= L"
				break
			}
			verified = ed25519.Verify(pkBytes, msgBytes, sigBytes)
			if !verified {
				failDetail = "equation mismatch"
			}
		case modeStdlib:
			verified = ed25519.Verify(pkBytes, msgBytes, sigBytes)
			if !verified {
				failDetail = "stdlib Verify returned false"
			}
		case modeZIP215:
			verified = ed25519consensus.Verify(pkBytes, msgBytes, sigBytes)
			if !verified {
				failDetail = "ed25519consensus Verify returned false"
			}
		}
	}
	elapsed := time.Since(verifyStart).Nanoseconds()
	resp.DriverElapsedNs = elapsed
	if !verified {
		resp.Disposition = "rejected"
		resp.RefusalCode = "proof-invalid"
		resp.Detail = failDetail
		return resp
	}
	resp.Disposition = "accepted"
	return resp
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--scratch-sign" || os.Args[1] == "--scratch-sign-mixed-r" || os.Args[1] == "--scratch-sign-small-r" || os.Args[1] == "--scratch-sign-neg-zero-r") {
		var in struct {
			SeedHex    string `json:"seed_hex"`
			MessageHex string `json:"message_hex"`
		}
		if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
			fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
			os.Exit(2)
		}
		seed, err := hex.DecodeString(in.SeedHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			fmt.Fprintln(os.Stderr, "invalid 32-byte seed")
			os.Exit(2)
		}
		msg, err := hex.DecodeString(in.MessageHex)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid message hex")
			os.Exit(2)
		}
		if os.Args[1] == "--scratch-sign-small-r" || os.Args[1] == "--scratch-sign-neg-zero-r" {
			// Construct honest prime-order A = [s]B and R = I (canonical 01..00 for small-r, or RFC 8032 §5.1.3 -0 01..80 for neg-zero-r),
			// with S = SHA-512(R_bytes||A||M)*s mod L so [S]B == R + [k]A holds algebraically.
			sScalar, err := edwards25519.NewScalar().SetUniformBytes(append(append([]byte{}, seed...), seed...))
			if err != nil {
				os.Exit(2)
			}
			A := new(edwards25519.Point).ScalarBaseMult(sScalar)
			rBytes := append([]byte{}, edwards25519.NewIdentityPoint().Bytes()...)
			if os.Args[1] == "--scratch-sign-neg-zero-r" {
				rBytes[31] |= 0x80
			}
			kHash := sha512Sum(rBytes, A.Bytes(), msg)
			kScalar, _ := edwards25519.NewScalar().SetUniformBytes(kHash[:])
			S := new(edwards25519.Scalar).Multiply(kScalar, sScalar)
			sig := append(append([]byte{}, rBytes...), S.Bytes()...)
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
				"public_key_hex": hex.EncodeToString(A.Bytes()),
				"signature_hex":  hex.EncodeToString(sig),
			})
			return
		}
		if os.Args[1] == "--scratch-sign-mixed-r" {
			sScalar, err := edwards25519.NewScalar().SetUniformBytes(append(append([]byte{}, seed...), seed...))
			if err != nil {
				os.Exit(2)
			}
			rSeed := sha256.Sum256(append([]byte("mixed-r-nonce\x00"), seed...))
			rScalar, err := edwards25519.NewScalar().SetUniformBytes(append(rSeed[:], rSeed[:]...))
			if err != nil {
				os.Exit(2)
			}
			A := new(edwards25519.Point).ScalarBaseMult(sScalar)
			t2Bytes, _ := hex.DecodeString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
			t2, _ := edwards25519.NewIdentityPoint().SetBytes(t2Bytes)
			R := new(edwards25519.Point).Add(new(edwards25519.Point).ScalarBaseMult(rScalar), t2)

			kHash := sha512Sum(R.Bytes(), A.Bytes(), msg)
			kScalar, _ := edwards25519.NewScalar().SetUniformBytes(kHash[:])
			S := new(edwards25519.Scalar).MultiplyAdd(kScalar, sScalar, rScalar)
			sig := append(append([]byte{}, R.Bytes()...), S.Bytes()...)
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
				"public_key_hex": hex.EncodeToString(A.Bytes()),
				"signature_hex":  hex.EncodeToString(sig),
			})
			return
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		sig := ed25519.Sign(priv, msg)
		out := map[string]string{
			"public_key_hex": hex.EncodeToString(pub),
			"signature_hex":  hex.EncodeToString(sig),
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 512*1024)
	enc := json.NewEncoder(os.Stdout)

	if !scanner.Scan() {
		os.Exit(1)
	}
	var hello helloMsg
	if err := json.Unmarshal(scanner.Bytes(), &hello); err != nil || hello.Protocol != protocolVersion || hello.Type != "hello" {
		fmt.Fprintln(os.Stderr, "invalid hello handshake")
		os.Exit(2)
	}
	mode := hello.RequestedMode
	if mode != modeStrict && mode != modeStdlib && mode != modeZIP215 {
		fmt.Fprintf(os.Stderr, "unsupported requested_mode: %s\n", mode)
		os.Exit(2)
	}

	ack := helloAck{
		Protocol:     protocolVersion,
		Type:         "hello_ack",
		DriverID:     driverID,
		DriverVer:    driverVersion,
		SelectedMode: mode,
		Engine:       engineForMode(mode),
		Capabilities: []string{
			"op:verify-detached",
			"op:decode-public-key",
			"key-rep:" + acceptedKeyRep,
			"proof-suite:" + acceptedSuite,
		},
	}
	if err := enc.Encode(ack); err != nil {
		os.Exit(1)
	}

	for scanner.Scan() {
		line := scanner.Bytes()
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			fmt.Fprintf(os.Stderr, "malformed request JSON: %v\n", err)
			os.Exit(2)
		}
		if probe.Type == "goodbye" {
			return
		}
		if probe.Type != "case_request" {
			fmt.Fprintf(os.Stderr, "unexpected message type: %s\n", probe.Type)
			os.Exit(2)
		}
		var req caseRequest
		if err := json.Unmarshal(line, &req); err != nil {
			fmt.Fprintf(os.Stderr, "malformed case_request: %v\n", err)
			os.Exit(2)
		}
		resp := evaluateCase(mode, req)
		if err := enc.Encode(resp); err != nil {
			os.Exit(1)
		}
	}
}
