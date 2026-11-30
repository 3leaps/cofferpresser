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
	"time"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

const (
	protocolVersion = "cofferpresser-driver/v0"
	driverID        = "go-ed25519"
	driverVersion   = "0.1.0"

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

type envelopeProbe struct {
	Domain          string `json:"domain"`
	PublicKeyDigest string `json:"public_key_digest"`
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
	// Explicit -0 guard in addition to SetBytes canonical check.
	isNegZero := b[31] == 0x80
	for i := 0; i < 31 && isNegZero; i++ {
		if b[i] != 0 {
			isNegZero = false
		}
	}
	if isNegZero {
		return false, "non-canonical -0 encoding"
	}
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

	// Precedence Step 1: Suite and key-representation pins.
	if req.Operation == "verify-detached" && req.ProofSuiteID != acceptedSuite {
		return finish("rejected", "unsupported-crypto-suite", "unaccepted proof_suite_id")
	}
	if req.KeyRepresentationID != acceptedKeyRep {
		return finish("rejected", "unsupported-key-representation", "unaccepted key_representation_id")
	}

	msgBytes, err := hex.DecodeString(req.TranscriptHex)
	if err != nil {
		return finish("rejected", "proof-malformed", "invalid transcript hex")
	}

	// Precedence Step 2: Signed transcript.domain == expected_domain on Layer-2 cases.
	var env envelopeProbe
	if req.CaseLayer == "L2" {
		if err := json.Unmarshal(msgBytes, &env); err != nil {
			return finish("rejected", "domain-mismatch", "invalid L2 envelope JSON")
		}
		if env.Domain != req.ExpectedDomain {
			return finish("rejected", "domain-mismatch", "transcript.domain != expected_domain")
		}
	}

	// Precedence Step 3: Public key representation check.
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
		// Go stdlib rejects off-curve / non-canonical A via SetBytes, but allows small-order A.
		if _, err := edwards25519.NewIdentityPoint().SetBytes(pkBytes); err != nil {
			return finish("rejected", "key-malformed", "go stdlib SetBytes rejected A")
		}
	case modeZIP215:
		// ZIP-215 allows non-canonical y >= p and -0 if y mod p is on-curve; ed25519consensus checks on-curve during Verify.
	}

	if req.Operation == "decode-public-key" {
		return finish("accepted", "", "")
	}

	// Precedence Step 4: public_key_digest check on Layer-2 cases.
	if req.CaseLayer == "L2" {
		expectedDigest := computePublicKeyDigest(req.KeyRepresentationID, pkBytes)
		if req.PublicKeyDigest != expectedDigest || (env.PublicKeyDigest != "" && env.PublicKeyDigest != expectedDigest) {
			return finish("rejected", "public-key-digest-mismatch", "public_key_digest mismatch")
		}
	}

	// Precedence Step 5: Signature length check.
	sigBytes, err := hex.DecodeString(req.SignatureHex)
	if err != nil || len(sigBytes) != 64 {
		return finish("rejected", "proof-malformed", "signature length != 64")
	}

	iters := req.Iterations
	if iters < 1 {
		iters = 1
	}

	// Precedence Step 6: Signature point R, scalar S, and verification equation.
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
	// Optional scratch-only deterministic sign helper for L2 / mixed-R authoring (reads hex seed on stdin, never files in git).
	if len(os.Args) == 2 && (os.Args[1] == "--scratch-sign" || os.Args[1] == "--scratch-sign-mixed-r") {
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
		if os.Args[1] == "--scratch-sign-mixed-r" {
			// Construct A = [s]B (canonical non-small-order), R = [r]B + T_2 (order-2 torsion), S = (r + SHA-512(R||A||M)*s) mod L.
			// Accepted by ZIP-215 ([8][S]B == [8]R + [8][k]A), rejected as proof-invalid by strict/cofactorless ([S]B != R + [k]A).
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

	libName := "crypto/ed25519+filippo.io/edwards25519"
	if mode == modeZIP215 {
		libName = "github.com/hdevalence/ed25519consensus"
	}
	ack := helloAck{
		Protocol:     protocolVersion,
		Type:         "hello_ack",
		DriverID:     driverID,
		DriverVer:    driverVersion,
		SelectedMode: mode,
		Engine: engineInfo{
			LibraryName:      libName,
			LibraryVersion:   runtime.Version(),
			CurveBackend:     "filippo.io/edwards25519/v1.1.0",
			NativeLineage:    "go-edwards25519",
			AccelerationPath: "pure-go-64bit",
			Toolchain:        runtime.Version(),
		},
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
