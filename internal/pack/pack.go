package pack

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/3leaps/canonprims/canon"
	"github.com/3leaps/cofferpresser/internal/containment"
	"github.com/3leaps/cofferpresser/internal/driver"
	"github.com/3leaps/cofferpresser/internal/model"
	"github.com/3leaps/cofferpresser/internal/oracle"
	"github.com/3leaps/cofferpresser/internal/strictjson"
)

const (
	SuiteEd25519Strict = "urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0"
	KeyRepEd25519Raw   = "urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0"

	DomainEvaluator = "3leaps.identity-evidence.evaluator.v0"
	DomainSession   = "3leaps.identity-evidence.local-process-session.v0"
	DomainRequest   = "3leaps.identity-evidence.request-proof.v0"

	// Ed25519 basepoint B compressed little-endian 32 bytes (prime order L, so [8]B != I).
	ed25519BasepointHex = "5866666666666666666666666666666666666666666666666666666666666666"
	// Ed25519 identity point I (order 1, [8]I == I).
	ed25519IdentityHex = "0100000000000000000000000000000000000000000000000000000000000000"
	// Canonical order-4 torsion point (x, 0) with sign bit 1 (y == 0, x != 0, [4]P == I).
	ed25519Order4Sign1Hex = "0000000000000000000000000000000000000000000000000000000000000080"
	// RFC 8032 §5.1.3 non-canonical -0 encodings (x == 0 with sign bit 1: y == 1 and y == p - 1).
	ed25519NegZeroY1Hex       = "0100000000000000000000000000000000000000000000000000000000000080"
	ed25519NegZeroYPMinus1Hex = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	// Non-canonical y == p (2^255 - 19 = ed ff ... ff 7f).
	ed25519FieldPrimeHex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	// Non-canonical y == 3 + p < 2^255 (f0 ff ... ff 7f; [8]P != I so !is_weak() holds when reduced mod p).
	ed25519NonSmallOrderY3PlusPHex = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	// Off-curve y = 2 (02 00 ... 00 is not on Ed25519 curve).
	ed25519OffCurveHex = "0200000000000000000000000000000000000000000000000000000000000000"
	// Group order L = 2^252 + 27742317777372353535851937790883648493 in little-endian 32 bytes.
	ed25519OrderLHex = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
	// Canonical scalar S = 1 in little-endian 32 bytes.
	scalarOneHex  = "0100000000000000000000000000000000000000000000000000000000000000"
	scalarZeroHex = "0000000000000000000000000000000000000000000000000000000000000000"
)

func SHA256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func MapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func ComputePublicKeyDigest(keyRepID string, pubkey []byte) string {
	h := sha256.New()
	h.Write([]byte("3leaps-public-key-digest-v0\x00"))
	h.Write([]byte(keyRepID))
	h.Write([]byte{0x00})
	h.Write(pubkey)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// LoadAndVerifyPurposeProfile loads purpose-profile.v0.json, computes its sha256, and verifies
// every referenced descriptor file exists under repoRoot and matches its pinned revision_sha256.
func LoadAndVerifyPurposeProfile(repoRoot, purposePath, expectedSHA string) (model.PurposeProfile, string, map[string]string, error) {
	raw, err := strictjson.ReadBoundedFile(purposePath, strictjson.MaxDocumentBytes)
	if err != nil {
		return model.PurposeProfile{}, "", nil, err
	}
	actualSHA := SHA256Prefixed(raw)
	if expectedSHA != "" && actualSHA != expectedSHA {
		return model.PurposeProfile{}, "", nil, fmt.Errorf("purpose-profile-mismatch: expected %s, got %s", expectedSHA, actualSHA)
	}
	pp, err := strictjson.DecodePurposeProfile(raw)
	if err != nil {
		return model.PurposeProfile{}, "", nil, fmt.Errorf("purpose-profile-mismatch: %w", err)
	}
	if pp.Schema != "cofferpresser/purpose-profile/v0" {
		return model.PurposeProfile{}, "", nil, fmt.Errorf("invalid purpose profile schema: %q", pp.Schema)
	}
	resolved := make(map[string]string)
	for id, bind := range pp.AcceptedKeyReps {
		descBytes, rerr := strictjson.ReadBoundedFile(filepath.Join(repoRoot, bind.DescriptorPath), strictjson.MaxDocumentBytes)
		if rerr != nil {
			return model.PurposeProfile{}, "", nil, fmt.Errorf("read key-rep descriptor %s: %w", bind.DescriptorPath, rerr)
		}
		if got := SHA256Prefixed(descBytes); got != bind.RevisionSHA256 {
			return model.PurposeProfile{}, "", nil, fmt.Errorf("purpose-profile-mismatch: descriptor %s sha256 %s != %s", bind.DescriptorPath, got, bind.RevisionSHA256)
		}
		resolved[id] = bind.RevisionSHA256
	}
	for id, bind := range pp.AcceptedProofSuites {
		descBytes, rerr := strictjson.ReadBoundedFile(filepath.Join(repoRoot, bind.DescriptorPath), strictjson.MaxDocumentBytes)
		if rerr != nil {
			return model.PurposeProfile{}, "", nil, fmt.Errorf("read proof-suite descriptor %s: %w", bind.DescriptorPath, rerr)
		}
		if got := SHA256Prefixed(descBytes); got != bind.RevisionSHA256 {
			return model.PurposeProfile{}, "", nil, fmt.Errorf("purpose-profile-mismatch: descriptor %s sha256 %s != %s", bind.DescriptorPath, got, bind.RevisionSHA256)
		}
		resolved[id] = bind.RevisionSHA256
	}
	return pp, actualSHA, resolved, nil
}

type upstreamProvenance struct {
	Schema  string `json:"schema"`
	Sources []struct {
		ID        string `json:"id"`
		LocalFile string `json:"local_file"`
		SHA256    string `json:"sha256"`
	} `json:"sources"`
}

type rfcKATDoc struct {
	Vectors []struct {
		CaseID       string `json:"case_id"`
		PublicKeyHex string `json:"public_key_hex"`
		MessageHex   string `json:"message_hex"`
		SignatureHex string `json:"signature_hex"`
	} `json:"vectors"`
}

type zip215Doc struct {
	Vectors []struct {
		Index        int    `json:"index"`
		CaseID       string `json:"case_id"`
		PublicKeyHex string `json:"public_key_hex"`
		MessageHex   string `json:"message_hex"`
		SignatureHex string `json:"signature_hex"`
	} `json:"vectors"`
}

type wycheproofDoc struct {
	TestGroups []struct {
		PublicKey struct {
			Pk string `json:"pk"`
		} `json:"publicKey"`
		Tests []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Msg     string   `json:"msg"`
			Sig     string   `json:"sig"`
			Result  string   `json:"result"`
			Flags   []string `json:"flags"`
		} `json:"tests"`
	} `json:"testGroups"`
}

// DualEncodeJCS runs BOTH 3leaps/canonprims (Encoder A) and scripts/jcs_encoder_py.py (Encoder B)
// under bounded subprocess supervision and requires exact byte-for-byte identity.
func DualEncodeJCS(rawJSON []byte, pyScriptPath string) ([]byte, error) {
	outA, err := canon.Canonicalize(canon.JCS, rawJSON, canon.DefaultLimits())
	if err != nil {
		return nil, fmt.Errorf("canonprims JCS failed: %w", err)
	}
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		return nil, fmt.Errorf("locate python3 for JCS encoder: %w", err)
	}
	absScript, err := filepath.Abs(pyScriptPath)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "cofferpresser-jcs-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	maxOut := len(rawJSON)*2 + containment.DefaultMaxFrameBytes
	outB, err := containment.RunBoundedCommand(
		tmpDir,
		[]string{"HOME=" + tmpDir, "TMPDIR=" + tmpDir, "LC_ALL=C", "PYTHONUTF8=1"},
		pyBin,
		[]string{absScript},
		rawJSON,
		maxOut,
		containment.DefaultMaxStderrBytes,
		5*time.Second,
	)
	if err != nil {
		return nil, fmt.Errorf("python JCS encoder failed: %w", err)
	}
	if !bytes.Equal(outA, outB) {
		return nil, fmt.Errorf("dual JCS encoder byte mismatch:\ncanonprims=%s\npython=%s", string(outA), string(outB))
	}
	return outA, nil
}

// dualScratchSignMode derives an ephemeral deterministic 32-byte seed strictly in memory inside an isolated
// non-git physical scratch directory, invokes BOTH Go and Rust drivers under bounded process-group supervision,
// verifies byte-identical (public_key_hex, signature_hex), and writes ZERO seed/private files anywhere.
func dualScratchSignMode(scratchDir, goDriver, rustDriver, modeFlag string, seed uint64, label string, message []byte) (pubHex, sigHex string, err error) {
	physScratch, err := containment.ResolveNonGitScratchDir(scratchDir)
	if err != nil {
		return "", "", err
	}
	var seedPreimage [8]byte
	binary.LittleEndian.PutUint64(seedPreimage[:], seed)
	h := sha256.New()
	h.Write([]byte("cofferpresser-ephemeral-authoring-seed-v0\x00"))
	h.Write(seedPreimage[:])
	h.Write([]byte{0x00})
	h.Write([]byte(label))
	ephemeralSeedHex := hex.EncodeToString(h.Sum(nil))
	reqBytes, _ := json.Marshal(map[string]string{
		"seed_hex":    ephemeralSeedHex,
		"message_hex": hex.EncodeToString(message),
	})

	callSigner := func(binPath string) (string, string, error) {
		if _, herr := containment.HashRegularExecutable(binPath); herr != nil {
			return "", "", herr
		}
		outBytes, rerr := containment.RunBoundedCommand(
			physScratch,
			[]string{"HOME=" + physScratch, "TMPDIR=" + physScratch, "LC_ALL=C"},
			binPath,
			[]string{modeFlag},
			reqBytes,
			containment.DefaultMaxFrameBytes,
			containment.DefaultMaxStderrBytes,
			5*time.Second,
		)
		if rerr != nil {
			return "", "", fmt.Errorf("scratch-sign %s failed: %w", filepath.Base(binPath), rerr)
		}
		var parsed struct {
			PublicKeyHex string `json:"public_key_hex"`
			SignatureHex string `json:"signature_hex"`
		}
		if err := json.Unmarshal(outBytes, &parsed); err != nil {
			return "", "", err
		}
		return parsed.PublicKeyHex, parsed.SignatureHex, nil
	}

	pkA, sigA, err := callSigner(goDriver)
	if err != nil {
		return "", "", err
	}
	pkB, sigB, err := callSigner(rustDriver)
	if err != nil {
		return "", "", err
	}
	if pkA != pkB || sigA != sigB {
		return "", "", fmt.Errorf("dual signer mismatch on %s", label)
	}
	return pkA, sigA, nil
}

func dualScratchSign(scratchDir, goDriver, rustDriver string, seed uint64, label string, message []byte) (pubHex, sigHex string, err error) {
	return dualScratchSignMode(scratchDir, goDriver, rustDriver, "--scratch-sign", seed, label, message)
}

func flipBitHex(hexStr string, byteIdx int, bitMask byte) string {
	b, err := hex.DecodeString(hexStr)
	if err != nil || byteIdx >= len(b) {
		return hexStr
	}
	b[byteIdx] ^= bitMask
	return hex.EncodeToString(b)
}

type GenerateOptions struct {
	RepoRoot       string
	UpstreamDir    string
	PurposePath    string
	PyEncoderPath  string
	GoDriverPath   string
	RustDriverPath string
	ScratchDir     string
	Seed           uint64
	Tier           string // "full-qualification" or "curated-candidate"
	OutDir         string
}

// Generate deterministically builds either the full Wave 1 qualification pack or the ~31-vector
// curated candidate pack with zero private keys or seeds written to disk.
func Generate(opts GenerateOptions) (model.PackManifest, error) {
	if opts.Tier != "full-qualification" && opts.Tier != "curated-candidate" {
		return model.PackManifest{}, fmt.Errorf("invalid pack tier: %q", opts.Tier)
	}
	pp, ppSHA, resolvedRevs, err := LoadAndVerifyPurposeProfile(opts.RepoRoot, opts.PurposePath, "")
	if err != nil {
		return model.PackManifest{}, err
	}

	provPath := filepath.Join(opts.UpstreamDir, "PROVENANCE.json")
	provBytes, err := strictjson.ReadBoundedFile(provPath, strictjson.MaxDocumentBytes)
	if err != nil {
		return model.PackManifest{}, err
	}
	provSHA := SHA256Prefixed(provBytes)
	var prov upstreamProvenance
	if err := json.Unmarshal(provBytes, &prov); err != nil {
		return model.PackManifest{}, err
	}
	for _, src := range prov.Sources {
		sb, rerr := strictjson.ReadBoundedFile(filepath.Join(opts.UpstreamDir, src.LocalFile), strictjson.MaxStreamBytes)
		if rerr != nil {
			return model.PackManifest{}, rerr
		}
		if got := SHA256Prefixed(sb); got != src.SHA256 {
			return model.PackManifest{}, fmt.Errorf("upstream file %s sha256 %s != pinned %s", src.LocalFile, got, src.SHA256)
		}
	}

	var rfcDoc rfcKATDoc
	if b, err := strictjson.ReadBoundedFile(filepath.Join(opts.UpstreamDir, "rfc8032_kat_public.json"), strictjson.MaxDocumentBytes); err != nil {
		return model.PackManifest{}, err
	} else if err := json.Unmarshal(b, &rfcDoc); err != nil {
		return model.PackManifest{}, err
	}

	var zipDoc zip215Doc
	if b, err := strictjson.ReadBoundedFile(filepath.Join(opts.UpstreamDir, "zip215_consensus_vectors.json"), strictjson.MaxDocumentBytes); err != nil {
		return model.PackManifest{}, err
	} else if err := json.Unmarshal(b, &zipDoc); err != nil {
		return model.PackManifest{}, err
	}

	var wpDoc wycheproofDoc
	if b, err := strictjson.ReadBoundedFile(filepath.Join(opts.UpstreamDir, "wycheproof_ed25519_test.json"), strictjson.MaxStreamBytes); err != nil {
		return model.PackManifest{}, err
	} else if err := json.Unmarshal(b, &wpDoc); err != nil {
		return model.PackManifest{}, err
	}

	// Prepare isolated non-git scratch root for ephemeral L2 dual-signing.
	scratchRoot := opts.ScratchDir
	createdScratch := false
	if scratchRoot == "" {
		scratchRoot, err = os.MkdirTemp("", "cofferpresser-scratch-*")
		if err != nil {
			return model.PackManifest{}, err
		}
		createdScratch = true
	} else {
		if err := containment.VerifyNotInsideGit(scratchRoot); err != nil {
			return model.PackManifest{}, err
		}
		if err := os.MkdirAll(scratchRoot, 0o700); err != nil {
			return model.PackManifest{}, err
		}
	}
	if createdScratch {
		defer os.RemoveAll(scratchRoot)
	}
	physScratch, err := containment.ResolveNonGitScratchDir(scratchRoot)
	if err != nil {
		return model.PackManifest{}, err
	}
	scratchRoot = physScratch

	if len(rfcDoc.Vectors) < 3 {
		return model.PackManifest{}, fmt.Errorf("upstream rfc8032_kat_public.json requires >= 3 vectors, got %d", len(rfcDoc.Vectors))
	}
	for idx, kv := range rfcDoc.Vectors {
		pkb, pkErr := hex.DecodeString(kv.PublicKeyHex)
		sigb, sigErr := hex.DecodeString(kv.SignatureHex)
		_, msgErr := hex.DecodeString(kv.MessageHex)
		if kv.CaseID == "" || pkErr != nil || len(pkb) != 32 || sigErr != nil || len(sigb) != 64 || msgErr != nil {
			return model.PackManifest{}, fmt.Errorf("upstream rfc8032 vector[%d] (%q) has invalid key/sig/msg hex or length", idx, kv.CaseID)
		}
	}

	var vectors []model.PackVector
	add := func(v model.PackVector) {
		vectors = append(vectors, v)
	}

	// 1. POS-KAT-RFC8032 (3 in curated, all 4 in full)
	rfcLimit := len(rfcDoc.Vectors)
	if opts.Tier == "curated-candidate" && rfcLimit > 3 {
		rfcLimit = 3
	}
	for i := 0; i < rfcLimit; i++ {
		kv := rfcDoc.Vectors[i]
		add(model.PackVector{
			CaseID:              kv.CaseID,
			CaseClass:           "POS-KAT-RFC8032",
			CaseLayer:           "L1",
			Operation:           "verify-detached",
			SourceID:            "rfc8032-ed25519-public-kats",
			SourceCaseRef:       kv.CaseID,
			ProofSuiteID:        SuiteEd25519Strict,
			KeyRepresentationID: KeyRepEd25519Raw,
			PublicKeyHex:        kv.PublicKeyHex,
			TranscriptHex:       kv.MessageHex,
			SignatureHex:        kv.SignatureHex,
			ExpectedDisposition: "accepted",
		})
	}

	// 2. POS-KAT-WYCHEPROOF (1 in curated, all valid Wycheproof in full; remaining Wycheproof negatives added in full)
	addedWpValid := false
	for _, grp := range wpDoc.TestGroups {
		pkHex := strings.ToLower(grp.PublicKey.Pk)
		for _, tc := range grp.Tests {
			sigHex := strings.ToLower(tc.Sig)
			msgHex := strings.ToLower(tc.Msg)
			hasFlag := func(fl string) bool {
				for _, f := range tc.Flags {
					if f == fl {
						return true
					}
				}
				return false
			}
			// Under ed25519-rfc8032-strict:v0 ([8]A != I, [8]R != I, S < L, [S]B = R + [SHA-512(R||A||M)]A),
			// Wycheproof "valid" cases and "acceptable" MixedOrderPublicKey cases satisfy every profile check,
			// whereas "acceptable" SmallOrderPublicKey cases ([8]A == I) and all "invalid" cases MUST be rejected.
			if tc.Result == "valid" || (tc.Result == "acceptable" && hasFlag("MixedOrderPublicKey")) {
				if opts.Tier == "curated-candidate" && addedWpValid {
					continue
				}
				addedWpValid = true
				add(model.PackVector{
					CaseID:              fmt.Sprintf("wycheproof-tc-%03d", tc.TcID),
					CaseClass:           "POS-KAT-WYCHEPROOF",
					CaseLayer:           "L1",
					Operation:           "verify-detached",
					SourceID:            "wycheproof-ed25519-v1",
					SourceCaseRef:       fmt.Sprintf("tcId:%d", tc.TcID),
					ProofSuiteID:        SuiteEd25519Strict,
					KeyRepresentationID: KeyRepEd25519Raw,
					PublicKeyHex:        pkHex,
					TranscriptHex:       msgHex,
					SignatureHex:        sigHex,
					ExpectedDisposition: "accepted",
				})
				continue
			}
			if opts.Tier == "full-qualification" {
				// Classify Wycheproof invalid case deterministically via strict Go driver precedence rules:
				cls, code := classifyL1Negative(pkHex, sigHex, tc.Flags)
				add(model.PackVector{
					CaseID:              fmt.Sprintf("wycheproof-tc-%03d", tc.TcID),
					CaseClass:           cls,
					CaseLayer:           "L1",
					Operation:           "verify-detached",
					SourceID:            "wycheproof-ed25519-v1",
					SourceCaseRef:       fmt.Sprintf("tcId:%d", tc.TcID),
					ProofSuiteID:        SuiteEd25519Strict,
					KeyRepresentationID: KeyRepEd25519Raw,
					PublicKeyHex:        pkHex,
					TranscriptHex:       msgHex,
					SignatureHex:        sigHex,
					ExpectedDisposition: "rejected",
					ExpectedRefusalCode: code,
				})
			}
		}
	}

	test1PK := rfcDoc.Vectors[0].PublicKeyHex
	test1Sig := rfcDoc.Vectors[0].SignatureHex
	test2PK := rfcDoc.Vectors[1].PublicKeyHex
	test2Msg := rfcDoc.Vectors[1].MessageHex
	test2Sig := rfcDoc.Vectors[1].SignatureHex
	test3PK := rfcDoc.Vectors[2].PublicKeyHex

	// 3. NEG-KEY-LENGTH (31B and 33B)
	add(model.PackVector{
		CaseID:              "neg-key-len-31b",
		CaseClass:           "NEG-KEY-LENGTH",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "key-31-bytes",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK[:62],
		TranscriptHex:       "",
		SignatureHex:        test1Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-key-len-33b",
		CaseClass:           "NEG-KEY-LENGTH",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "key-33-bytes",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK + "00",
		TranscriptHex:       "",
		SignatureHex:        test1Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-key-len-31b-malformed-transcript",
		CaseClass:           "NEG-KEY-LENGTH",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "key-31-bytes-precedes-l1-transcript-decode",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK[:62],
		TranscriptHex:       "zz",
		SignatureHex:        test1Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Verifies Precedence Step 3 (key-malformed) fires before Step 6 L1 transcript hex decoding.",
	})

	// 4. NEG-SIG-LENGTH (63B and 65B)
	add(model.PackVector{
		CaseID:              "neg-sig-len-63b",
		CaseClass:           "NEG-SIG-LENGTH",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "sig-63-bytes",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        test1Sig[:126],
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-sig-len-65b",
		CaseClass:           "NEG-SIG-LENGTH",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "sig-65-bytes",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        test1Sig + "00",
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-malformed",
	})

	// 5. NEG-KEY-NONCANONICAL: y >= p (including non-small-order y = 3 + p < 2^255), RFC 8032 §5.1.3 -0 (x == 0, x_0 == 1), and off-curve
	add(model.PackVector{
		CaseID:              "neg-key-noncanonical-y-eq-p",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "A-y-eq-p",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519FieldPrimeHex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519IdentityHex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-key-noncanonical-y-plus-p-non-small-order",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-algebraic",
		SourceCaseRef:       "A-y-3-plus-p-non-small-order",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NonSmallOrderY3PlusPHex,
		TranscriptHex:       "",
		SignatureHex:        test1Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Non-canonical y = 3 + p < 2^255 whose reduced point satisfies [8]A != I (!is_weak()); requires explicit y < p rejection at Step 3 rather than relying on small-order filtering.",
	})
	add(model.PackVector{
		CaseID:              "neg-key-noncanonical-neg-zero-y1",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "A-neg-zero-y1-sign1",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NegZeroY1Hex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519IdentityHex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "RFC 8032 §5.1.3 non-canonical -0 encoding of identity (y = 1, x = 0, x_0 = 1); accepted by go-stdlib, dalek-default, and ZIP-215.",
	})
	add(model.PackVector{
		CaseID:              "neg-key-noncanonical-neg-zero-y-p-minus-1",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "A-neg-zero-y-p-minus-1-sign1",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NegZeroYPMinus1Hex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519IdentityHex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "RFC 8032 §5.1.3 non-canonical -0 encoding of order-2 point (y = p - 1, x = 0, x_0 = 1); accepted by ZIP-215.",
	})
	add(model.PackVector{
		CaseID:              "neg-key-off-curve",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "A-off-curve-y2",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519OffCurveHex,
		TranscriptHex:       test2Msg,
		SignatureHex:        test2Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})

	// 6. NEG-KEY-SMALL-ORDER:
	// (a) zip215-000: A=I, R=I, S=0 (accepted by go-stdlib, dalek-default, and zip215; strict -> key-malformed)
	// (b) Canonical order-4 torsion point (x, 0) with y=0, sign=1 (0000...0080; x != 0 so canonical field encoding, rejected via [8]A == I)
	// (c) A=I (small-order) paired with R=B (prime-order basepoint, [8]R != I!) and S=1: [1]B = B + [k]I!
	//     Proves a small-order-R-only check CANNOT satisfy NEG-KEY-SMALL-ORDER!
	add(model.PackVector{
		CaseID:              "neg-key-small-order-identity-all-zero",
		CaseClass:           "NEG-KEY-SMALL-ORDER",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "zip215-consensus-000",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519IdentityHex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519IdentityHex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Small-order A=I with R=I, S=0; accepted by go-stdlib and ZIP-215.",
	})
	add(model.PackVector{
		CaseID:              "neg-key-small-order-4torsion-y0-sign1",
		CaseClass:           "NEG-KEY-SMALL-ORDER",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "A-order4-y0-sign1",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519Order4Sign1Hex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519IdentityHex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Canonical order-4 torsion point (x, 0) with y = 0, x_0 = 1 (x != 0); rejected via [8]A == I.",
	})
	add(model.PackVector{
		CaseID:              "neg-key-small-order-a-with-prime-order-r",
		CaseClass:           "NEG-KEY-SMALL-ORDER",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-algebraic",
		SourceCaseRef:       "A-identity-R-basepoint-S-one",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519IdentityHex,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        ed25519BasepointHex + scalarOneHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Small-order A=I paired with prime-order R=B ([8]R != I) and S=1 ([1]B == B + [k]I); defeats R-only small-order checks.",
	})

	// 7. NEG-SIG-SMALL-ORDER-R:
	// (a) Valid canonical non-small-order A ([s]B) with small-order R = I and S = SHA-512(I||A||M)*s mod L,
	//     satisfying [S]B == R + [k]A! Accepted by go-stdlib, dalek-default, and zip215; rejected ONLY by explicit [8]R != I check (proof-invalid).
	// (b) Dual-oracle mixed-order R = [r]B + T_2 over canonical non-small-order A -> accepted by zip215 ([8][S]B == [8]R + [8][k]A),
	//     rejected at Step 6 with proof-invalid by both strict oracles ([S]B != R + [k]A).
	// (c) Valid A (test1PK) with canonical order-4 torsion R = (x, 0) (y = 0, x_0 = 1: 0000...0080).
	smallRPK, smallRSig, srerr := dualScratchSignMode(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, "--scratch-sign-small-r", opts.Seed, "small-r-equation-valid-01", []byte("Zcash"))
	if srerr != nil {
		return model.PackManifest{}, srerr
	}
	add(model.PackVector{
		CaseID:              "neg-sig-small-order-r-equation-valid",
		CaseClass:           "NEG-SIG-SMALL-ORDER-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-small-r",
		SourceCaseRef:       "valid-A-identity-R-equation-valid",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        smallRPK,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        smallRSig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
		Notes:               "Prime-order A=[s]B with R=I and S=k*s mod L ([S]B == R + [k]A); accepted by go-stdlib/dalek-default/zip215, rejected only by explicit small-order R guard.",
	})
	mixedPK, mixedSig, merr := dualScratchSignMode(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, "--scratch-sign-mixed-r", opts.Seed, "mixed-r-zip215-01", []byte("Zcash"))
	if merr != nil {
		return model.PackManifest{}, merr
	}
	add(model.PackVector{
		CaseID:              "neg-sig-mixed-order-r-zip215-accept",
		CaseClass:           "NEG-SIG-SMALL-ORDER-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-mixed-r",
		SourceCaseRef:       "R-plus-order2-torsion-zip215-accept",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        mixedPK,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        mixedSig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
		Notes:               "Canonical non-small-order A with mixed-order R=[r]B+T_2; accepted by dalek::verify and zip215, rejected as proof-invalid by strict.",
	})
	add(model.PackVector{
		CaseID:              "neg-sig-small-order-r-4torsion-y0-sign1",
		CaseClass:           "NEG-SIG-SMALL-ORDER-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "R-order4-y0-sign1",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        ed25519Order4Sign1Hex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
		Notes:               "Canonical order-4 torsion R = (x, 0) with y = 0, x_0 = 1; rejected as small-order R.",
	})

	// 8. NEG-SIG-NONCANONICAL-R: y == p and RFC 8032 §5.1.3 -0 (y = 1, x_0 = 1 equation-valid + y = p - 1, x_0 = 1)
	add(model.PackVector{
		CaseID:              "neg-sig-noncanonical-r-y-eq-p",
		CaseClass:           "NEG-SIG-NONCANONICAL-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "R-y-eq-p",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        ed25519FieldPrimeHex + test1Sig[64:],
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})
	negZeroRPK, negZeroRSig, nzerr := dualScratchSignMode(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, "--scratch-sign-neg-zero-r", opts.Seed, "neg-zero-r-equation-valid-01", []byte("Zcash"))
	if nzerr != nil {
		return model.PackManifest{}, nzerr
	}
	add(model.PackVector{
		CaseID:              "neg-sig-noncanonical-r-neg-zero-y1",
		CaseClass:           "NEG-SIG-NONCANONICAL-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-neg-zero-r",
		SourceCaseRef:       "R-neg-zero-y1-sign1-equation-valid",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        negZeroRPK,
		TranscriptHex:       hex.EncodeToString([]byte("Zcash")),
		SignatureHex:        negZeroRSig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
		Notes:               "Prime-order A=[s]B with RFC 8032 §5.1.3 -0 R (y = 1, x = 0, x_0 = 1) and equation-valid S=k*s mod L; accepted by ZIP-215, rejected as proof-invalid by strict.",
	})
	add(model.PackVector{
		CaseID:              "neg-sig-noncanonical-r-neg-zero-y-p-minus-1",
		CaseClass:           "NEG-SIG-NONCANONICAL-R",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "R-neg-zero-y-p-minus-1-sign1",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        ed25519NegZeroYPMinus1Hex + scalarZeroHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
		Notes:               "RFC 8032 §5.1.3 -0 R encoding of order-2 point (y = p - 1, x = 0, x_0 = 1).",
	})

	// 9. NEG-SIG-SCALAR-GE-L: S == L and S = s + L on test1
	add(model.PackVector{
		CaseID:              "neg-sig-scalar-eq-l",
		CaseClass:           "NEG-SIG-SCALAR-GE-L",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "S-equals-L",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        test1Sig[:64] + ed25519OrderLHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})
	add(model.PackVector{
		CaseID:              "neg-sig-scalar-s-plus-l",
		CaseClass:           "NEG-SIG-SCALAR-GE-L",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "S-plus-L",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		TranscriptHex:       "",
		SignatureHex:        test1Sig[:64] + addOrderL32LEHex(test1Sig[64:]),
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})

	// 10. NEG-TAMPER-BITS: 1-bit flip in message, R, and S
	bitPos := int(opts.Seed % 8)
	mask := byte(1 << bitPos)
	add(model.PackVector{
		CaseID:              "neg-tamper-1bit-transcript",
		CaseClass:           "NEG-TAMPER-BITS",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-mutation",
		SourceCaseRef:       "rfc8032-test2-msg-bitflip",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test2PK,
		TranscriptHex:       flipBitHex(test2Msg, 0, mask),
		SignatureHex:        test2Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})
	add(model.PackVector{
		CaseID:              "neg-tamper-1bit-r",
		CaseClass:           "NEG-TAMPER-BITS",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-mutation",
		SourceCaseRef:       "rfc8032-test2-R-bitflip",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test2PK,
		TranscriptHex:       test2Msg,
		SignatureHex:        flipBitHex(test2Sig[:64], 0, mask) + test2Sig[64:],
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})
	add(model.PackVector{
		CaseID:              "neg-tamper-1bit-s",
		CaseClass:           "NEG-TAMPER-BITS",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-mutation",
		SourceCaseRef:       "rfc8032-test2-S-bitflip",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test2PK,
		TranscriptHex:       test2Msg,
		SignatureHex:        test2Sig[:64] + flipBitHex(test2Sig[64:], 0, mask),
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})

	// 11. NEG-WRONG-KEY
	add(model.PackVector{
		CaseID:              "neg-wrong-public-key",
		CaseClass:           "NEG-WRONG-KEY",
		CaseLayer:           "L1",
		Operation:           "verify-detached",
		SourceID:            "seeded-mutation",
		SourceCaseRef:       "rfc8032-test2-sig-under-test3-pk",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test3PK,
		TranscriptHex:       test2Msg,
		SignatureHex:        test2Sig,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "proof-invalid",
	})

	// 11b. Standalone decode-public-key vectors (exercising op:decode-public-key across strict and migration modes)
	add(model.PackVector{
		CaseID:              "pos-decode-pubkey-rfc8032-test1",
		CaseClass:           "POS-KAT-RFC8032",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "rfc8032-ed25519-public-kats",
		SourceCaseRef:       "rfc8032-ed25519-test-1-pubkey",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        test1PK,
		ExpectedDisposition: "accepted",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-off-curve",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "seeded-structural",
		SourceCaseRef:       "decode-off-curve-y2",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519OffCurveHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-noncanonical-y-plus-p-non-small-order",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "seeded-algebraic",
		SourceCaseRef:       "decode-y-3-plus-p-non-small-order",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NonSmallOrderY3PlusPHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
		Notes:               "Non-canonical y = 3 + p < 2^255 whose reduced point satisfies [8]A != I (!is_weak()); accepted by VerifyingKey::from_bytes and SetBytes without explicit y < p check.",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-noncanonical-neg-zero-y1",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "decode-neg-zero-y1-sign1",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NegZeroY1Hex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-noncanonical-neg-zero-y-p-minus-1",
		CaseClass:           "NEG-KEY-NONCANONICAL",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "decode-neg-zero-y-p-minus-1-sign1",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519NegZeroYPMinus1Hex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-small-order-identity",
		CaseClass:           "NEG-KEY-SMALL-ORDER",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "decode-identity-point",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519IdentityHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})
	add(model.PackVector{
		CaseID:              "neg-decode-pubkey-small-order-4torsion-y0-sign1",
		CaseClass:           "NEG-KEY-SMALL-ORDER",
		CaseLayer:           "L1",
		Operation:           "decode-public-key",
		SourceID:            "zip215-consensus",
		SourceCaseRef:       "decode-order4-y0-sign1",
		KeyRepresentationID: KeyRepEd25519Raw,
		PublicKeyHex:        ed25519Order4Sign1Hex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "key-malformed",
	})

	// 12. Layer-2 Canonical Transcript & Admission Vectors (Dual-JCS + Dual-Signer in non-git scratch dir)
	type l2FixtureSpec struct {
		caseID      string
		domain      string
		seedLabel   string
		payloadJSON string
	}
	l2Specs := []l2FixtureSpec{
		{
			caseID:      "pos-l2-domain-evaluator",
			domain:      DomainEvaluator,
			seedLabel:   "l2-evaluator-01",
			payloadJSON: `{"fixture_only":true,"subject":"ed25519-driver","seq":1,"metrics":{"latency_ms":1.25,"zero":-0.0}}`,
		},
		{
			caseID:      "pos-l2-domain-session",
			domain:      DomainSession,
			seedLabel:   "l2-session-01",
			payloadJSON: `{"fixture_only":true,"session_nonce":"c0ffee01","pid_epoch":42}`,
		},
		{
			caseID:      "pos-l2-domain-request",
			domain:      DomainRequest,
			seedLabel:   "l2-request-01",
			payloadJSON: `{"fixture_only":true,"fresh_value":"challenge-0001","audience":"urn:3leaps:example:verifier"}`,
		},
		{
			// Exercises UTF-16 code-unit sorting (\ud83d\ude00 surrogate pair 0xD83D sorts BEFORE \ufb00 0xFB00 in UTF-16, opposite to UTF-8!) + ES6 floats & leading-zero fractions.
			caseID:      "pos-l2-jcs-utf16-and-float-edges",
			domain:      DomainRequest,
			seedLabel:   "l2-jcs-utf16-01",
			payloadJSON: `{"fixture_only":true,"\ufb00":"bmp-high","\ud83d\ude00":"astral-surrogate","\u00e9":"latin","nums":[0.0,0.1,-0.1,0.125,-0.00125,0.000001,0.0000009,0.0000001,100000000000000000000.0,333333333.3333333]}`,
		},
	}

	var signedL2 []model.PackVector
	for _, sp := range l2Specs {
		// Probe public key first via empty message to compute exact public_key_digest for the JCS envelope.
		pkHex, _, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, sp.seedLabel, []byte{})
		if serr != nil {
			return model.PackManifest{}, serr
		}
		pkBytes, _ := hex.DecodeString(pkHex)
		pkDigest := ComputePublicKeyDigest(KeyRepEd25519Raw, pkBytes)

		rawEnv := fmt.Sprintf(
			`{"payload":%s,"proof_suite_id":%q,"public_key_digest":%q,"key_representation_id":%q,"domain":%q}`,
			sp.payloadJSON, SuiteEd25519Strict, pkDigest, KeyRepEd25519Raw, sp.domain,
		)
		jcsBytes, jerr := DualEncodeJCS([]byte(rawEnv), opts.PyEncoderPath)
		if jerr != nil {
			return model.PackManifest{}, jerr
		}
		pkHex2, sigHex, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, sp.seedLabel, jcsBytes)
		if serr != nil || pkHex2 != pkHex {
			return model.PackManifest{}, fmt.Errorf("dual sign L2 %s failed: %v", sp.caseID, serr)
		}
		vec := model.PackVector{
			CaseID:              sp.caseID,
			CaseClass:           "POS-TRANSCRIPT-DOMAINS",
			CaseLayer:           "L2",
			Operation:           "verify-detached",
			SourceID:            "dual-oracle-l2-jcs",
			SourceCaseRef:       sp.caseID,
			ProofSuiteID:        SuiteEd25519Strict,
			KeyRepresentationID: KeyRepEd25519Raw,
			ExpectedDomain:      sp.domain,
			PublicKeyHex:        pkHex,
			PublicKeyDigest:     pkDigest,
			TranscriptHex:       hex.EncodeToString(jcsBytes),
			SignatureHex:        sigHex,
			ExpectedDisposition: "accepted",
			FixtureScope:        pp.PayloadFixtureScope,
		}
		add(vec)
		signedL2 = append(signedL2, vec)
	}

	// 13. NEG-PUBKEY-DIGEST-MISMATCH: (a) wrong-key digest, (b) raw sha256(pk) omitting key_representation_id
	baseL2 := signedL2[0]
	otherPKBytes, _ := hex.DecodeString(signedL2[1].PublicKeyHex)
	wrongKeyDigest := ComputePublicKeyDigest(KeyRepEd25519Raw, otherPKBytes)
	basePKBytes, _ := hex.DecodeString(baseL2.PublicKeyHex)
	rawPKDigest := SHA256Prefixed(basePKBytes)

	add(model.PackVector{
		CaseID:              "neg-l2-pubkey-digest-wrong-key",
		CaseClass:           "NEG-PUBKEY-DIGEST-MISMATCH",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-l2-jcs",
		SourceCaseRef:       "wrong-key-digest",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		ExpectedDomain:      baseL2.ExpectedDomain,
		PublicKeyHex:        baseL2.PublicKeyHex,
		PublicKeyDigest:     wrongKeyDigest,
		TranscriptHex:       baseL2.TranscriptHex,
		SignatureHex:        baseL2.SignatureHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "public-key-digest-mismatch",
		FixtureScope:        pp.PayloadFixtureScope,
	})
	add(model.PackVector{
		CaseID:              "neg-l2-pubkey-digest-raw-sha256-no-keyrep",
		CaseClass:           "NEG-PUBKEY-DIGEST-MISMATCH",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-l2-jcs",
		SourceCaseRef:       "raw-sha256-pk-missing-key-rep-id",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		ExpectedDomain:      baseL2.ExpectedDomain,
		PublicKeyHex:        baseL2.PublicKeyHex,
		PublicKeyDigest:     rawPKDigest,
		TranscriptHex:       baseL2.TranscriptHex,
		SignatureHex:        baseL2.SignatureHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "public-key-digest-mismatch",
		FixtureScope:        pp.PayloadFixtureScope,
	})

	// Signed L2 envelope omitting public_key_digest while sideband PublicKeyDigest is valid.
	{
		omitPKHex, _, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, "l2-omit-digest-01", []byte{})
		if serr != nil {
			return model.PackManifest{}, serr
		}
		omitPKBytes, _ := hex.DecodeString(omitPKHex)
		omitDigest := ComputePublicKeyDigest(KeyRepEd25519Raw, omitPKBytes)
		rawOmit := fmt.Sprintf(
			`{"payload":{"fixture_only":true,"case":"omit-digest"},"proof_suite_id":%q,"key_representation_id":%q,"domain":%q}`,
			SuiteEd25519Strict, KeyRepEd25519Raw, DomainEvaluator,
		)
		jcsOmit, jerr := DualEncodeJCS([]byte(rawOmit), opts.PyEncoderPath)
		if jerr != nil {
			return model.PackManifest{}, jerr
		}
		_, omitSig, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, "l2-omit-digest-01", jcsOmit)
		if serr != nil {
			return model.PackManifest{}, serr
		}
		add(model.PackVector{
			CaseID:              "neg-l2-signed-envelope-omits-pubkey-digest",
			CaseClass:           "NEG-PUBKEY-DIGEST-MISMATCH",
			CaseLayer:           "L2",
			Operation:           "verify-detached",
			SourceID:            "dual-oracle-l2-jcs",
			SourceCaseRef:       "signed-envelope-missing-public-key-digest",
			ProofSuiteID:        SuiteEd25519Strict,
			KeyRepresentationID: KeyRepEd25519Raw,
			ExpectedDomain:      DomainEvaluator,
			PublicKeyHex:        omitPKHex,
			PublicKeyDigest:     omitDigest,
			TranscriptHex:       hex.EncodeToString(jcsOmit),
			SignatureHex:        omitSig,
			ExpectedDisposition: "rejected",
			ExpectedRefusalCode: "public-key-digest-mismatch",
			FixtureScope:        pp.PayloadFixtureScope,
		})
	}

	// 14. NEG-DOMAIN-REPLAY: unmodified session envelope + signature evaluated against request-proof expected_domain
	sessL2 := signedL2[1] // DomainSession
	add(model.PackVector{
		CaseID:              "neg-l2-domain-replay-session-into-request",
		CaseClass:           "NEG-DOMAIN-REPLAY",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-l2-jcs",
		SourceCaseRef:       "session-sig-replayed-under-request-domain",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: KeyRepEd25519Raw,
		ExpectedDomain:      DomainRequest,
		PublicKeyHex:        sessL2.PublicKeyHex,
		PublicKeyDigest:     sessL2.PublicKeyDigest,
		TranscriptHex:       sessL2.TranscriptHex,
		SignatureHex:        sessL2.SignatureHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "domain-mismatch",
		FixtureScope:        pp.PayloadFixtureScope,
	})

	// 15. NEG-UNSUPPORTED-PIN: unaccepted proof_suite_id and unaccepted key_representation_id
	add(model.PackVector{
		CaseID:              "neg-l2-unsupported-proof-suite",
		CaseClass:           "NEG-UNSUPPORTED-PIN",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-l2-jcs",
		SourceCaseRef:       "es256-suite-on-ed25519-profile",
		ProofSuiteID:        "urn:3leaps:crucible:identity-evidence:proof-suite:es256:v0",
		KeyRepresentationID: KeyRepEd25519Raw,
		ExpectedDomain:      baseL2.ExpectedDomain,
		PublicKeyHex:        baseL2.PublicKeyHex,
		PublicKeyDigest:     baseL2.PublicKeyDigest,
		TranscriptHex:       baseL2.TranscriptHex,
		SignatureHex:        baseL2.SignatureHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "unsupported-crypto-suite",
		FixtureScope:        pp.PayloadFixtureScope,
	})
	add(model.PackVector{
		CaseID:              "neg-l2-unsupported-key-representation",
		CaseClass:           "NEG-UNSUPPORTED-PIN",
		CaseLayer:           "L2",
		Operation:           "verify-detached",
		SourceID:            "dual-oracle-l2-jcs",
		SourceCaseRef:       "p256-keyrep-on-ed25519-profile",
		ProofSuiteID:        SuiteEd25519Strict,
		KeyRepresentationID: "urn:3leaps:crucible:identity-evidence:key-rep:p256-sec1-compressed:v0",
		ExpectedDomain:      baseL2.ExpectedDomain,
		PublicKeyHex:        baseL2.PublicKeyHex,
		PublicKeyDigest:     baseL2.PublicKeyDigest,
		TranscriptHex:       baseL2.TranscriptHex,
		SignatureHex:        baseL2.SignatureHex,
		ExpectedDisposition: "rejected",
		ExpectedRefusalCode: "unsupported-key-representation",
		FixtureScope:        pp.PayloadFixtureScope,
	})

	// Signed L2 envelopes carrying mismatched proof_suite_id / key_representation_id while sideband request fields are valid.
	{
		pinPKHex, _, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, "l2-signed-pin-mismatch-01", []byte{})
		if serr != nil {
			return model.PackManifest{}, serr
		}
		pinPKBytes, _ := hex.DecodeString(pinPKHex)
		pinDigest := ComputePublicKeyDigest(KeyRepEd25519Raw, pinPKBytes)

		rawBadSuite := fmt.Sprintf(
			`{"payload":{"fixture_only":true,"case":"signed-suite-mismatch"},"proof_suite_id":%q,"public_key_digest":%q,"key_representation_id":%q,"domain":%q}`,
			"urn:3leaps:crucible:identity-evidence:proof-suite:es256:v0", pinDigest, KeyRepEd25519Raw, DomainEvaluator,
		)
		jcsBadSuite, jerr := DualEncodeJCS([]byte(rawBadSuite), opts.PyEncoderPath)
		if jerr != nil {
			return model.PackManifest{}, jerr
		}
		_, badSuiteSig, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, "l2-signed-pin-mismatch-01", jcsBadSuite)
		if serr != nil {
			return model.PackManifest{}, serr
		}
		add(model.PackVector{
			CaseID:              "neg-l2-signed-envelope-mismatched-suite",
			CaseClass:           "NEG-UNSUPPORTED-PIN",
			CaseLayer:           "L2",
			Operation:           "verify-detached",
			SourceID:            "dual-oracle-l2-jcs",
			SourceCaseRef:       "signed-envelope-proof-suite-mismatch",
			ProofSuiteID:        SuiteEd25519Strict,
			KeyRepresentationID: KeyRepEd25519Raw,
			ExpectedDomain:      DomainEvaluator,
			PublicKeyHex:        pinPKHex,
			PublicKeyDigest:     pinDigest,
			TranscriptHex:       hex.EncodeToString(jcsBadSuite),
			SignatureHex:        badSuiteSig,
			ExpectedDisposition: "rejected",
			ExpectedRefusalCode: "unsupported-crypto-suite",
			FixtureScope:        pp.PayloadFixtureScope,
		})

		rawBadKeyRep := fmt.Sprintf(
			`{"payload":{"fixture_only":true,"case":"signed-keyrep-mismatch"},"proof_suite_id":%q,"public_key_digest":%q,"key_representation_id":%q,"domain":%q}`,
			SuiteEd25519Strict, pinDigest, "urn:3leaps:crucible:identity-evidence:key-rep:p256-sec1-compressed:v0", DomainEvaluator,
		)
		jcsBadKeyRep, jerr := DualEncodeJCS([]byte(rawBadKeyRep), opts.PyEncoderPath)
		if jerr != nil {
			return model.PackManifest{}, jerr
		}
		_, badKeyRepSig, serr := dualScratchSign(scratchRoot, opts.GoDriverPath, opts.RustDriverPath, opts.Seed, "l2-signed-pin-mismatch-01", jcsBadKeyRep)
		if serr != nil {
			return model.PackManifest{}, serr
		}
		add(model.PackVector{
			CaseID:              "neg-l2-signed-envelope-mismatched-keyrep",
			CaseClass:           "NEG-UNSUPPORTED-PIN",
			CaseLayer:           "L2",
			Operation:           "verify-detached",
			SourceID:            "dual-oracle-l2-jcs",
			SourceCaseRef:       "signed-envelope-key-representation-mismatch",
			ProofSuiteID:        SuiteEd25519Strict,
			KeyRepresentationID: KeyRepEd25519Raw,
			ExpectedDomain:      DomainEvaluator,
			PublicKeyHex:        pinPKHex,
			PublicKeyDigest:     pinDigest,
			TranscriptHex:       hex.EncodeToString(jcsBadKeyRep),
			SignatureHex:        badKeyRepSig,
			ExpectedDisposition: "rejected",
			ExpectedRefusalCode: "unsupported-key-representation",
			FixtureScope:        pp.PayloadFixtureScope,
		})
	}

	// Also include 12 upstream ZIP-215 torsion/non-canonical A vectors in full-qualification tier
	if opts.Tier == "full-qualification" {
		for idx, zv := range zipDoc.Vectors {
			if idx >= 12 {
				break
			}
			cls := "NEG-KEY-SMALL-ORDER"
			if isNonCanonicalFieldHex(zv.PublicKeyHex) {
				cls = "NEG-KEY-NONCANONICAL"
			}
			add(model.PackVector{
				CaseID:              fmt.Sprintf("zip215-extra-%03d", zv.Index),
				CaseClass:           cls,
				CaseLayer:           "L1",
				Operation:           "verify-detached",
				SourceID:            "zip215-consensus",
				SourceCaseRef:       zv.CaseID,
				ProofSuiteID:        SuiteEd25519Strict,
				KeyRepresentationID: KeyRepEd25519Raw,
				PublicKeyHex:        zv.PublicKeyHex,
				TranscriptHex:       zv.MessageHex,
				SignatureHex:        zv.SignatureHex,
				ExpectedDisposition: "rejected",
				ExpectedRefusalCode: "key-malformed",
			})
		}
	}

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return model.PackManifest{}, err
	}

	var vecBuf bytes.Buffer
	classCounts := make(map[string]int)
	for _, v := range vectors {
		classCounts[v.CaseClass]++
		line, merr := json.Marshal(v)
		if merr != nil {
			return model.PackManifest{}, merr
		}
		vecBuf.Write(line)
		vecBuf.WriteByte('\n')
	}
	vecBytes := vecBuf.Bytes()
	vecSHA := SHA256Prefixed(vecBytes)
	if err := os.WriteFile(filepath.Join(opts.OutDir, "vectors.ndjson"), vecBytes, 0o644); err != nil {
		return model.PackManifest{}, err
	}

	packID := "ed25519-wave1-full"
	if opts.Tier == "curated-candidate" {
		packID = "identity-evidence-v0-ed25519"
	}

	manifest := model.PackManifest{
		Schema:                   "cofferpresser/pack-manifest/v0",
		PackID:                   packID,
		PackTier:                 opts.Tier,
		Suite:                    "ed25519",
		Seed:                     opts.Seed,
		Status:                   pp.Status,
		StagingNotice:            pp.StagingNotice,
		PayloadFixtureScope:      pp.PayloadFixtureScope,
		PurposeProfileID:         pp.PurposeProfileID,
		PurposeProfileSHA256:     ppSHA,
		ResolvedRevisions:        resolvedRevs,
		UpstreamProvenanceSHA256: provSHA,
		VectorsFile:              "vectors.ndjson",
		VectorsSHA256:            vecSHA,
		CaseCount:                len(vectors),
		ClassCounts:              classCounts,
	}
	manifest.PackSHA256 = computePackAuthoritySHA256(manifest)

	mBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return model.PackManifest{}, err
	}
	mBytes = append(mBytes, '\n')
	if err := os.WriteFile(filepath.Join(opts.OutDir, "MANIFEST.json"), mBytes, 0o644); err != nil {
		return model.PackManifest{}, err
	}
	return manifest, nil
}

func computePackAuthoritySHA256(m model.PackManifest) string {
	clone := m
	clone.PackSHA256 = ""
	raw, _ := json.Marshal(clone)
	canonical, err := canon.Canonicalize(canon.JCS, raw, canon.DefaultLimits())
	if err != nil {
		canonical = raw
	}
	return SHA256Prefixed(canonical)
}

// LoadAndVerifyPack loads MANIFEST.json and vectors.ndjson from packDir, verifies pack_sha256 and vectors_sha256,
// enforces exact case-sensitive schema types, no-null, and no-unknown-fields via strictjson, and enforces optional expectedPackSHA.
func LoadAndVerifyPack(packDir, expectedPackSHA string) (model.PackManifest, []model.PackVector, error) {
	mBytes, err := strictjson.ReadBoundedFile(filepath.Join(packDir, "MANIFEST.json"), strictjson.MaxDocumentBytes)
	if err != nil {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: %w", err)
	}
	m, err := strictjson.DecodePackManifest(mBytes)
	if err != nil {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: invalid MANIFEST.json: %w", err)
	}
	if m.Schema != "cofferpresser/pack-manifest/v0" {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: invalid pack manifest schema %q", m.Schema)
	}
	if m.PackTier != "full-qualification" && m.PackTier != "curated-candidate" {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: invalid pack_tier %q", m.PackTier)
	}
	if m.Suite != "ed25519" {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: unsupported suite %q", m.Suite)
	}
	if m.CaseCount < 1 {
		return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: pack case_count must be >= 1, got %d", m.CaseCount)
	}
	recomputedPackSHA := computePackAuthoritySHA256(m)
	if m.PackSHA256 != recomputedPackSHA {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: manifest pack_sha256 %s != recomputed %s", m.PackSHA256, recomputedPackSHA)
	}
	if expectedPackSHA != "" && m.PackSHA256 != expectedPackSHA {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: caller pin %s != pack %s", expectedPackSHA, m.PackSHA256)
	}

	vBytes, err := strictjson.ReadBoundedFile(filepath.Join(packDir, m.VectorsFile), strictjson.MaxStreamBytes)
	if err != nil {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: %w", err)
	}
	if gotV := SHA256Prefixed(vBytes); gotV != m.VectorsSHA256 {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: vectors_sha256 %s != actual %s", m.VectorsSHA256, gotV)
	}

	var vectors []model.PackVector
	seenCases := make(map[string]bool)
	recomputedClassCounts := make(map[string]int)
	sc := bufio.NewScanner(bytes.NewReader(vBytes))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		v, derr := strictjson.DecodePackVector(line)
		if derr != nil {
			return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: malformed vector JSON: %w", derr)
		}
		if seenCases[v.CaseID] {
			return model.PackManifest{}, nil, fmt.Errorf("duplicate-case-id: duplicate vector case_id %q", v.CaseID)
		}
		seenCases[v.CaseID] = true
		if v.CaseLayer != "L1" && v.CaseLayer != "L2" {
			return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: case %s invalid case_layer %q", v.CaseID, v.CaseLayer)
		}
		if v.Operation != "verify-detached" && v.Operation != "decode-public-key" {
			return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: case %s invalid operation %q", v.CaseID, v.Operation)
		}
		if v.ExpectedDisposition != "accepted" && v.ExpectedDisposition != "rejected" && v.ExpectedDisposition != "unsupported" {
			return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: case %s invalid expected_disposition %q", v.CaseID, v.ExpectedDisposition)
		}
		if (v.ExpectedDisposition == "rejected" || v.ExpectedDisposition == "unsupported") && (v.ExpectedRefusalCode == "" || strings.Contains(v.ExpectedRefusalCode, " ")) {
			return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: non-accepted case %s lacks single exact refusal code", v.CaseID)
		}
		if v.ExpectedDisposition == "accepted" && v.ExpectedRefusalCode != "" {
			return model.PackManifest{}, nil, fmt.Errorf("class-invariant-violation: accepted case %s cannot specify expected_refusal_code", v.CaseID)
		}
		recomputedClassCounts[v.CaseClass]++
		vectors = append(vectors, v)
	}
	if serr := sc.Err(); serr != nil {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: scanner error reading vectors: %w", serr)
	}
	if len(vectors) < 1 || len(vectors) != m.CaseCount {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: case_count %d != %d lines", m.CaseCount, len(vectors))
	}
	if len(m.ClassCounts) != len(recomputedClassCounts) {
		return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: manifest class_counts cardinality %d != actual %d", len(m.ClassCounts), len(recomputedClassCounts))
	}
	for cls, cnt := range recomputedClassCounts {
		if m.ClassCounts[cls] != cnt {
			return model.PackManifest{}, nil, fmt.Errorf("pack-digest-mismatch: class_counts[%s]=%d != actual %d", cls, m.ClassCounts[cls], cnt)
		}
	}
	return m, vectors, nil
}

// AuthorReceipt validates lineage independence from audited lineage-manifest + build-ledger (CTRL-06),
// verifies dual-encoder JCS parity on all L2 vectors, verifies both strict oracles agree 100% on every vector,
// and verifies the dual lax-verifier witness invariant (stdlib small-order accept + non-small-R small-order-A + equation-valid small-R + dalek/zip215 accept).
func AuthorReceipt(
	repoRoot string,
	packDir string,
	purposePath string,
	lineagePath string,
	buildLedgerPath string,
	encoderAID string,
	encoderBID string,
	driverAPath string,
	driverBPath string,
	outReceiptPath string,
) (model.AuthoringReceipt, error) {
	m, vectors, err := LoadAndVerifyPack(packDir, "")
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	pp, ppSHA, resolvedRevs, err := LoadAndVerifyPurposeProfile(repoRoot, purposePath, m.PurposeProfileSHA256)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	if m.PurposeProfileID != pp.PurposeProfileID || !MapsEqual(m.ResolvedRevisions, resolvedRevs) {
		return model.AuthoringReceipt{}, fmt.Errorf("purpose-profile-mismatch: pack revisions/profile do not match caller purpose profile")
	}

	lmBytes, err := strictjson.ReadBoundedFile(lineagePath, strictjson.MaxDocumentBytes)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	lmSHA := SHA256Prefixed(lmBytes)
	lm, err := strictjson.DecodeLineageManifest(lmBytes)
	if err != nil {
		return model.AuthoringReceipt{}, fmt.Errorf("unattested-oracle-binary: invalid lineage manifest: %w", err)
	}

	blBytes, err := strictjson.ReadBoundedFile(buildLedgerPath, strictjson.MaxDocumentBytes)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	blSHA := SHA256Prefixed(blBytes)
	bl, err := strictjson.DecodeBuildLedger(blBytes)
	if err != nil {
		return model.AuthoringReceipt{}, fmt.Errorf("unattested-oracle-binary: invalid build ledger: %w", err)
	}
	if bl.LineageManifestSHA256 != lmSHA {
		return model.AuthoringReceipt{}, fmt.Errorf("unattested-oracle-binary: build ledger lineage_manifest_sha256 %s != %s", bl.LineageManifestSHA256, lmSHA)
	}

	// Verify Encoder A & Encoder B lineage independence.
	encSpecA, okA := lm.Encoders[encoderAID]
	encSpecB, okB := lm.Encoders[encoderBID]
	if !okA || !okB || !encSpecA.AuthoringEligible || !encSpecB.AuthoringEligible {
		return model.AuthoringReceipt{}, fmt.Errorf("unattested-oracle-binary: encoder %q or %q missing or ineligible in lineage manifest", encoderAID, encoderBID)
	}
	if encSpecA.EncoderLineageID == "" || encSpecA.EncoderLineageID == encSpecB.EncoderLineageID {
		return model.AuthoringReceipt{}, fmt.Errorf("non-disjoint-oracle-lineage: encoders %q and %q share encoder_lineage_id %q", encoderAID, encoderBID, encSpecA.EncoderLineageID)
	}
	checkEncPin := func(id string, spec model.EncoderLineageSpec) (model.AttestedEncoderRecord, error) {
		lockBytes, rerr := strictjson.ReadBoundedFile(filepath.Join(repoRoot, spec.LockfileOrPinPath), strictjson.MaxDocumentBytes)
		if rerr != nil {
			return model.AttestedEncoderRecord{}, fmt.Errorf("unattested-oracle-binary: read %s: %w", spec.LockfileOrPinPath, rerr)
		}
		lockSHA := SHA256Prefixed(lockBytes)
		if lockSHA != spec.LockfileSHA256 {
			return model.AttestedEncoderRecord{}, fmt.Errorf("unattested-oracle-binary: encoder %s lockfile sha256 %s != %s", id, lockSHA, spec.LockfileSHA256)
		}
		artBytes, rerr := strictjson.ReadBoundedFile(filepath.Join(repoRoot, spec.ArtifactPath), strictjson.MaxDocumentBytes)
		if rerr != nil {
			return model.AttestedEncoderRecord{}, fmt.Errorf("unattested-oracle-binary: read %s: %w", spec.ArtifactPath, rerr)
		}
		return model.AttestedEncoderRecord{
			EncoderID:        id,
			EncoderLineageID: spec.EncoderLineageID,
			LockfileSHA256:   lockSHA,
			ArtifactSHA256:   SHA256Prefixed(artBytes),
		}, nil
	}
	attEncA, err := checkEncPin(encoderAID, encSpecA)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	attEncB, err := checkEncPin(encoderBID, encSpecB)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}

	// Verify Driver A & Driver B executable digests against build-ledger + lineage-manifest (CTRL-06).
	attestDriver := func(execPath string) (model.AttestedDriverRecord, model.DriverLineageSpec, error) {
		absPath, err := filepath.Abs(execPath)
		if err != nil {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, err
		}
		binSHA, err := containment.HashRegularExecutable(absPath)
		if err != nil {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, fmt.Errorf("unattested-oracle-binary: %w", err)
		}
		var matched *model.BuiltArtifact
		for _, entry := range bl.Binaries {
			if entry.BinarySHA256 == binSHA {
				cp := entry
				matched = &cp
				break
			}
		}
		if matched == nil {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, fmt.Errorf("unattested-oracle-binary: binary %s (%s) not present in audited build ledger", filepath.Base(absPath), binSHA)
		}
		dSpec, ok := lm.Drivers[matched.DriverID]
		if !ok || !dSpec.AuthoringEligible {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, fmt.Errorf("unattested-oracle-binary: driver %q missing or not authoring_eligible in lineage manifest", matched.DriverID)
		}
		lockBytes, err := strictjson.ReadBoundedFile(filepath.Join(repoRoot, dSpec.LockfilePath), strictjson.MaxDocumentBytes)
		if err != nil {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, fmt.Errorf("unattested-oracle-binary: read lockfile %s: %w", dSpec.LockfilePath, err)
		}
		actualLockSHA := SHA256Prefixed(lockBytes)
		if actualLockSHA != dSpec.LockfileSHA256 || matched.LockfileSHA256 != dSpec.LockfileSHA256 {
			return model.AttestedDriverRecord{}, model.DriverLineageSpec{}, fmt.Errorf("unattested-oracle-binary: driver %s lockfile sha256 mismatch", matched.DriverID)
		}
		return model.AttestedDriverRecord{
			DriverID:        matched.DriverID,
			Mode:            "ed25519-rfc8032-strict",
			EngineLineageID: dSpec.EngineLineageID,
			BinarySHA256:    binSHA,
			LockfileSHA256:  actualLockSHA,
		}, dSpec, nil
	}

	attDrvA, _, err := attestDriver(driverAPath)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	attDrvB, _, err := attestDriver(driverBPath)
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	if attDrvA.EngineLineageID == "" || attDrvA.EngineLineageID == attDrvB.EngineLineageID {
		return model.AuthoringReceipt{}, fmt.Errorf("non-disjoint-oracle-lineage: %s and %s share engine_lineage_id %q", attDrvA.DriverID, attDrvB.DriverID, attDrvA.EngineLineageID)
	}

	// Re-verify dual JCS byte identity on every L2 vector in the pack.
	pyPath := filepath.Join(repoRoot, encSpecB.ArtifactPath)
	if encSpecA.Kind == "python-script" {
		pyPath = filepath.Join(repoRoot, encSpecA.ArtifactPath)
	}
	l2Count := 0
	for _, v := range vectors {
		if v.CaseLayer == "L2" {
			l2Count++
			rawTx, herr := hex.DecodeString(v.TranscriptHex)
			if herr != nil {
				return model.AuthoringReceipt{}, herr
			}
			reCanon, jerr := DualEncodeJCS(rawTx, pyPath)
			if jerr != nil {
				return model.AuthoringReceipt{}, fmt.Errorf("L2 vector %s failed dual JCS check: %w", v.CaseID, jerr)
			}
			if !bytes.Equal(reCanon, rawTx) {
				return model.AuthoringReceipt{}, fmt.Errorf("L2 vector %s transcript bytes are not canonical JCS", v.CaseID)
			}
		}
	}

	budgets := model.ContainmentBudgets{
		PerCaseTimeoutMs:   5000,
		SessionTimeoutMs:   60000,
		MaxFrameBytes:      containment.DefaultMaxFrameBytes,
		MaxStderrBytes:     containment.DefaultMaxStderrBytes,
		MemoryEnforced:     false,
		ProcessGroupKill:   true,
		StrictEnvAllowlist: true,
	}

	absA, _ := filepath.Abs(driverAPath)
	absB, _ := filepath.Abs(driverBPath)

	recA, obsA, err := driver.RunSession("oracle-a:strict", "qualification", absA, nil, "author-strict-a", "ed25519-rfc8032-strict", vectors, budgets)
	if err != nil || !recA.ContainmentPassed || len(obsA) != len(vectors) {
		return model.AuthoringReceipt{}, fmt.Errorf("oracle A strict session failed: %v (%s)", err, recA.ProtocolFaultMsg)
	}
	recB, obsB, err := driver.RunSession("oracle-b:strict", "qualification", absB, nil, "author-strict-b", "ed25519-rfc8032-strict", vectors, budgets)
	if err != nil || !recB.ContainmentPassed || len(obsB) != len(vectors) {
		return model.AuthoringReceipt{}, fmt.Errorf("oracle B strict session failed: %v (%s)", err, recB.ProtocolFaultMsg)
	}
	for i, v := range vectors {
		if ok, diag := oracle.GradeObservation(v, obsA[i], recA.Capabilities); !ok {
			return model.AuthoringReceipt{}, fmt.Errorf("oracle A failed invariant on %s: %s", v.CaseID, diag.Message)
		}
		if ok, diag := oracle.GradeObservation(v, obsB[i], recB.Capabilities); !ok {
			return model.AuthoringReceipt{}, fmt.Errorf("oracle B failed invariant on %s: %s", v.CaseID, diag.Message)
		}
	}

	// Verify Invariant 3: Dual lax-verifier witnesses (go-stdlib small-order accept + non-small-R small-order-A + equation-valid small-R + dalek-default + go-zip215).
	goPath, rustPath := absA, absB
	if attDrvA.DriverID == "rust-ed25519-dalek" {
		rustPath, goPath = absA, absB
	}
	recStdlib, obsStdlib, err := driver.RunSession("witness:go-stdlib", "migration-baseline", goPath, nil, "witness-stdlib", "ed25519-go-stdlib", vectors, budgets)
	if err != nil || !recStdlib.ContainmentPassed || len(obsStdlib) != len(vectors) {
		return model.AuthoringReceipt{}, fmt.Errorf("witness go-stdlib session failed: %v (%s)", err, recStdlib.ProtocolFaultMsg)
	}
	recDalekDef, obsDalekDef, err := driver.RunSession("witness:dalek-default", "migration-baseline", rustPath, nil, "witness-dalek-def", "ed25519-dalek-default", vectors, budgets)
	if err != nil || !recDalekDef.ContainmentPassed || len(obsDalekDef) != len(vectors) {
		return model.AuthoringReceipt{}, fmt.Errorf("witness dalek-default session failed: %v (%s)", err, recDalekDef.ProtocolFaultMsg)
	}
	recZip, obsZip, err := driver.RunSession("witness:go-zip215", "migration-baseline", goPath, nil, "witness-zip215", "ed25519-zip215", vectors, budgets)
	if err != nil || !recZip.ContainmentPassed || len(obsZip) != len(vectors) {
		return model.AuthoringReceipt{}, fmt.Errorf("witness go-zip215 session failed: %v (%s)", err, recZip.ProtocolFaultMsg)
	}

	var stdlibSmallOrder, nonSmallRSmallA, smallREqValid, dalekDefAccepted, goZipAccepted []string
	for i, v := range vectors {
		if v.ExpectedDisposition == "rejected" {
			if v.CaseClass == "NEG-KEY-SMALL-ORDER" && obsStdlib[i].Disposition == "accepted" {
				stdlibSmallOrder = append(stdlibSmallOrder, v.CaseID)
			}
			if v.CaseClass == "NEG-KEY-SMALL-ORDER" && v.Operation == "verify-detached" &&
				knownSmallOrderPublicKeys[strings.ToLower(v.PublicKeyHex)] && !isNonCanonicalFieldHex(v.PublicKeyHex) &&
				len(v.SignatureHex) == 128 && strings.HasPrefix(v.SignatureHex, ed25519BasepointHex) &&
				obsStdlib[i].Disposition == "accepted" && obsDalekDef[i].Disposition == "accepted" && obsZip[i].Disposition == "accepted" {
				nonSmallRSmallA = append(nonSmallRSmallA, v.CaseID)
			}
			if v.CaseClass == "NEG-SIG-SMALL-ORDER-R" && v.SourceID == "dual-oracle-small-r" &&
				obsStdlib[i].Disposition == "accepted" && obsDalekDef[i].Disposition == "accepted" && obsZip[i].Disposition == "accepted" {
				smallREqValid = append(smallREqValid, v.CaseID)
			}
			if obsDalekDef[i].Disposition == "accepted" {
				dalekDefAccepted = append(dalekDefAccepted, v.CaseID)
			}
			if obsZip[i].Disposition == "accepted" {
				goZipAccepted = append(goZipAccepted, v.CaseID)
			}
		}
	}
	sort.Strings(stdlibSmallOrder)
	sort.Strings(nonSmallRSmallA)
	sort.Strings(smallREqValid)
	sort.Strings(dalekDefAccepted)
	sort.Strings(goZipAccepted)

	if len(stdlibSmallOrder) == 0 || len(nonSmallRSmallA) == 0 || len(smallREqValid) == 0 || len(dalekDefAccepted) == 0 || len(goZipAccepted) == 0 {
		return model.AuthoringReceipt{}, fmt.Errorf(
			"invariant-3-witness-missing: stdlib=%d nonSmallRSmallA=%d smallREqValid=%d dalekDefault=%d goZip215=%d",
			len(stdlibSmallOrder), len(nonSmallRSmallA), len(smallREqValid), len(dalekDefAccepted), len(goZipAccepted),
		)
	}

	receipt := model.AuthoringReceipt{
		Schema:                "cofferpresser/authoring-receipt/v0",
		PackID:                m.PackID,
		PackSHA256:            m.PackSHA256,
		PurposeProfileID:      pp.PurposeProfileID,
		PurposeProfileSHA256:  ppSHA,
		ResolvedRevisions:     resolvedRevs,
		LineageManifestSHA256: lmSHA,
		BuildLedgerSHA256:     blSHA,
		BuildLinkageTrust:     bl.BuildLinkageTrust,
		BuilderAuthority:      bl.BuilderAuthority,
		TrustBoundaryNotice:   bl.TrustBoundaryNotice,
		Encoders:              []model.AttestedEncoderRecord{attEncA, attEncB},
		StrictOracles:         []model.AttestedDriverRecord{attDrvA, attDrvB},
		LaxWitnesses: model.LaxWitnessSummary{
			StdlibSmallOrderAcceptedCases:  stdlibSmallOrder,
			NonSmallOrderRSmallOrderACases: nonSmallRSmallA,
			SmallOrderREquationValidCases:  smallREqValid,
			DalekDefaultAcceptedCases:      dalekDefAccepted,
			GoZIP215AcceptedCases:          goZipAccepted,
		},
		CaseCount:         len(vectors),
		L2TranscriptCount: l2Count,
		Verified:          true,
	}
	rBytes, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return model.AuthoringReceipt{}, err
	}
	rBytes = append(rBytes, '\n')
	if err := os.WriteFile(outReceiptPath, rBytes, 0o644); err != nil {
		return model.AuthoringReceipt{}, err
	}
	return receipt, nil
}

// Pure byte-structural classification helpers (zero curve math in coordinator!).
var knownSmallOrderPublicKeys = map[string]bool{
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0000000000000000000000000000000000000000000000000000000000000080": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa": true,
}

func isNonCanonicalFieldHex(h string) bool {
	hl := strings.ToLower(h)
	b, err := hex.DecodeString(hl)
	if err != nil || len(b) != 32 {
		return true
	}
	if hl == ed25519NegZeroY1Hex || hl == ed25519NegZeroYPMinus1Hex {
		return true
	}
	pBytes, _ := hex.DecodeString(ed25519FieldPrimeHex)
	b[31] &= 0x7f
	for i := 31; i >= 0; i-- {
		if b[i] < pBytes[i] {
			return false
		}
		if b[i] > pBytes[i] {
			return true
		}
	}
	return true
}

func isStrictValidPublicKeyHex(h string) bool {
	if len(h) != 64 || knownSmallOrderPublicKeys[strings.ToLower(h)] || isNonCanonicalFieldHex(h) {
		return false
	}
	return true
}

func classifyL1Negative(pkHex, sigHex string, flags []string) (string, string) {
	pkHex = strings.ToLower(pkHex)
	if len(pkHex) != 64 {
		return "NEG-KEY-LENGTH", "key-malformed"
	}
	if knownSmallOrderPublicKeys[pkHex] {
		if isNonCanonicalFieldHex(pkHex) {
			return "NEG-KEY-NONCANONICAL", "key-malformed"
		}
		return "NEG-KEY-SMALL-ORDER", "key-malformed"
	}
	if isNonCanonicalFieldHex(pkHex) {
		return "NEG-KEY-NONCANONICAL", "key-malformed"
	}
	for _, f := range flags {
		if f == "SmallPublicKey" || f == "SmallOrderPublicKey" {
			return "NEG-KEY-SMALL-ORDER", "key-malformed"
		}
		if f == "InvalidEncoding" {
			return "NEG-SIG-NONCANONICAL-R", "proof-invalid"
		}
	}
	if len(sigHex) != 128 {
		return "NEG-SIG-LENGTH", "proof-malformed"
	}
	for _, f := range flags {
		if f == "SignatureMalleability" {
			return "NEG-SIG-SCALAR-GE-L", "proof-invalid"
		}
	}
	return "NEG-TAMPER-BITS", "proof-invalid"
}

func addOrderL32LEHex(sHex string) string {
	sBytes, _ := hex.DecodeString(sHex)
	lBytes, _ := hex.DecodeString(ed25519OrderLHex)
	var out [32]byte
	var carry uint16
	for i := 0; i < 32; i++ {
		sum := uint16(sBytes[i]) + uint16(lBytes[i]) + carry
		out[i] = byte(sum & 0xff)
		carry = sum >> 8
	}
	return hex.EncodeToString(out[:])
}
