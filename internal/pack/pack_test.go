package pack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/cofferpresser/internal/containment"
)

func TestDualEncodeJCSUTF16SurrogateOrderAndNumbers(t *testing.T) {
	pyPath, err := filepath.Abs("../../scripts/jcs_encoder_py.py")
	if err != nil {
		t.Fatal(err)
	}
	// \ud83d\ude00 (UTF-16 0xD83D 0xDE00) MUST sort BEFORE \ufb00 (UTF-16 0xFB00), opposite to UTF-8 byte order!
	// Also exercises fractional leading-zero numbers (0.1, -0.1, 0.125, -0.00125, 0.000001, 0.0000009, 0.0000001, 1e20).
	input := []byte(`{"\ufb00":1,"\ud83d\ude00":2,"\u00e9":3,"neg_zero":-0.0,"f1":0.1,"nf1":-0.1,"f2":0.125,"nf3":-0.00125,"f6":0.000001,"sci9":0.0000009,"sci":0.0000001,"big":1e20}`)
	out, err := DualEncodeJCS(input, pyPath)
	if err != nil {
		t.Fatalf("DualEncodeJCS failed: %v", err)
	}
	want := `{"big":100000000000000000000,"f1":0.1,"f2":0.125,"f6":0.000001,"neg_zero":0,"nf1":-0.1,"nf3":-0.00125,"sci":1e-7,"sci9":9e-7,"é":3,"😀":2,"ﬀ":1}`
	if string(out) != want {
		t.Fatalf("canonical JCS mismatch:\ngot:  %s\nwant: %s", string(out), want)
	}
}

func TestVerifyNotInsideGitRejectsRepoSubdirAndSymlink(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := containment.VerifyNotInsideGit(cwd); err == nil {
		t.Fatal("expected VerifyNotInsideGit to reject directory inside git repository")
	}
	tmp, err := os.MkdirTemp("", "cofferpresser-non-git-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	if err := containment.VerifyNotInsideGit(tmp); err != nil {
		t.Fatalf("expected temp dir outside git to pass, got: %v", err)
	}
	// Symlink inside non-git temp dir pointing into git worktree MUST be rejected.
	symlinkIntoGit := filepath.Join(tmp, "link-into-repo")
	if err := os.Symlink(cwd, symlinkIntoGit); err != nil {
		t.Fatal(err)
	}
	if err := containment.VerifyNotInsideGit(symlinkIntoGit); err == nil {
		t.Fatal("expected VerifyNotInsideGit to reject symlink resolving inside git repository")
	}
	if err := containment.VerifyNotInsideGit(filepath.Join(symlinkIntoGit, "nonexistent-leaf")); err == nil {
		t.Fatal("expected VerifyNotInsideGit to reject nonexistent child beneath symlink into git repository")
	}
	// Symlink + ".." traversal (external/link/../scratch where link -> repo/subdir) MUST also be rejected,
	// because OS traversal enters repo/scratch rather than external/scratch.
	if err := containment.VerifyNotInsideGit(symlinkIntoGit + "/../escaped-into-repo-parent"); err == nil {
		t.Fatal("expected VerifyNotInsideGit to reject symlink/.. traversal entering git repository")
	}
}

func TestRunBoundedCommandRejectsStdoutStderrOverflowAndTimeout(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cofferpresser-bounded-cmd-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	env := []string{"HOME=" + tmp, "TMPDIR=" + tmp, "LC_ALL=C"}

	// 1. Stdout overflow fails closed.
	_, err = containment.RunBoundedCommand(tmp, env, "/bin/sh", []string{"-c", "printf '%0512d' 0"}, nil, 128, 128, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "stdout exceeded") {
		t.Fatalf("expected stdout overflow rejection, got: %v", err)
	}

	// 2. Stderr overflow fails closed even when stdout is valid and process exits 0.
	_, err = containment.RunBoundedCommand(tmp, env, "/bin/sh", []string{"-c", "printf 'ok'; printf '%0512d' 0 >&2"}, nil, 128, 128, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "stderr exceeded") {
		t.Fatalf("expected stderr overflow rejection, got: %v", err)
	}

	// 3. Wall-clock timeout fails closed and kills child group.
	_, err = containment.RunBoundedCommand(tmp, env, "/bin/sh", []string{"-c", "sleep 5"}, nil, 128, 128, 150*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout rejection, got: %v", err)
	}
}

func TestClassifyEd25519Order4NegZeroAndYPlusP(t *testing.T) {
	// 0000...0080 (y = 0, sign = 1) is canonical order-4 torsion, NOT -0.
	if isNonCanonicalFieldHex(ed25519Order4Sign1Hex) {
		t.Fatalf("0000...0080 must not be classified as non-canonical field/-0")
	}
	cls, code := classifyL1Negative(ed25519Order4Sign1Hex, strings.Repeat("00", 64), nil)
	if cls != "NEG-KEY-SMALL-ORDER" || code != "key-malformed" {
		t.Fatalf("expected NEG-KEY-SMALL-ORDER/key-malformed for 0000...0080, got %s/%s", cls, code)
	}

	// True RFC 8032 §5.1.3 -0 encodings (0100...0080 and ecff...ffff) and y = 3 + p < 2^255 are NEG-KEY-NONCANONICAL.
	for _, h := range []string{ed25519NegZeroY1Hex, ed25519NegZeroYPMinus1Hex, ed25519NonSmallOrderY3PlusPHex} {
		if !isNonCanonicalFieldHex(h) {
			t.Fatalf("expected %s to be classified as non-canonical", h)
		}
		c, rc := classifyL1Negative(h, strings.Repeat("00", 64), nil)
		if c != "NEG-KEY-NONCANONICAL" || rc != "key-malformed" {
			t.Fatalf("expected NEG-KEY-NONCANONICAL/key-malformed for %s, got %s/%s", h, c, rc)
		}
	}
}
