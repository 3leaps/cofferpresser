package pack

import (
	"os"
	"path/filepath"
	"testing"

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
