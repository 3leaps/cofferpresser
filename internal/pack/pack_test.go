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
	input := []byte(`{"\ufb00":1,"\ud83d\ude00":2,"\u00e9":3,"neg_zero":-0.0,"sci":0.0000001,"big":1e20}`)
	out, err := DualEncodeJCS(input, pyPath)
	if err != nil {
		t.Fatalf("DualEncodeJCS failed: %v", err)
	}
	want := `{"big":100000000000000000000,"neg_zero":0,"sci":1e-7,"é":3,"😀":2,"ﬀ":1}`
	if string(out) != want {
		t.Fatalf("canonical JCS mismatch:\ngot:  %s\nwant: %s", string(out), want)
	}
}

func TestVerifyNotInsideGitRejectsRepoSubdir(t *testing.T) {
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
}
