package verify

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/3leaps/cofferpresser/internal/strictjson"
)

func TestVerifySeparatesManifestPinFromOriginAuthAndRendersFourMarkdownAxes(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	packDir := filepath.Join(repoRoot, "packs/ed25519-wave1-full")
	purposePath := filepath.Join(repoRoot, "config/profiles/ed25519/purpose-profile.v0.json")
	rosterPath := filepath.Join(repoRoot, "config/profiles/ed25519/wave1-roster.v0.json")
	runDir := filepath.Join(repoRoot, "runs/wave1-ed25519-v0")
	pinBytes, err := strictjson.ReadBoundedFile(filepath.Join(repoRoot, "runs/wave1-ed25519-v0.run-manifest-sha256"), strictjson.MaxDocumentBytes)
	if err != nil {
		t.Fatal(err)
	}
	expectedSHA := strings.TrimSpace(string(pinBytes))

	unpinnedRep, _, _, _, code, err := Verify(Options{
		RepoRoot:    repoRoot,
		PackDir:     packDir,
		PurposePath: purposePath,
		RosterPath:  rosterPath,
		RunDir:      runDir,
		RequirePass: true,
	})
	if err != nil || code != 0 {
		t.Fatalf("unpinned Verify failed (code=%d): %v", code, err)
	}
	if unpinnedRep.VerificationLevel != "internal-consistency-against-pinned-pack" || unpinnedRep.RunManifestPinned || unpinnedRep.RunOriginAuthenticated {
		t.Fatalf("unexpected unpinned flags: level=%s pinned=%v originAuth=%v",
			unpinnedRep.VerificationLevel, unpinnedRep.RunManifestPinned, unpinnedRep.RunOriginAuthenticated)
	}

	sumRep, md, scode, serr := Summarize(Options{
		RepoRoot:               repoRoot,
		PackDir:                packDir,
		PurposePath:            purposePath,
		RosterPath:             rosterPath,
		RunDir:                 runDir,
		ExpectedRunManifestSHA: expectedSHA,
	})
	if serr != nil || scode != 0 {
		t.Fatalf("pinned Summarize failed (code=%d): %v", scode, serr)
	}
	if sumRep.VerificationLevel != "pinned-pack-and-run" || !sumRep.RunManifestPinned || sumRep.RunOriginAuthenticated {
		t.Fatalf("unexpected pinned Summarize flags: level=%s pinned=%v originAuth=%v",
			sumRep.VerificationLevel, sumRep.RunManifestPinned, sumRep.RunOriginAuthenticated)
	}

	sections := []string{
		"## 1. Correctness",
		"## 2. Containment",
		"## 3. Migration Divergence",
		"## 4. Telemetry",
	}
	last := -1
	for _, sec := range sections {
		idx := strings.Index(md, sec)
		if idx < 0 || idx <= last {
			t.Fatalf("Markdown summary missing or out-of-order section %q:\n%s", sec, md)
		}
		last = idx
	}
	telemTail := md[last:]
	for _, sub := range []string{"rust-dalek-strict", "go-ed25519-strict", "go-stdlib", "rust-dalek-default", "go-zip215"} {
		if !strings.Contains(telemTail, "| `"+sub+"` |") {
			t.Fatalf("Markdown ## 4. Telemetry missing subject %q:\n%s", sub, telemTail)
		}
	}
}
