package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/3leaps/cofferpresser/internal/buildinfo"
	"github.com/3leaps/cofferpresser/internal/containment"
	"github.com/3leaps/cofferpresser/internal/evidence"
	"github.com/3leaps/cofferpresser/internal/model"
	"github.com/3leaps/cofferpresser/internal/pack"
	"github.com/3leaps/cofferpresser/internal/strictjson"
	"github.com/3leaps/cofferpresser/internal/verify"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func emitJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(b, '\n'))
	return err
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(os.Stderr, "Usage: cofferpresser <version|generate|validate|author-receipt|write-build-ledger|run|verify|summarize> [flags]")
		return 0
	}

	switch args[0] {
	case "version":
		fs := flag.NewFlagSet("version", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		extended := fs.Bool("extended", false, "print extended build identity")
		shortExt := fs.Bool("e", false, "print extended build identity")
		format := fs.String("format", "text", "output format: text | json")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		info := buildinfo.Current("")
		if *format == "json" {
			b, err := buildinfo.FormatJSON(info)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if _, err := os.Stdout.Write(append(b, '\n')); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			return 0
		}
		if _, err := os.Stdout.WriteString(buildinfo.FormatText(info, *extended || *shortExt)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	case "generate":
		fs := flag.NewFlagSet("generate", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root for profile resolution")
		suite := fs.String("suite", "ed25519", "cryptographic suite")
		tier := fs.String("tier", "full-qualification", "pack tier: full-qualification | curated-candidate")
		seed := fs.Uint64("seed", 20261130, "deterministic generator seed")
		upstream := fs.String("upstream", "corpus/upstream/ed25519", "upstream corpus directory")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		pyEnc := fs.String("py-encoder", "scripts/jcs_encoder_py.py", "independent Python JCS encoder script")
		goDrv := fs.String("go-driver", "", "absolute path to go-ed25519 driver binary")
		rustDrv := fs.String("rust-driver", "", "absolute path to rust-ed25519-dalek driver binary")
		scratch := fs.String("scratch-dir", os.Getenv("COFFERPRESSER_SCRATCH_DIR"), "isolated non-git scratch dir")
		outDir := fs.String("out", "", "output pack directory")
		format := fs.String("format", "json", "output format: json")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *suite != "ed25519" || *outDir == "" || *goDrv == "" || *rustDrv == "" {
			fmt.Fprintln(os.Stderr, "generate requires --suite ed25519, --go-driver, --rust-driver, and --out")
			return 2
		}
		absGo, _ := filepath.Abs(*goDrv)
		absRust, _ := filepath.Abs(*rustDrv)
		absPy, _ := filepath.Abs(*pyEnc)
		manifest, err := pack.Generate(pack.GenerateOptions{
			RepoRoot:       *repoRoot,
			UpstreamDir:    *upstream,
			PurposePath:    *purpose,
			PyEncoderPath:  absPy,
			GoDriverPath:   absGo,
			RustDriverPath: absRust,
			ScratchDir:     *scratch,
			Seed:           *seed,
			Tier:           *tier,
			OutDir:         *outDir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate error: %v\n", err)
			return 3
		}
		if *format == "json" {
			if err := emitJSON(manifest); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		return 0

	case "validate":
		fs := flag.NewFlagSet("validate", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		packDir := fs.String("pack", "", "pack directory")
		packSHA := fs.String("pack-sha256", "", "expected pack_sha256")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		format := fs.String("format", "json", "output format: json")
		if err := fs.Parse(args[1:]); err != nil || *packDir == "" {
			return 2
		}
		m, vectors, err := pack.LoadAndVerifyPack(*packDir, *packSHA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "validate error: %v\n", err)
			return 3
		}
		pp, ppSHA, resolvedRevs, err := pack.LoadAndVerifyPurposeProfile(*repoRoot, *purpose, m.PurposeProfileSHA256)
		if err != nil {
			fmt.Fprintf(os.Stderr, "validate error: %v\n", err)
			return 3
		}
		if m.PurposeProfileID != pp.PurposeProfileID || !pack.MapsEqual(m.ResolvedRevisions, resolvedRevs) {
			fmt.Fprintf(os.Stderr, "validate error: purpose-profile-mismatch: pack revisions/profile do not match caller purpose profile\n")
			return 3
		}
		if *format == "json" {
			if err := emitJSON(map[string]any{
				"valid":                  true,
				"pack_id":                m.PackID,
				"pack_sha256":            m.PackSHA256,
				"purpose_profile_sha256": ppSHA,
				"case_count":             len(vectors),
			}); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		return 0

	case "write-build-ledger":
		fs := flag.NewFlagSet("write-build-ledger", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		lineagePath := fs.String("lineage-manifest", "config/lineage/lineage-manifest.v0.json", "lineage manifest path")
		authority := fs.String("builder-authority", "local-makefile-builder", "builder workflow or authority asserting binary-to-source/lockfile mapping")
		var driverPairs multiFlag
		fs.Var(&driverPairs, "driver-bin", "driver_id=/abs/path/to/binary (repeatable)")
		outPath := fs.String("out", "bin/build-ledger.v0.json", "output build ledger path")
		if err := fs.Parse(args[1:]); err != nil || len(driverPairs) == 0 || strings.TrimSpace(*authority) == "" {
			return 2
		}
		lmBytes, err := strictjson.ReadBoundedFile(*lineagePath, strictjson.MaxDocumentBytes)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		lmSHA := pack.SHA256Prefixed(lmBytes)
		lm, err := strictjson.DecodeLineageManifest(lmBytes)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		ledger := model.BuildLedger{
			Schema:                "cofferpresser/build-ledger/v0",
			BuildLinkageTrust:     model.BuildLinkageTrustedBuilderAssertion,
			BuilderAuthority:      strings.TrimSpace(*authority),
			TrustBoundaryNotice:   model.DefaultBuildLinkageNotice,
			LineageManifestSHA256: lmSHA,
			Binaries:              make(map[string]model.BuiltArtifact),
		}
		for _, pair := range driverPairs {
			eq := strings.IndexByte(pair, '=')
			if eq <= 0 {
				fmt.Fprintf(os.Stderr, "invalid --driver-bin %q\n", pair)
				return 2
			}
			id := pair[:eq]
			binPath, _ := filepath.Abs(pair[eq+1:])
			dSpec, ok := lm.Drivers[id]
			if !ok {
				fmt.Fprintf(os.Stderr, "unknown driver_id %q in lineage manifest\n", id)
				return 3
			}
			lockBytes, err := strictjson.ReadBoundedFile(filepath.Join(*repoRoot, dSpec.LockfilePath), strictjson.MaxDocumentBytes)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 3
			}
			lockSHA := pack.SHA256Prefixed(lockBytes)
			if lockSHA != dSpec.LockfileSHA256 {
				fmt.Fprintf(os.Stderr, "lockfile sha256 mismatch for %s: %s != %s\n", id, lockSHA, dSpec.LockfileSHA256)
				return 3
			}
			binSHA, err := containment.HashRegularExecutable(binPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 3
			}
			ledger.Binaries[id] = model.BuiltArtifact{
				DriverID:       id,
				SourceDir:      dSpec.SourceDir,
				BinarySHA256:   binSHA,
				LockfilePath:   dSpec.LockfilePath,
				LockfileSHA256: lockSHA,
			}
		}
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		lb, _ := json.MarshalIndent(ledger, "", "  ")
		if err := os.WriteFile(*outPath, append(lb, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := emitJSON(ledger); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	case "author-receipt":
		fs := flag.NewFlagSet("author-receipt", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		packDir := fs.String("pack", "", "pack directory")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		lineage := fs.String("lineage-manifest", "config/lineage/lineage-manifest.v0.json", "lineage manifest JSON")
		ledger := fs.String("build-ledger", "bin/build-ledger.v0.json", "build ledger JSON")
		encA := fs.String("encoder-a", "canonprims-go", "encoder A ID in lineage manifest")
		encB := fs.String("encoder-b", "python-stdlib-jcs", "encoder B ID in lineage manifest")
		drvA := fs.String("driver-a", "", "path to strict oracle driver A")
		drvB := fs.String("driver-b", "", "path to strict oracle driver B")
		out := fs.String("out", "", "output authoring receipt JSON")
		if err := fs.Parse(args[1:]); err != nil || *packDir == "" || *drvA == "" || *drvB == "" || *out == "" {
			fmt.Fprintln(os.Stderr, "author-receipt requires --pack, --driver-a, --driver-b, and --out")
			return 2
		}
		rec, err := pack.AuthorReceipt(*repoRoot, *packDir, *purpose, *lineage, *ledger, *encA, *encB, *drvA, *drvB, *out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "author-receipt error: %v\n", err)
			return 3
		}
		if err := emitJSON(rec); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		runID := fs.String("run-id", "", "run identifier")
		packDir := fs.String("pack", "", "pack directory")
		packSHA := fs.String("pack-sha256", "", "expected pack_sha256")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		purposeSHA := fs.String("purpose-profile-sha256", "", "expected purpose_profile_sha256")
		caseTimeout := fs.Int64("case-timeout-ms", 5000, "per-case wall-clock timeout in milliseconds")
		sessTimeout := fs.Int64("session-timeout-ms", 60000, "session wall-clock timeout in milliseconds")
		var qualSubs, migSubs multiFlag
		fs.Var(&qualSubs, "subject", "qualification subject key=/abs/path:mode[;arg...] (repeatable)")
		fs.Var(&migSubs, "migration-subject", "migration baseline key=/abs/path:mode[;arg...] (repeatable)")
		outDir := fs.String("out", "", "fresh output capture directory")
		if err := fs.Parse(args[1:]); err != nil || *packDir == "" || *outDir == "" {
			return 2
		}
		var specs []evidence.SubjectSpec
		for _, raw := range qualSubs {
			sp, err := evidence.ParseSubjectSpec(raw, "qualification")
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			specs = append(specs, sp)
		}
		for _, raw := range migSubs {
			sp, err := evidence.ParseSubjectSpec(raw, "migration-baseline")
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			specs = append(specs, sp)
		}
		receipt, code, err := evidence.ExecuteRun(evidence.RunOptions{
			RepoRoot:           *repoRoot,
			RunID:              *runID,
			PackDir:            *packDir,
			ExpectedPackSHA:    *packSHA,
			PurposePath:        *purpose,
			ExpectedPurposeSHA: *purposeSHA,
			Subjects:           specs,
			PerCaseTimeoutMs:   *caseTimeout,
			SessionTimeoutMs:   *sessTimeout,
			OutDir:             *outDir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "run error: %v\n", err)
			return code
		}
		if err := emitJSON(receipt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		packDir := fs.String("pack", "", "pack directory")
		packSHA := fs.String("pack-sha256", "", "expected pack_sha256")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		purposeSHA := fs.String("purpose-profile-sha256", "", "expected purpose_profile_sha256")
		roster := fs.String("roster", "", "caller-pinned expected subject roster JSON")
		runDir := fs.String("run", "", "retained run directory")
		runSHA := fs.String("run-manifest-sha256", "", "caller-pinned run-manifest.json sha256")
		reqPass := fs.Bool("require-pass", false, "exit 4/5 when qualification_passed is false")
		format := fs.String("format", "json", "output format: json")
		if err := fs.Parse(args[1:]); err != nil || *packDir == "" || *runDir == "" {
			return 2
		}
		rep, _, _, _, code, err := verify.Verify(verify.Options{
			RepoRoot:               *repoRoot,
			PackDir:                *packDir,
			ExpectedPackSHA:        *packSHA,
			PurposePath:            *purpose,
			ExpectedPurposeSHA:     *purposeSHA,
			RosterPath:             *roster,
			RunDir:                 *runDir,
			ExpectedRunManifestSHA: *runSHA,
			RequirePass:            *reqPass,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "verify error: %v\n", err)
			return code
		}
		if *format == "json" {
			if err := emitJSON(rep); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		return code

	case "summarize":
		fs := flag.NewFlagSet("summarize", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		repoRoot := fs.String("repo-root", ".", "repository root")
		packDir := fs.String("pack", "", "pack directory")
		packSHA := fs.String("pack-sha256", "", "expected pack_sha256")
		purpose := fs.String("purpose-profile", "config/profiles/ed25519/purpose-profile.v0.json", "purpose profile JSON")
		purposeSHA := fs.String("purpose-profile-sha256", "", "expected purpose_profile_sha256")
		roster := fs.String("roster", "", "caller-pinned expected subject roster JSON")
		runDir := fs.String("run", "", "retained run directory")
		runSHA := fs.String("run-manifest-sha256", "", "caller-pinned run-manifest.json sha256")
		format := fs.String("format", "json", "output format: json | markdown")
		if err := fs.Parse(args[1:]); err != nil || *packDir == "" || *runDir == "" {
			return 2
		}
		sum, md, code, err := verify.Summarize(verify.Options{
			RepoRoot:               *repoRoot,
			PackDir:                *packDir,
			ExpectedPackSHA:        *packSHA,
			PurposePath:            *purpose,
			ExpectedPurposeSHA:     *purposeSHA,
			RosterPath:             *roster,
			RunDir:                 *runDir,
			ExpectedRunManifestSHA: *runSHA,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "summarize error: %v\n", err)
			return code
		}
		if *format == "markdown" {
			if _, err := os.Stdout.WriteString(md); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			return 0
		}
		if err := emitJSON(sum); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", args[0])
		return 2
	}
}
