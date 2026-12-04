package buildinfo

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
)

// Populated via -ldflags when built by Makefile; falls back to embedded defaults.
var (
	Version   = "0.1.1"
	Commit    = "dev"
	BuildDate = "unknown"
)

const (
	CruciblePin = "v0.2.15@daa9106d085caa3365dfb5e8e32578f5256e47b7"
	SchemaSuite = "cofferpresser/v0"
)

type Info struct {
	Binary      string `json:"binary"`
	Version     string `json:"version"`
	Commit      string `json:"commit"`
	BuildDate   string `json:"build_date"`
	GoVersion   string `json:"go_version"`
	Platform    string `json:"platform"`
	CruciblePin string `json:"crucible_pin"`
	SchemaSuite string `json:"schema_suite"`
}

func Current(versionOverride string) Info {
	v := strings.TrimSpace(versionOverride)
	if v == "" {
		v = Version
	}
	return Info{
		Binary:      "cofferpresser",
		Version:     v,
		Commit:      Commit,
		BuildDate:   BuildDate,
		GoVersion:   runtime.Version(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		CruciblePin: CruciblePin,
		SchemaSuite: SchemaSuite,
	}
}

func FormatText(info Info, extended bool) string {
	if !extended {
		return fmt.Sprintf("cofferpresser %s\n", info.Version)
	}
	return fmt.Sprintf(
		"Version:     %s\nCommit:      %s\nBuild Date:  %s\nGo Version:  %s\nPlatform:    %s\nCrucible:    %s\nSchemas:     %s\n",
		info.Version, info.Commit, info.BuildDate, info.GoVersion, info.Platform, info.CruciblePin, info.SchemaSuite,
	)
}

func FormatJSON(info Info) ([]byte, error) {
	return json.MarshalIndent(info, "", "  ")
}
