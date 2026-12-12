package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Build-time variables injected via -ldflags "-X github.com/d0rvin/hushgate/internal/version.<var>=..."
// following the Helm Makefile convention.
var (
	// version is the semantic version (e.g. "v1.0.0").
	version = "v1.0.0"

	// gitCommit is the full Git SHA-1 commit hash.
	gitCommit = ""
)

// BuildInfo describes the compiled binary's version and provenance metadata.
type BuildInfo struct {
	Version     string `json:"version"`
	GitCommit   string `json:"git_commit"`
	ShortCommit string `json:"short_commit"`
	GoVersion   string `json:"go_version"`
	Platform    string `json:"platform"`
}

// GetVersion returns the display version string (e.g. "v1.0.0").
func GetVersion() string {
	v := strings.TrimSpace(version)
	if v == "" {
		return "v0.0.0"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return v
}

// GetCleanVersion returns a bare numeric semver string suitable for OS app metadata
// such as CFBundleShortVersionString, Windows VS_VERSIONINFO, and mygo.App.SetVersion.
func GetCleanVersion() string {
	v := strings.TrimSpace(version)
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexAny(v, "+-"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return "0.0.0"
	}
	return v
}

// GetGitCommit returns the full Git commit SHA, falling back to Go's embedded VCS build info.
func GetGitCommit() string {
	c := strings.TrimSpace(gitCommit)
	if c == "" {
		c = readVCSRevision()
	}
	if c == "" {
		return "unknown"
	}
	return c
}

// GetShortCommit returns a clean 7-character short commit SHA.
func GetShortCommit() string {
	c := GetGitCommit()
	if c == "unknown" {
		return "unknown"
	}
	if len(c) > 7 {
		return c[:7]
	}
	return c
}

// Get returns a complete BuildInfo snapshot.
func Get() BuildInfo {
	return BuildInfo{
		Version:     GetVersion(),
		GitCommit:   GetGitCommit(),
		ShortCommit: GetShortCommit(),
		GoVersion:   runtime.Version(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// String formats a concise single-line version string for CLI banners and --version output.
func String() string {
	info := Get()
	return fmt.Sprintf("%s (commit %s, %s, %s)", info.Version, info.ShortCommit, info.GoVersion, info.Platform)
}

func readVCSRevision() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
