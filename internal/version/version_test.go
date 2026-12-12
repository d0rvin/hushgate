package version

import (
	"strings"
	"testing"
)

func TestVersionFormatting(t *testing.T) {
	origVer, origCommit := version, gitCommit
	t.Cleanup(func() {
		version, gitCommit = origVer, origCommit
	})

	version = "v1.0.0"
	gitCommit = "6a30fb56f574dceb16d30862e7ebe194813094eb"

	if got := GetVersion(); got != "v1.0.0" {
		t.Fatalf("GetVersion() = %q, want %q", got, "v1.0.0")
	}
	if got := GetCleanVersion(); got != "1.0.0" {
		t.Fatalf("GetCleanVersion() = %q, want %q", got, "1.0.0")
	}
	if got := GetGitCommit(); got != "6a30fb56f574dceb16d30862e7ebe194813094eb" {
		t.Fatalf("GetGitCommit() = %q", got)
	}
	if got := GetShortCommit(); got != "6a30fb5" {
		t.Fatalf("GetShortCommit() = %q, want %q", got, "6a30fb5")
	}
	if s := String(); !strings.Contains(s, "v1.0.0") || !strings.Contains(s, "6a30fb5") || strings.Contains(s, "dirty") {
		t.Fatalf("unexpected String(): %q", s)
	}

	// Bare numeric version gets "v" prefix automatically.
	version = "1.2.3"
	if got := GetVersion(); got != "v1.2.3" {
		t.Fatalf("GetVersion() = %q, want %q", got, "v1.2.3")
	}
}
