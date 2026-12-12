//go:build ignore

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type buildOpts struct {
	CGOEnabled string
	Tags       string
	GoFlags    string
	LDFlags    string
	WinLDFlags string
}

func main() {
	mode := flag.String("mode", "", "Action: build-ui | build-server | build-cross-ui | build-cross-server | checksum | clean | test-1tb")
	targetOS := flag.String("os", runtime.GOOS, "Target GOOS (darwin, linux, windows)")
	targetArch := flag.String("arch", runtime.GOARCH, "Target GOARCH (amd64, arm64)")
	platforms := flag.String("platforms", "darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64", "Space-separated os/arch targets")
	uiBinName := flag.String("ui-binname", "hushgate", "UI binary base name")
	srvBinName := flag.String("server-binname", "hushgate-server", "Server binary base name")
	distDir := flag.String("dist-dir", "dist", "Unified build output directory")
	ldflags := flag.String("ldflags", "-w -s", "Go linker flags")
	winLdflags := flag.String("win-ldflags", "-w -s -H=windowsgui", "Go linker flags for Windows UI")
	tags := flag.String("tags", "", "Go build tags")
	goflags := flag.String("goflags", "", "Extra Go build/test flags")
	cgo := flag.String("cgo", "0", "CGO_ENABLED value")
	flag.Parse()

	opts := buildOpts{
		CGOEnabled: *cgo,
		Tags:       *tags,
		GoFlags:    *goflags,
		LDFlags:    *ldflags,
		WinLDFlags: *winLdflags,
	}

	var err error
	switch *mode {
	case "build-ui":
		err = buildBinaries([][2]string{{*targetOS, *targetArch}}, "./cmd/ui", *uiBinName, *distDir, opts, true)
	case "build-server":
		err = buildBinaries([][2]string{{*targetOS, *targetArch}}, "./cmd/server", *srvBinName, *distDir, opts, false)
	case "build-cross-ui":
		err = buildBinaries(parsePlatforms(*platforms), "./cmd/ui", *uiBinName, *distDir, opts, true)
	case "build-cross-server":
		err = buildBinaries(parsePlatforms(*platforms), "./cmd/server", *srvBinName, *distDir, opts, false)
	case "checksum":
		err = generateChecksums(*distDir)
	case "clean":
		err = cleanArtifacts(*distDir)
	case "test-1tb":
		err = runTest1TB(opts.GoFlags)
	default:
		err = fmt.Errorf("unknown -mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "package error: %v\n", err)
		os.Exit(1)
	}
}

func parsePlatforms(raw string) [][2]string {
	var out [][2]string
	for _, tok := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		parts := strings.Split(tok, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			out = append(out, [2]string{parts[0], parts[1]})
		}
	}
	return out
}

func goBuild(goos, goarch, pkg, outPath string, opts buildOpts, isUI bool) error {
	args := []string{"build"}
	if extra := strings.Fields(opts.GoFlags); len(extra) > 0 {
		args = append(args, extra...)
	}
	args = append(args, "-trimpath")
	if t := strings.TrimSpace(opts.Tags); t != "" {
		args = append(args, "-tags", t)
	}
	lf := opts.LDFlags
	if isUI && goos == "windows" && strings.TrimSpace(opts.WinLDFlags) != "" {
		lf = opts.WinLDFlags
	}
	if strings.TrimSpace(lf) != "" {
		args = append(args, "-ldflags", lf)
	}
	args = append(args, "-o", outPath, pkg)

	cmd := exec.Command("go", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = setEnvOverrides(os.Environ(), map[string]string{
		"CGO_ENABLED": opts.CGOEnabled,
		"GOOS":        goos,
		"GOARCH":      goarch,
	})
	return cmd.Run()
}

func setEnvOverrides(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		matched := false
		for ovk := range overrides {
			if strings.EqualFold(k, ovk) {
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func buildBinaries(targets [][2]string, pkg, binName, distDir string, opts buildOpts, isUI bool) error {
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return err
	}
	for _, t := range targets {
		goos, goarch := t[0], t[1]
		ext := ""
		if goos == "windows" {
			ext = ".exe"
		}
		outPath := filepath.Join(distDir, fmt.Sprintf("%s-%s-%s%s", binName, goos, goarch, ext))
		fmt.Printf("  -> %s\n", outPath)
		if err := goBuild(goos, goarch, pkg, outPath, opts, isUI); err != nil {
			return fmt.Errorf("go build %s (%s/%s): %w", pkg, goos, goarch, err)
		}
	}
	return nil
}

func writeChecksumFile(binPath string) error {
	sum, err := sha256File(binPath)
	if err != nil {
		return err
	}
	base := filepath.Base(binPath)
	sumPath := binPath + ".sha256sum"
	content := fmt.Sprintf("%s  %s\n", sum, base)
	return os.WriteFile(sumPath, []byte(content), 0o644)
}

func generateChecksums(distDir string) error {
	entries, err := os.ReadDir(distDir)
	if err != nil {
		return err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".sha256sum") || strings.HasSuffix(name, ".sha256") || name == "SHA256SUMS" {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	if len(files) == 0 {
		return fmt.Errorf("no binary artifacts found in %s", distDir)
	}
	for _, name := range files {
		full := filepath.Join(distDir, name)
		if err := writeChecksumFile(full); err != nil {
			return err
		}
		fmt.Printf("  -> %s.sha256sum\n", full)
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func cleanArtifacts(distDir string) error {
	if err := cleanDirs(distDir, "assets"); err != nil {
		return err
	}
	for _, pattern := range []string{
		filepath.Join("cmd", "ui", "*.syso"),
		filepath.Join("cmd", "server", "*.syso"),
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		for _, m := range matches {
			if err := os.Remove(m); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func cleanDirs(dirs ...string) error {
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" || d == "." || d == "/" {
			continue
		}
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	return nil
}

func runTest1TB(goflags string) error {
	args := []string{"test"}
	if extra := strings.Fields(goflags); len(extra) > 0 {
		args = append(args, extra...)
	}
	args = append(args, "-v", "-count=1", "-timeout", "120m", "-run", "^TestV2Forward1TB$", "./internal/tunnel")
	cmd := exec.Command("go", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = setEnvOverrides(os.Environ(), map[string]string{
		"HUSHGATE_TEST_1TB": "1",
	})
	return cmd.Run()
}
