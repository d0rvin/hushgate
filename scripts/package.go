//go:build ignore

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	bundleIconName      = "AppIcon.icns"
	finderHasCustomIcon = 0x0400
)

type buildOpts struct {
	CGOEnabled    string
	Tags          string
	GoFlags       string
	LDFlags       string
	WinLDFlags    string
	AppName       string
	BundleID      string
	Version       string
	IconPath      string
	SignIdentity  string
	MinMacOS      string
	LinuxIconPNG  string
	LinuxIconSVG  string
	DebMaintainer string
}

func main() {
	mode := flag.String("mode", "", "Action: build-ui | build-server | build-cross-ui | build-cross-server | checksum | clean | test-1tb")
	targetOS := flag.String("os", runtime.GOOS, "Target GOOS (darwin, linux, windows)")
	targetArch := flag.String("arch", runtime.GOARCH, "Target GOARCH (amd64, arm64, universal)")
	platforms := flag.String("platforms", "darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64", "Space-separated os/arch targets")
	uiBinName := flag.String("ui-binname", "hushgate", "UI binary base name")
	srvBinName := flag.String("server-binname", "hushgate-server", "Server binary base name")
	distDir := flag.String("dist-dir", "dist", "Unified build output directory")
	ldflags := flag.String("ldflags", "-w -s", "Go linker flags")
	winLdflags := flag.String("win-ldflags", "-w -s -H=windowsgui", "Go linker flags for Windows UI")
	tags := flag.String("tags", "", "Go build tags")
	goflags := flag.String("goflags", "", "Extra Go build/test flags")
	cgo := flag.String("cgo", "0", "CGO_ENABLED value")
	appName := flag.String("app-name", "HushGate", "macOS .app bundle and DMG volume name")
	bundleID := flag.String("bundle-id", "io.github.d0rvin.hushgate", "macOS CFBundleIdentifier")
	version := flag.String("version", "v1.0.0", "Release version for macOS Info.plist")
	iconPath := flag.String("icon", filepath.Join("assets", "hushgate.icns"), "Path to macOS .icns icon file")
	signIdentity := flag.String("sign", "-", "macOS codesign identity ('-' for ad-hoc)")
	minMacOS := flag.String("min-macos", "12.0", "macOS LSMinimumSystemVersion")
	linuxIconPNG := flag.String("linux-icon-png", filepath.Join("assets", "hushgate.png"), "Path to Linux PNG icon file for .deb")
	linuxIconSVG := flag.String("linux-icon-svg", filepath.Join("assets", "hushgate.svg"), "Path to Linux SVG icon file for .deb")
	debMaintainer := flag.String("deb-maintainer", "HushGate <noreply@github.com>", "Debian package Maintainer field")
	flag.Parse()

	opts := buildOpts{
		CGOEnabled:    *cgo,
		Tags:          *tags,
		GoFlags:       *goflags,
		LDFlags:       *ldflags,
		WinLDFlags:    *winLdflags,
		AppName:       *appName,
		BundleID:      *bundleID,
		Version:       *version,
		IconPath:      *iconPath,
		SignIdentity:  *signIdentity,
		MinMacOS:      *minMacOS,
		LinuxIconPNG:  *linuxIconPNG,
		LinuxIconSVG:  *linuxIconSVG,
		DebMaintainer: *debMaintainer,
	}

	var err error
	switch *mode {
	case "build-ui":
		err = buildBinaries([][2]string{{*targetOS, *targetArch}}, "./cmd/ui", *uiBinName, *distDir, opts, true)
	case "build-server":
		err = buildBinaries([][2]string{{*targetOS, *targetArch}}, "./cmd/server", *srvBinName, *distDir, opts, false)
	case "build-cross-ui":
		targets, parseErr := parsePlatforms(*platforms)
		if parseErr != nil {
			err = parseErr
		} else {
			err = buildBinaries(targets, "./cmd/ui", *uiBinName, *distDir, opts, true)
		}
	case "build-cross-server":
		targets, parseErr := parsePlatforms(*platforms)
		if parseErr != nil {
			err = parseErr
		} else {
			err = buildBinaries(targets, "./cmd/server", *srvBinName, *distDir, opts, false)
		}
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

func parsePlatforms(raw string) ([][2]string, error) {
	var out [][2]string
	for _, tok := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		parts := strings.Split(tok, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("invalid platform %q (expected <os>/<arch>)", tok)
		}
		out = append(out, [2]string{parts[0], parts[1]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no target platforms specified")
	}
	return out, nil
}

func goBuild(goos, goarch, pkg, outPath string, opts buildOpts, isUI bool) error {
	if goos == "darwin" && goarch == "universal" {
		return goBuildUniversal(pkg, outPath, opts, isUI)
	}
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

func goBuildUniversal(pkg, outPath string, opts buildOpts, isUI bool) error {
	armPath := outPath + ".arm64"
	amdPath := outPath + ".amd64"
	defer os.Remove(armPath)
	defer os.Remove(amdPath)

	if err := goBuild("darwin", "arm64", pkg, armPath, opts, isUI); err != nil {
		return err
	}
	if err := goBuild("darwin", "amd64", pkg, amdPath, opts, isUI); err != nil {
		return err
	}
	return writeUniversalMachO(outPath, armPath, amdPath)
}

// writeUniversalMachO combines 64-bit Mach-O slices into a universal (fat) binary
// in pure Go (16 KiB slice alignment, compatible with arm64 + amd64 without lipo).
func writeUniversalMachO(outPath string, slicePaths ...string) error {
	const (
		fatMagic = 0xcafebabe
		align    = 14 // 2^14 = 16 KiB
	)
	type machoSlice struct {
		cpuType    uint32
		cpuSubtype uint32
		data       []byte
	}
	var slicesList []machoSlice
	for _, p := range slicePaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if len(data) < 12 || binary.LittleEndian.Uint32(data[0:4]) != 0xfeedfacf {
			return fmt.Errorf("%s is not a 64-bit Mach-O executable", p)
		}
		slicesList = append(slicesList, machoSlice{
			cpuType:    binary.LittleEndian.Uint32(data[4:8]),
			cpuSubtype: binary.LittleEndian.Uint32(data[8:12]),
			data:       data,
		})
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, [2]uint32{fatMagic, uint32(len(slicesList))})
	offset := uint32(1 << align)
	offsets := make([]uint32, len(slicesList))
	for i, s := range slicesList {
		offsets[i] = offset
		_ = binary.Write(&buf, binary.BigEndian, [5]uint32{s.cpuType, s.cpuSubtype, offset, uint32(len(s.data)), align})
		offset += (uint32(len(s.data)) + (1<<align - 1)) &^ (1<<align - 1)
	}
	for i, s := range slicesList {
		if pad := int(offsets[i]) - buf.Len(); pad > 0 {
			buf.Write(make([]byte, pad))
		}
		buf.Write(s.data)
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o755)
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
		if isUI && goos == "darwin" {
			if err := buildDarwinUI(goarch, pkg, binName, distDir, opts); err != nil {
				return err
			}
			continue
		}
		if isUI && goos == "linux" {
			if err := buildLinuxUI(goarch, pkg, binName, distDir, opts); err != nil {
				return err
			}
			continue
		}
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

// buildDarwinUI compiles the macOS UI executable, assembles a properly structured
// <AppName>.app bundle, signs it on macOS, and packages it into a compressed read-only
// .dmg disk image (<binName>-darwin-<arch>.dmg). When cross-building off macOS where
// hdiutil is unavailable, it falls back to archiving <AppName>.app as a .zip with a warning.
func buildDarwinUI(goarch, pkg, binName, distDir string, opts buildOpts) error {
	appName := strings.TrimSpace(opts.AppName)
	if appName == "" {
		appName = "HushGate"
	}
	bundleID := strings.TrimSpace(opts.BundleID)
	if bundleID == "" {
		bundleID = "io.github.d0rvin.hushgate"
	}
	minMacOS := strings.TrimSpace(opts.MinMacOS)
	if minMacOS == "" {
		minMacOS = "12.0"
	}
	signID := strings.TrimSpace(opts.SignIdentity)
	if signID == "" {
		signID = "-"
	}

	work, err := os.MkdirTemp(distDir, ".darwin-pkg-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	binPath := filepath.Join(work, appName)
	if err := goBuild("darwin", goarch, pkg, binPath, opts, true); err != nil {
		return fmt.Errorf("go build %s (darwin/%s): %w", pkg, goarch, err)
	}

	var icns []byte
	if iconPath := strings.TrimSpace(opts.IconPath); iconPath != "" {
		data, err := os.ReadFile(iconPath)
		if err != nil {
			return fmt.Errorf("read macOS icon %s: %w", iconPath, err)
		}
		if !bytes.HasPrefix(data, []byte("icns")) {
			return fmt.Errorf("macOS icon %s is not a valid .icns file", iconPath)
		}
		icns = data
	}

	appPath, err := writeMacOSAppBundle(work, binPath, appName, bundleID, cleanSemver(opts.Version), minMacOS, icns)
	if err != nil {
		return fmt.Errorf("assemble %s.app (darwin/%s): %w", appName, goarch, err)
	}

	if runtime.GOOS != "darwin" {
		zipPath := filepath.Join(distDir, fmt.Sprintf("%s-darwin-%s.zip", binName, goarch))
		tmpZip := filepath.Join(work, "out.zip")
		if err := zipAppBundle(appPath, tmpZip); err != nil {
			return fmt.Errorf("archive %s.app (darwin/%s): %w", appName, goarch, err)
		}
		if err := os.Rename(tmpZip, zipPath); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "warning: .dmg packaging requires macOS (hdiutil); created %s instead\n", zipPath)
		fmt.Printf("  -> %s\n", zipPath)
		return nil
	}

	if err := codesignBundle(appPath, signID); err != nil {
		return fmt.Errorf("codesign %s.app (darwin/%s): %w", appName, goarch, err)
	}

	dmgPath := filepath.Join(distDir, fmt.Sprintf("%s-darwin-%s.dmg", binName, goarch))
	tmpDMG := filepath.Join(work, "out.dmg")
	if err := buildDMG(work, appPath, appName, tmpDMG, signID); err != nil {
		return fmt.Errorf("create DMG (darwin/%s): %w", goarch, err)
	}
	if err := os.Rename(tmpDMG, dmgPath); err != nil {
		return err
	}
	fmt.Printf("  -> %s\n", dmgPath)
	return nil
}

func cleanSemver(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexAny(v, "+-"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return "1.0.0"
	}
	return v
}

func writeMacOSAppBundle(workDir, binPath, appName, bundleID, cleanVer, minMacOS string, icns []byte) (string, error) {
	appDir := filepath.Join(workDir, appName+".app")
	contentsDir := filepath.Join(appDir, "Contents")
	macOSDir := filepath.Join(contentsDir, "MacOS")
	resDir := filepath.Join(contentsDir, "Resources")

	for _, dir := range []string{macOSDir, resDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
	}

	exeDest := filepath.Join(macOSDir, appName)
	if err := os.Rename(binPath, exeDest); err != nil {
		return "", err
	}
	if err := os.Chmod(exeDest, 0o755); err != nil {
		return "", err
	}

	iconFile := ""
	if len(icns) > 0 {
		iconFile = bundleIconName
		if err := os.WriteFile(filepath.Join(resDir, iconFile), icns, 0o644); err != nil {
			return "", err
		}
	}

	// Provide localization folders so macOS AppKit localizes system menus and dialogs.
	for _, lproj := range []string{"en.lproj", "zh-Hans.lproj"} {
		lprojDir := filepath.Join(resDir, lproj)
		if err := os.MkdirAll(lprojDir, 0o755); err != nil {
			return "", err
		}
		plistStrings := renderXMLPlist(map[string]any{
			"CFBundleName":        appName,
			"CFBundleDisplayName": appName,
		})
		if err := os.WriteFile(filepath.Join(lprojDir, "InfoPlist.strings"), plistStrings, 0o644); err != nil {
			return "", err
		}
	}

	info := map[string]any{
		"CFBundleDevelopmentRegion":            "en",
		"CFBundleDisplayName":                  appName,
		"CFBundleExecutable":                   appName,
		"CFBundleIdentifier":                   bundleID,
		"CFBundleInfoDictionaryVersion":        "6.0",
		"CFBundleLocalizations":                []any{"en", "zh-Hans"},
		"CFBundleName":                         appName,
		"CFBundlePackageType":                  "APPL",
		"CFBundleShortVersionString":           cleanVer,
		"CFBundleVersion":                      cleanVer,
		"LSMinimumSystemVersion":               minMacOS,
		"NSHighResolutionCapable":              true,
		"NSPrincipalClass":                     "NSApplication",
		"NSSupportsAutomaticGraphicsSwitching": true,
	}
	if iconFile != "" {
		info["CFBundleIconFile"] = iconFile
	}

	if err := os.WriteFile(filepath.Join(contentsDir, "Info.plist"), renderXMLPlist(info), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(contentsDir, "PkgInfo"), []byte("APPL????"), 0o644); err != nil {
		return "", err
	}
	return appDir, nil
}

func renderXMLPlist(root map[string]any) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`)
	writeXMLPlistValue(&b, root, "")
	b.WriteString("</plist>\n")
	return b.Bytes()
}

func writeXMLPlistValue(b *bytes.Buffer, v any, indent string) {
	esc := func(s string) string {
		var e bytes.Buffer
		_ = xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(indent + "<dict>\n")
		for _, k := range keys {
			fmt.Fprintf(b, "%s\t<key>%s</key>\n", indent, esc(k))
			writeXMLPlistValue(b, val[k], indent+"\t")
		}
		b.WriteString(indent + "</dict>\n")
	case []any:
		b.WriteString(indent + "<array>\n")
		for _, item := range val {
			writeXMLPlistValue(b, item, indent+"\t")
		}
		b.WriteString(indent + "</array>\n")
	case bool:
		if val {
			b.WriteString(indent + "<true/>\n")
		} else {
			b.WriteString(indent + "<false/>\n")
		}
	case string:
		fmt.Fprintf(b, "%s<string>%s</string>\n", indent, esc(val))
	default:
		fmt.Fprintf(b, "%s<string>%s</string>\n", indent, esc(fmt.Sprint(val)))
	}
}

func codesignBundle(appPath, identity string) error {
	args := []string{"--force", "--deep", "--sign", identity}
	if identity != "-" {
		args = append(args, "--options", "runtime", "--timestamp")
	}
	args = append(args, appPath)
	return runTool("codesign", args...)
}

// buildDMG packages appPath into a compressed read-only .dmg with a clean drag-to-Applications
// Finder layout (pure-Go .DS_Store, no AppleScript or Finder automation permissions required)
// and custom volume icon. Supports both older macOS (hdiutil convert) and macOS 26/27+
// (APFS fallback + diskutil image create from).
func buildDMG(workDir, appPath, volumeName, outDMG, signIdentity string) error {
	srcDir := filepath.Join(workDir, "dmg-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return err
	}

	appBundleName := filepath.Base(appPath)
	// Use ditto --noclone so code signature metadata and block sizing are preserved intact.
	if err := runTool("ditto", "--noclone", appPath, filepath.Join(srcDir, appBundleName)); err != nil {
		return err
	}
	if err := os.Symlink("/Applications", filepath.Join(srcDir, "Applications")); err != nil {
		return err
	}
	if err := writeDSStore(filepath.Join(srcDir, ".DS_Store"), appBundleName); err != nil {
		return err
	}

	iconSrc := filepath.Join(appPath, "Contents", "Resources", bundleIconName)
	hasVolumeIcon := false
	if data, err := os.ReadFile(iconSrc); err == nil && len(data) > 0 {
		if err := os.WriteFile(filepath.Join(srcDir, ".VolumeIcon.icns"), data, 0o644); err != nil {
			return err
		}
		hasVolumeIcon = true
	}

	rwDMG := filepath.Join(workDir, "rw.dmg")
	if err := createWritableDMG(volumeName, srcDir, rwDMG); err != nil {
		return err
	}

	mntDir := filepath.Join(workDir, "mnt")
	if err := os.MkdirAll(mntDir, 0o755); err != nil {
		return err
	}
	diskDev, err := hdiutilAttach("-readwrite", "-noverify", "-noautoopen", "-nobrowse", "-mountpoint", mntDir, rwDMG)
	if err != nil {
		return err
	}
	attached := true
	defer func() {
		if attached {
			_ = exec.Command("hdiutil", "detach", "-force", diskDev).Run()
		}
	}()

	if hasVolumeIcon {
		if err := setFinderFlags(mntDir, finderHasCustomIcon); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(filepath.Join(mntDir, ".fseventsd"))
	_ = os.RemoveAll(filepath.Join(mntDir, ".Trashes"))

	if err := hdiutilRetrying("detach", diskDev); err != nil {
		return err
	}
	attached = false

	if err := convertDMG(rwDMG, outDMG); err != nil {
		return err
	}

	if signIdentity != "" && signIdentity != "-" {
		if err := runTool("codesign", "--force", "--timestamp", "--sign", signIdentity, outDMG); err != nil {
			return err
		}
	}
	return nil
}

func createWritableDMG(volumeName, srcDir, outRW string) error {
	var errs []error
	for _, fsType := range []string{"HFS+", "APFS"} {
		args := []string{"create", "-ov", "-volname", volumeName, "-srcfolder", srcDir, "-fs", fsType}
		if fsType == "HFS+" {
			args = append(args, "-fsargs", "-c c=64,a=16,e=16")
		}
		args = append(args, "-format", "UDRW", outRW)

		err := hdiutilRetrying(args...)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("hdiutil create (%s): %w", fsType, err))
		last := err
		if u := errors.Unwrap(err); u != nil {
			last = u
		}
		if isHdiutilBusy(last) {
			break
		}
	}
	return errors.Join(errs...)
}

// convertDMG compresses rwDMG into a read-only ULMO (LZMA, macOS 10.15+) DMG.
// macOS 27 deprecates "hdiutil convert" (failing with EAGAIN) in favor of
// "diskutil image create from".
func convertDMG(rwDMG, outDMG string) error {
	_ = os.Remove(outDMG)
	if exec.Command("diskutil", "image", "create", "from", "-h").Run() == nil {
		return runTool("diskutil", "image", "create", "from", "--format", "ULMO", rwDMG, outDMG)
	}
	return runTool("hdiutil", "convert", rwDMG, "-format", "ULMO", "-ov", "-o", outDMG)
}

func hdiutilAttach(args ...string) (string, error) {
	fullArgs := append([]string{"attach"}, args...)
	cmd := exec.Command("hdiutil", fullArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("hdiutil %s: %w\n%s", strings.Join(fullArgs, " "), err, strings.TrimSpace(stderr.String()))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/disk") {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("hdiutil attach did not report a device:\n%s", strings.TrimSpace(string(out)))
}

func hdiutilRetrying(args ...string) error {
	var firstErr, lastErr error
	for attempt := range 5 {
		lastErr = runTool("hdiutil", args...)
		if lastErr == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = lastErr
		}
		if !isHdiutilBusy(lastErr) {
			break
		}
		if attempt < 4 {
			time.Sleep(time.Duration(2<<attempt) * time.Second)
		}
	}
	if lastErr != firstErr {
		return fmt.Errorf("%w (first attempt: %v)", lastErr, firstErr)
	}
	return lastErr
}

func isHdiutilBusy(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Resource busy")
}

func setFinderFlags(path string, flags uint16) error {
	var info [32]byte
	info[8] = byte(flags >> 8)
	info[9] = byte(flags)
	return runTool("/usr/bin/xattr", "-wx", "com.apple.FinderInfo", hex.EncodeToString(info[:]), path)
}

func runTool(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// zipAppBundle archives a .app directory into outZip in pure Go with explicit POSIX file modes.
func zipAppBundle(appPath, outZip string) error {
	appPath = filepath.Clean(appPath)
	f, err := os.Create(outZip)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	baseDir := filepath.Dir(appPath)
	macOSPrefix := filepath.Base(appPath) + "/Contents/MacOS/"

	walkErr := filepath.Walk(appPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(baseDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if !strings.HasSuffix(rel, "/") {
				rel += "/"
			}
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = rel
			hdr.SetMode(os.ModeDir | 0o755)
			_, err = zw.CreateHeader(hdr)
			return err
		}

		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = rel
		hdr.Method = zip.Deflate
		if strings.HasPrefix(rel, macOSPrefix) {
			hdr.SetMode(0o755)
		} else {
			hdr.SetMode(0o644)
		}

		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(w, src)
		return err
	})

	closeZipErr := zw.Close()
	closeFileErr := f.Close()
	if walkErr != nil {
		return walkErr
	}
	if closeZipErr != nil {
		return closeZipErr
	}
	return closeFileErr
}

// -----------------------------------------------------------------------------
// Pure-Go .DS_Store writer for headless macOS DMG Finder window layout

type dsRecord struct {
	name  string
	code  string
	kind  string
	value []byte
}

func dsLong(name, code string, v uint32) dsRecord {
	return dsRecord{name, code, "long", binary.BigEndian.AppendUint32(nil, v)}
}

func dsBlob(name, code string, b []byte) dsRecord {
	return dsRecord{name, code, "blob", b}
}

func dsIconLocation(name string, x, y int) dsRecord {
	b := binary.BigEndian.AppendUint32(nil, uint32(x))
	b = binary.BigEndian.AppendUint32(b, uint32(y))
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
	return dsBlob(name, "Iloc", b)
}

func (r dsRecord) encode(b []byte) []byte {
	name := utf16.Encode([]rune(r.name))
	b = binary.BigEndian.AppendUint32(b, uint32(len(name)))
	for _, u := range name {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	b = append(b, r.code...)
	b = append(b, r.kind...)
	if r.kind == "blob" {
		b = binary.BigEndian.AppendUint32(b, uint32(len(r.value)))
	}
	return append(b, r.value...)
}

func encodeDSStore(records []dsRecord) ([]byte, error) {
	records = slices.Clone(records)
	slices.SortStableFunc(records, func(a, b dsRecord) int {
		if c := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); c != 0 {
			return c
		}
		return strings.Compare(a.code, b.code)
	})
	node := binary.BigEndian.AppendUint32(nil, 0)
	node = binary.BigEndian.AppendUint32(node, uint32(len(records)))
	for _, r := range records {
		node = r.encode(node)
	}
	const pageSize = 0x1000
	if len(node) > pageSize {
		return nil, fmt.Errorf(".DS_Store records exceed single B-tree page (%d bytes)", len(node))
	}

	const (
		dsdbAddr = 0x20
		rootAddr = 0x800
		nodeAddr = 0x2000
	)
	file := make([]byte, 4+0x4000)
	file[3] = 1
	mem := file[4:]
	be := binary.BigEndian

	copy(mem, "Bud1")
	be.PutUint32(mem[4:], rootAddr)
	be.PutUint32(mem[8:], 0x800)
	be.PutUint32(mem[12:], rootAddr)
	copy(mem[16:], []byte{0, 0, 0x10, 0x0c, 0, 0, 0, 0x87, 0, 0, 0x20, 0x0b, 0, 0, 0, 0})

	be.PutUint32(mem[dsdbAddr:], 2)
	be.PutUint32(mem[dsdbAddr+4:], 0)
	be.PutUint32(mem[dsdbAddr+8:], uint32(len(records)))
	be.PutUint32(mem[dsdbAddr+12:], 1)
	be.PutUint32(mem[dsdbAddr+16:], pageSize)

	root := mem[rootAddr:]
	be.PutUint32(root, 3)
	for i, addr := range []uint32{rootAddr | 11, dsdbAddr | 5, nodeAddr | 13} {
		be.PutUint32(root[8+4*i:], addr)
	}
	p := 8 + 256*4
	be.PutUint32(root[p:], 1)
	root[p+4] = 4
	copy(root[p+5:], "DSDB")
	be.PutUint32(root[p+9:], 1)
	p += 13
	for width := range 32 {
		if width < 6 || width == 11 || width == 13 || width == 31 {
			p += 4
			continue
		}
		be.PutUint32(root[p:], 1)
		be.PutUint32(root[p+4:], 1<<width)
		p += 8
	}

	copy(mem[nodeAddr:], node)
	return file, nil
}

func encodeBinaryPlist(dict map[string]any) []byte {
	keys := make([]string, 0, len(dict))
	for k := range dict {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	type scalarKey struct {
		kind  string
		value any
	}
	objs := []any{dict}
	refs := map[scalarKey]int{}
	ref := func(v any) int {
		k := scalarKey{fmt.Sprintf("%T", v), v}
		if i, ok := refs[k]; ok {
			return i
		}
		refs[k] = len(objs)
		objs = append(objs, v)
		return len(objs) - 1
	}
	keyRefs := make([]int, len(keys))
	for i, k := range keys {
		keyRefs[i] = ref(k)
	}
	valRefs := make([]int, len(keys))
	for i, k := range keys {
		valRefs[i] = ref(dict[k])
	}

	sizeOf := func(n int) int {
		switch v := uint64(n); {
		case v < 1<<8:
			return 1
		case v < 1<<16:
			return 2
		case v < 1<<32:
			return 4
		}
		return 8
	}
	putUint := func(b []byte, v uint64, size int) []byte {
		for i := size - 1; i >= 0; i-- {
			b = append(b, byte(v>>(8*i)))
		}
		return b
	}
	refSize := sizeOf(len(objs))
	appendInt := func(b []byte, v int) []byte {
		switch {
		case v < 0:
			return putUint(append(b, 0x13), uint64(v), 8)
		case v < 1<<8:
			return append(b, 0x10, byte(v))
		case v < 1<<16:
			return putUint(append(b, 0x11), uint64(v), 2)
		case int64(v) < 1<<32:
			return putUint(append(b, 0x12), uint64(v), 4)
		}
		return putUint(append(b, 0x13), uint64(v), 8)
	}
	appendSize := func(b []byte, marker byte, n int) []byte {
		if n < 15 {
			return append(b, marker|byte(n))
		}
		return appendInt(append(b, marker|0xf), n)
	}

	var buf bytes.Buffer
	buf.WriteString("bplist00")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = buf.Len()
		var b []byte
		switch v := o.(type) {
		case map[string]any:
			b = appendSize(b, 0xd0, len(keys))
			for _, r := range keyRefs {
				b = putUint(b, uint64(r), refSize)
			}
			for _, r := range valRefs {
				b = putUint(b, uint64(r), refSize)
			}
		case bool:
			if v {
				b = []byte{0x09}
			} else {
				b = []byte{0x08}
			}
		case int:
			b = appendInt(b, v)
		case float64:
			b = putUint([]byte{0x23}, math.Float64bits(v), 8)
		case string:
			if isASCII(v) {
				b = append(appendSize(b, 0x50, len(v)), v...)
			} else {
				u := utf16.Encode([]rune(v))
				b = appendSize(b, 0x60, len(u))
				for _, c := range u {
					b = binary.BigEndian.AppendUint16(b, c)
				}
			}
		default:
			panic(fmt.Sprintf("encodeBinaryPlist: unsupported type %T", o))
		}
		buf.Write(b)
	}

	tableOffset := buf.Len()
	offsetSize := sizeOf(tableOffset)
	var trailer []byte
	for _, off := range offsets {
		trailer = putUint(trailer, uint64(off), offsetSize)
	}
	trailer = append(trailer, 0, 0, 0, 0, 0, 0, byte(offsetSize), byte(refSize))
	trailer = putUint(trailer, uint64(len(objs)), 8)
	trailer = putUint(trailer, 0, 8)
	trailer = putUint(trailer, uint64(tableOffset), 8)
	buf.Write(trailer)
	return buf.Bytes()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func writeDSStore(path, appBundleName string) error {
	const (
		winX, winY         = 200, 400
		winWidth, winH     = 660, 400
		iconSize           = 128
		appX, appY         = 180, 190
		appsLinkX, appsLkY = 480, 185
	)
	bwsp := map[string]any{
		"ShowStatusBar":         false,
		"WindowBounds":          fmt.Sprintf("{{%d, %d}, {%d, %d}}", winX, winY, winWidth, winH),
		"ContainerShowSidebar":  false,
		"PreviewPaneVisibility": false,
		"SidebarWidth":          180,
		"ShowTabView":           false,
		"ShowToolbar":           false,
		"ShowPathbar":           false,
		"ShowSidebar":           false,
	}
	icvp := map[string]any{
		"viewOptionsVersion": 1,
		"backgroundType":     0,
		"backgroundColorRed": 1.0,
		"backgroundColorGreen": 1.0,
		"backgroundColorBlue":  1.0,
		"gridOffsetX":        0.0,
		"gridOffsetY":        0.0,
		"gridSpacing":        100.0,
		"arrangeBy":          "none",
		"showIconPreview":    false,
		"showItemInfo":       false,
		"labelOnBottom":      true,
		"textSize":           16.0,
		"iconSize":           float64(iconSize),
		"scrollPositionX":    0.0,
		"scrollPositionY":    0.0,
	}
	records := []dsRecord{
		dsLong(".", "vSrn", 1),
		dsBlob(".", "bwsp", encodeBinaryPlist(bwsp)),
		dsBlob(".", "icvp", encodeBinaryPlist(icvp)),
		{".", "icvl", "type", []byte("icnv")},
		dsIconLocation(appBundleName, appX, appY),
		dsIconLocation("Applications", appsLinkX, appsLkY),
	}
	data, err := encodeDSStore(records)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// -----------------------------------------------------------------------------
// Pure-Go Linux .deb packager (Debian binary package format 2.0)

var debArchMap = map[string]string{
	"amd64":   "amd64",
	"arm64":   "arm64",
	"386":     "i386",
	"arm":     "armhf",
	"riscv64": "riscv64",
}

// buildLinuxUI compiles the Linux desktop UI binary and packages it into a standard
// Debian .deb archive (<binName>-linux-<arch>.deb) in pure Go with /usr/bin/<name>,
// Freedesktop .desktop launcher entry (StartupWMClass matched to binary basename),
// and hicolor icons (256x256, 512x512, scalable SVG).
func buildLinuxUI(goarch, pkg, binName, distDir string, opts buildOpts) error {
	debArch, ok := debArchMap[goarch]
	if !ok {
		return fmt.Errorf("unsupported Debian architecture for GOARCH=%q", goarch)
	}
	pkgName := sanitizeDebPackageName(binName)
	appName := strings.TrimSpace(opts.AppName)
	if appName == "" {
		appName = "HushGate"
	}
	maintainer := strings.TrimSpace(opts.DebMaintainer)
	if maintainer == "" {
		maintainer = "HushGate <noreply@github.com>"
	}
	debVer := formatDebVersion(opts.Version)

	work, err := os.MkdirTemp(distDir, ".linux-deb-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	binPath := filepath.Join(work, pkgName)
	if err := goBuild("linux", goarch, pkg, binPath, opts, true); err != nil {
		return fmt.Errorf("go build %s (linux/%s): %w", pkg, goarch, err)
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	dataTar := newDebTarGz(now)
	var installedBytes int64
	var md5Entries [][2]string
	addDataFile := func(relPath string, content []byte, mode int64) {
		ensureTarParents(dataTar, relPath)
		dataTar.file(relPath, content, mode)
		installedBytes += int64(len(content))
		md5Entries = append(md5Entries, [2]string{fmt.Sprintf("%x", md5.Sum(content)), relPath})
	}

	addDataFile("usr/bin/"+pkgName, binBytes, 0o755)

	desktop := renderLinuxDesktopEntry(appName, pkgName)
	addDataFile("usr/share/applications/"+pkgName+".desktop", desktop, 0o644)

	if pngPath := strings.TrimSpace(opts.LinuxIconPNG); pngPath != "" {
		pngBytes, err := os.ReadFile(pngPath)
		if err != nil {
			return fmt.Errorf("read Linux PNG icon %s: %w", pngPath, err)
		}
		img, err := png.Decode(bytes.NewReader(pngBytes))
		if err != nil {
			return fmt.Errorf("decode Linux PNG icon %s: %w", pngPath, err)
		}
		b := img.Bounds()
		if b.Dx() == 512 && b.Dy() == 512 {
			addDataFile("usr/share/icons/hicolor/512x512/apps/"+pkgName+".png", pngBytes, 0o644)
			if png256, err := encodeResizedPNG(img, 256); err == nil {
				addDataFile("usr/share/icons/hicolor/256x256/apps/"+pkgName+".png", png256, 0o644)
			}
		} else {
			if png512, err := encodeResizedPNG(img, 512); err == nil {
				addDataFile("usr/share/icons/hicolor/512x512/apps/"+pkgName+".png", png512, 0o644)
			}
			if png256, err := encodeResizedPNG(img, 256); err == nil {
				addDataFile("usr/share/icons/hicolor/256x256/apps/"+pkgName+".png", png256, 0o644)
			}
		}
	}

	if svgPath := strings.TrimSpace(opts.LinuxIconSVG); svgPath != "" {
		svgBytes, err := os.ReadFile(svgPath)
		if err != nil {
			return fmt.Errorf("read Linux SVG icon %s: %w", svgPath, err)
		}
		addDataFile("usr/share/icons/hicolor/scalable/apps/"+pkgName+".svg", svgBytes, 0o644)
	}

	dataTarBytes, err := dataTar.bytes()
	if err != nil {
		return fmt.Errorf("build data.tar.gz: %w", err)
	}

	sort.Slice(md5Entries, func(i, j int) bool {
		return md5Entries[i][1] < md5Entries[j][1]
	})
	var md5Buf bytes.Buffer
	for _, entry := range md5Entries {
		fmt.Fprintf(&md5Buf, "%s  %s\n", entry[0], entry[1])
	}

	installedKiB := (installedBytes + 1023) / 1024
	if installedKiB < 1 {
		installedKiB = 1
	}
	control := fmt.Sprintf(
		"Package: %s\n"+
			"Version: %s\n"+
			"Architecture: %s\n"+
			"Maintainer: %s\n"+
			"Installed-Size: %d\n"+
			"Section: net\n"+
			"Priority: optional\n"+
			"Homepage: https://github.com/d0rvin/hushgate\n"+
			"Depends: libgtk-3-0 | libgtk-3-0t64\n"+
			"Recommends: libayatana-appindicator3-1 | libappindicator3-1\n"+
			"Description: %s Local Port Forwarding\n"+
			" %s is a cross-platform desktop port forwarding application\n"+
			" with an encrypted Noise PQ tunnel and system tray integration.\n",
		pkgName, debVer, debArch, maintainer, installedKiB, appName, appName,
	)

	ctlTar := newDebTarGz(now)
	ctlTar.file("control", []byte(control), 0o644)
	ctlTar.file("md5sums", md5Buf.Bytes(), 0o644)
	ctlTarBytes, err := ctlTar.bytes()
	if err != nil {
		return fmt.Errorf("build control.tar.gz: %w", err)
	}

	var deb bytes.Buffer
	deb.WriteString("!<arch>\n")
	unixSec := now.Unix()
	for _, member := range []struct {
		name string
		data []byte
	}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar.gz", ctlTarBytes},
		{"data.tar.gz", dataTarBytes},
	} {
		fmt.Fprintf(&deb, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", member.name, unixSec, 0, 0, "100644", len(member.data))
		deb.Write(member.data)
		if len(member.data)%2 == 1 {
			deb.WriteByte('\n')
		}
	}

	outPath := filepath.Join(distDir, fmt.Sprintf("%s-linux-%s.deb", binName, goarch))
	tmpDeb := filepath.Join(work, "out.deb")
	if err := os.WriteFile(tmpDeb, deb.Bytes(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpDeb, outPath); err != nil {
		return err
	}
	fmt.Printf("  -> %s\n", outPath)
	return nil
}

func sanitizeDebPackageName(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-+.")
	if len(name) < 2 {
		return "hushgate"
	}
	return name
}

func formatDebVersion(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i] + "~" + strings.ReplaceAll(v[i+1:], "-", ".")
	}
	v = strings.ReplaceAll(v, "+", "~")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return "1.0.0"
	}
	return v
}

func renderLinuxDesktopEntry(appName, pkgName string) []byte {
	return []byte(fmt.Sprintf(`[Desktop Entry]
Type=Application
Version=1.0
Name=%s
GenericName=Port Forwarding
GenericName[zh_CN]=本地端口映射
Comment=%s Local Port Forwarding
Comment[zh_CN]=%s 本地端口映射工具
Exec=/usr/bin/%s
Icon=%s
Terminal=false
Categories=Network;Utility;
StartupWMClass=%s
StartupNotify=true
`, appName, appName, appName, pkgName, pkgName, pkgName))
}

func encodeResizedPNG(src image.Image, size int) ([]byte, error) {
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	for y := 0; y < size; y++ {
		y0 := sb.Min.Y + (y*sh)/size
		y1 := sb.Min.Y + ((y+1)*sh)/size
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < size; x++ {
			x0 := sb.Min.X + (x*sw)/size
			x1 := sb.Min.X + ((x+1)*sw)/size
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var rSum, gSum, bSum, aSum, count uint64
			for sy := y0; sy < y1 && sy < sb.Max.Y; sy++ {
				for sx := x0; sx < x1 && sx < sb.Max.X; sx++ {
					c := color.NRGBAModel.Convert(src.At(sx, sy)).(color.NRGBA)
					a := uint64(c.A)
					rSum += uint64(c.R) * a
					gSum += uint64(c.G) * a
					bSum += uint64(c.B) * a
					aSum += a
					count++
				}
			}
			if count == 0 || aSum == 0 {
				continue
			}
			dst.SetNRGBA(x, y, color.NRGBA{
				R: uint8((rSum + aSum/2) / aSum),
				G: uint8((gSum + aSum/2) / aSum),
				B: uint8((bSum + aSum/2) / aSum),
				A: uint8((aSum + count/2) / count),
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, dst); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type debTarGz struct {
	buf     bytes.Buffer
	gz      *gzip.Writer
	tw      *tar.Writer
	modTime time.Time
	dirs    map[string]bool
	err     error
}

func newDebTarGz(modTime time.Time) *debTarGz {
	t := &debTarGz{
		modTime: modTime,
		dirs:    map[string]bool{},
	}
	t.gz, _ = gzip.NewWriterLevel(&t.buf, gzip.BestCompression)
	t.tw = tar.NewWriter(t.gz)
	return t
}

func (t *debTarGz) write(hdr *tar.Header, data []byte) {
	if t.err != nil {
		return
	}
	hdr.Format = tar.FormatUSTAR
	hdr.Name = "./" + hdr.Name
	hdr.ModTime = t.modTime
	hdr.Uid, hdr.Gid = 0, 0
	hdr.Uname, hdr.Gname = "root", "root"
	if t.err = t.tw.WriteHeader(hdr); t.err == nil && data != nil {
		_, t.err = t.tw.Write(data)
	}
}

func (t *debTarGz) dir(name string) {
	if name == "" || name == "." || t.dirs[name] {
		return
	}
	t.dirs[name] = true
	t.write(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755}, nil)
}

func (t *debTarGz) file(name string, data []byte, mode int64) {
	t.write(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(data))}, data)
}

func (t *debTarGz) bytes() ([]byte, error) {
	if t.err != nil {
		return nil, t.err
	}
	if err := t.tw.Close(); err != nil {
		return nil, err
	}
	if err := t.gz.Close(); err != nil {
		return nil, err
	}
	return t.buf.Bytes(), nil
}

func ensureTarParents(t *debTarGz, relPath string) {
	dir := path.Dir(relPath)
	if dir == "." || dir == "" {
		return
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		t.dir(cur)
	}
}

// -----------------------------------------------------------------------------
// Checksums, clean, and 1 TiB stress test runner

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
		if strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".sha256sum") ||
			strings.HasSuffix(name, ".sha256") ||
			strings.HasSuffix(name, "~") ||
			strings.HasSuffix(name, ".tmp") ||
			strings.HasSuffix(name, ".bak") ||
			name == "SHA256SUMS" {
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
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	cwdAbs, err := filepath.Abs(cwd)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			return fmt.Errorf("refusing to clean empty directory path")
		}
		cleaned := filepath.Clean(d)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("refusing to clean unsafe directory %q", d)
		}
		abs, err := filepath.Abs(cleaned)
		if err != nil {
			return err
		}
		if filepath.Dir(abs) == abs || samePath(abs, cwdAbs) || isAncestorPath(abs, cwdAbs) {
			return fmt.Errorf("refusing to clean unsafe directory %q", d)
		}
		if err := os.RemoveAll(abs); err != nil {
			return err
		}
	}
	return nil
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func isAncestorPath(parent, child string) bool {
	prefix := parent
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if runtime.GOOS == "windows" {
		return len(child) > len(prefix) && strings.EqualFold(child[:len(prefix)], prefix)
	}
	return strings.HasPrefix(child, prefix)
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
