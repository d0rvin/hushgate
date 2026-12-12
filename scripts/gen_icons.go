//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/d0rvin/hushgate/internal/ui"
)

const (
	coffMachineAMD64   = 0x8664
	coffMachineARM64   = 0xAA64
	relocAMD64Addr32NB = 0x0003
	relocARM64Addr32NB = 0x0002

	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
	langEnUS    = 0x0409
)

type winResMeta struct {
	AppName          string
	Identifier       string
	Description      string
	InternalName     string
	OriginalFilename string
	Version          string
	Commit           string
	DPIAware         bool
}

func main() {
	verFlag := flag.String("version", "v1.0.0", "Build version embedded into Windows PE version resources")
	commitFlag := flag.String("commit", "", "Git commit SHA embedded into Windows PE version resources")
	serverSyso := flag.Bool("server-syso", true, "Also generate Windows .syso resources for cmd/server")
	flag.Parse()

	root := findRepoRoot()
	assetsDir := filepath.Join(root, "assets")
	uiDir := filepath.Join(root, "cmd", "ui")
	serverDir := filepath.Join(root, "cmd", "server")

	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		panic(err)
	}

	svg := ui.PortalGateSVG("#34D399", "#059669")
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.svg"), []byte(svg), 0o644); err != nil {
		panic(err)
	}
	png512 := ui.BuildBrandPNG(512)
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.png"), png512, 0o644); err != nil {
		panic(err)
	}
	ico := ui.BuildBrandICO()
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.ico"), ico, 0o644); err != nil {
		panic(err)
	}
	icns := ui.BuildBrandICNS()
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.icns"), icns, 0o644); err != nil {
		panic(err)
	}

	sysoTargets := []struct {
		name      string
		machine   uint16
		relocType uint16
	}{
		{name: "rsrc_windows_amd64.syso", machine: coffMachineAMD64, relocType: relocAMD64Addr32NB},
		{name: "rsrc_windows_arm64.syso", machine: coffMachineARM64, relocType: relocARM64Addr32NB},
	}

	uiMeta := winResMeta{
		AppName:          "HushGate",
		Identifier:       "io.github.d0rvin.hushgate",
		Description:      "HushGate Local Port Forwarding",
		InternalName:     "HushGate",
		OriginalFilename: "HushGate.exe",
		Version:          *verFlag,
		Commit:           *commitFlag,
		DPIAware:         true,
	}
	for _, t := range sysoTargets {
		syso, err := buildWindowsSYSO(ico, uiMeta, t.machine, t.relocType)
		if err != nil {
			panic(err)
		}
		outPath := filepath.Join(uiDir, t.name)
		if err := os.WriteFile(outPath, syso, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("Generated %s (%d bytes)\n", filepath.Join("cmd", "ui", t.name), len(syso))
	}

	if *serverSyso {
		srvMeta := winResMeta{
			AppName:          "HushGate Server",
			Identifier:       "io.github.d0rvin.hushgate.server",
			Description:      "HushGate v2 Noise Relay Server",
			InternalName:     "hushgate-server",
			OriginalFilename: "hushgate-server.exe",
			Version:          *verFlag,
			Commit:           *commitFlag,
			DPIAware:         false,
		}
		for _, t := range sysoTargets {
			syso, err := buildWindowsSYSO(nil, srvMeta, t.machine, t.relocType)
			if err != nil {
				panic(err)
			}
			outPath := filepath.Join(serverDir, t.name)
			if err := os.WriteFile(outPath, syso, 0o644); err != nil {
				panic(err)
			}
			fmt.Printf("Generated %s (%d bytes)\n", filepath.Join("cmd", "server", t.name), len(syso))
		}
	}

	fmt.Printf("Generated assets/hushgate.{svg,png,ico,icns} (%dB png, %dB ico, %dB icns)\n",
		len(png512), len(ico), len(icns))
}

func findRepoRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

type icoImage struct {
	entryPrefix [12]byte // first 12 bytes of ICONDIRENTRY
	data        []byte
}

func parseICO(ico []byte) ([]icoImage, error) {
	if len(ico) < 6 {
		return nil, fmt.Errorf("ico too short")
	}
	resType := binary.LittleEndian.Uint16(ico[2:4])
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if resType != 1 || count <= 0 || len(ico) < 6+count*16 {
		return nil, fmt.Errorf("invalid ico header (type=%d count=%d)", resType, count)
	}
	imgs := make([]icoImage, count)
	for i := 0; i < count; i++ {
		off := 6 + i*16
		copy(imgs[i].entryPrefix[:], ico[off:off+12])
		sz := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
		if imgOff < 0 || sz <= 0 || imgOff+sz > len(ico) {
			return nil, fmt.Errorf("invalid ico image[%d] bounds", i)
		}
		imgs[i].data = ico[imgOff : imgOff+sz]
	}
	return imgs, nil
}

// buildWindowsSYSO builds a pure-Go Windows PE/COFF .rsrc object embedding:
// optional RT_ICON (3) + RT_GROUP_ICON (14) when ico is non-empty,
// plus RT_VERSION (16) and RT_MANIFEST (24).
func buildWindowsSYSO(ico []byte, meta winResMeta, machine, relocType uint16) ([]byte, error) {
	res := map[uint16]map[uint16][]byte{
		rtVersion:  {1: buildVersionInfo(meta)},
		rtManifest: {1: []byte(buildManifest(meta))},
	}

	if len(ico) > 0 {
		imgs, err := parseICO(ico)
		if err != nil {
			return nil, err
		}
		res[rtIcon] = map[uint16][]byte{}
		var grpBuf bytes.Buffer
		_ = binary.Write(&grpBuf, binary.LittleEndian, [3]uint16{0, 1, uint16(len(imgs))})
		for i, img := range imgs {
			id := uint16(i + 1)
			res[rtIcon][id] = img.data
			grpBuf.Write(img.entryPrefix[:])
			_ = binary.Write(&grpBuf, binary.LittleEndian, id)
		}
		res[rtGroupIcon] = map[uint16][]byte{1: grpBuf.Bytes()}
	}

	types := sortedKeys(res)
	dirSize := func(n int) int { return 16 + 8*n }
	size := dirSize(len(types))
	count := 0
	for _, t := range types {
		ids := res[t]
		size += dirSize(len(ids)) + len(ids)*dirSize(1)
		count += len(ids)
	}
	entriesAt := size
	dataAt := entriesAt + 16*count

	raw := make([]byte, dataAt)
	le := binary.LittleEndian
	setDirCount := func(at, n int) {
		le.PutUint16(raw[at+14:], uint16(n))
	}

	var relocs []uint32
	var data bytes.Buffer
	setDirCount(0, len(types))
	next := dirSize(len(types))
	entry := entriesAt

	for i, t := range types {
		le.PutUint32(raw[16+8*i:], uint32(t))
		le.PutUint32(raw[16+8*i+4:], uint32(next)|0x80000000)
		ids := sortedKeys(res[t])
		idDir := next
		setDirCount(idDir, len(ids))
		next += dirSize(len(ids))
		for j, id := range ids {
			le.PutUint32(raw[idDir+16+8*j:], uint32(id))
			le.PutUint32(raw[idDir+16+8*j+4:], uint32(next)|0x80000000)
			setDirCount(next, 1)
			le.PutUint32(raw[next+16:], uint32(langEnUS))
			le.PutUint32(raw[next+20:], uint32(entry))
			next += dirSize(1)

			for data.Len()%8 != 0 {
				data.WriteByte(0)
			}
			blob := res[t][id]
			le.PutUint32(raw[entry:], uint32(dataAt+data.Len()))
			le.PutUint32(raw[entry+4:], uint32(len(blob)))
			relocs = append(relocs, uint32(entry))
			entry += 16
			data.Write(blob)
		}
	}

	raw = append(raw, data.Bytes()...)
	for len(raw)%4 != 0 {
		raw = append(raw, 0)
	}

	const coffHdrSize = 20
	const secHdrSize = 40
	ptrRawData := uint32(coffHdrSize + secHdrSize)
	ptrRelocs := ptrRawData + uint32(len(raw))
	ptrSymTab := ptrRelocs + uint32(len(relocs))*10

	var out bytes.Buffer
	// COFF File Header (20 bytes)
	_ = binary.Write(&out, le, machine)
	_ = binary.Write(&out, le, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, le, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, le, ptrSymTab)      // PointerToSymbolTable
	_ = binary.Write(&out, le, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, le, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, le, uint16(0x0104)) // Characteristics

	// Section Header ".rsrc" (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint32(len(raw)))
	_ = binary.Write(&out, le, ptrRawData)
	_ = binary.Write(&out, le, ptrRelocs)
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint16(len(relocs)))
	_ = binary.Write(&out, le, uint16(0))
	_ = binary.Write(&out, le, uint32(0x40000040)) // INITIALIZED_DATA | MEM_READ

	// Section Raw Data
	out.Write(raw)

	// Relocations (10 bytes each)
	for _, va := range relocs {
		_ = binary.Write(&out, le, va)
		_ = binary.Write(&out, le, uint32(0))
		_ = binary.Write(&out, le, relocType)
	}

	// Symbol Table: 1 section symbol ".rsrc" (18 bytes) + empty String Table (4 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, int16(1))
	_ = binary.Write(&out, le, uint16(0))
	out.WriteByte(3) // IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)
	_ = binary.Write(&out, le, uint32(4))

	return out.Bytes(), nil
}

func sortedKeys[V any](m map[uint16]V) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func parseWinVersion(v string) [4]uint16 {
	var out [4]uint16
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "+-"); idx >= 0 {
		v = v[:idx]
	}
	for i, part := range strings.SplitN(v, ".", 4) {
		n, _ := strconv.Atoi(part)
		if n < 0 {
			n = 0
		}
		if n > 65535 {
			n = 65535
		}
		out[i] = uint16(n)
	}
	return out
}

func buildManifest(meta winResMeta) string {
	v := parseWinVersion(meta.Version)
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="%s" version="%d.%d.%d.%d" processorArchitecture="*"/>
`, meta.Identifier, v[0], v[1], v[2], v[3])
	if meta.DPIAware {
		b.WriteString(`  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
`)
	}
	b.WriteString(`  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
`)
	if meta.DPIAware {
		b.WriteString(`      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
`)
	}
	b.WriteString(`      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
`)
	return b.String()
}

func buildVersionInfo(meta winResMeta) []byte {
	v := parseWinVersion(meta.Version)
	fixed := make([]byte, 52)
	le := binary.LittleEndian
	le.PutUint32(fixed[0:], 0xFEEF04BD)
	le.PutUint32(fixed[4:], 0x00010000)
	le.PutUint32(fixed[8:], uint32(v[0])<<16|uint32(v[1]))
	le.PutUint32(fixed[12:], uint32(v[2])<<16|uint32(v[3]))
	copy(fixed[16:24], fixed[8:16])
	le.PutUint32(fixed[24:], 0x3F)
	le.PutUint32(fixed[32:], 0x00040004) // VOS_NT_WINDOWS32
	le.PutUint32(fixed[36:], 1)          // VFT_APP

	verStr := strings.TrimSpace(meta.Version)
	if verStr == "" {
		verStr = "1.0.0"
	}
	comments := ""
	if c := strings.TrimSpace(meta.Commit); c != "" {
		comments = "commit " + c
	}

	entries := [][2]string{
		{"CompanyName", "HushGate"},
		{"FileDescription", meta.Description},
		{"FileVersion", fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])},
		{"InternalName", meta.InternalName},
		{"OriginalFilename", meta.OriginalFilename},
		{"ProductName", meta.AppName},
		{"ProductVersion", verStr},
		{"Comments", comments},
		{"MyGoIdentifier", meta.Identifier},
	}

	var table []verNode
	for _, kv := range entries {
		if kv[1] == "" {
			continue
		}
		u16 := utf16.Encode([]rune(kv[1] + "\x00"))
		val := make([]byte, 2*len(u16))
		for i, u := range u16 {
			le.PutUint16(val[2*i:], u)
		}
		table = append(table, verNode{key: kv[0], text: true, value: val, valueLen: len(u16)})
	}

	langTable := verNode{key: fmt.Sprintf("%04x%04x", langEnUS, 1200), text: true, children: table}
	translation := []byte{byte(langEnUS & 0xFF), byte((langEnUS >> 8) & 0xFF), 0xB0, 0x04}

	root := verNode{
		key:      "VS_VERSION_INFO",
		value:    fixed,
		valueLen: len(fixed),
		children: []verNode{
			{key: "StringFileInfo", text: true, children: []verNode{langTable}},
			{key: "VarFileInfo", text: true, children: []verNode{
				{key: "Translation", value: translation, valueLen: len(translation)},
			}},
		},
	}
	return root.encode()
}

type verNode struct {
	key      string
	text     bool
	value    []byte
	valueLen int
	children []verNode
}

func (n verNode) encode() []byte {
	b := make([]byte, 6)
	for _, u := range utf16.Encode([]rune(n.key + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	pad()
	b = append(b, n.value...)
	for _, child := range n.children {
		pad()
		b = append(b, child.encode()...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(n.valueLen))
	if n.text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	return b
}
