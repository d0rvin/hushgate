//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"

	"github.com/d0rvin/hushgate/internal/ui"
)

const (
	coffMachineAMD64   = 0x8664
	coffMachineARM64   = 0xAA64
	relocAMD64Addr32NB = 0x0003
	relocARM64Addr32NB = 0x0002

	rtIcon      = 3
	rtGroupIcon = 14
	langEnUS    = 0x0409
)

func main() {
	root := findRepoRoot()
	assetsDir := filepath.Join(root, "assets")
	uiDir := filepath.Join(root, "cmd", "ui")

	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		panic(err)
	}
	svg := ui.PortalGateSVG("#34D399", "#059669")
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.svg"), []byte(svg), 0o644); err != nil {
		panic(err)
	}
	ico := ui.BuildBrandICO()
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.ico"), ico, 0o644); err != nil {
		panic(err)
	}
	icons := ui.NewStatusIcons()
	if err := os.WriteFile(filepath.Join(assetsDir, "hushgate.png"), icons.WindowActive, 0o644); err != nil {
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
	for _, t := range sysoTargets {
		syso, err := buildIconSYSO(ico, t.machine, t.relocType)
		if err != nil {
			panic(err)
		}
		outPath := filepath.Join(uiDir, t.name)
		if err := os.WriteFile(outPath, syso, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("Generated %s (%d bytes)\n", filepath.Join("cmd", "ui", t.name), len(syso))
	}
	fmt.Printf("Generated assets/hushgate.{svg,png,ico} (%dB png, %dB ico)\n", len(icons.WindowActive), len(ico))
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

// buildIconSYSO builds a pure-Go Windows PE/COFF .rsrc object embedding RT_GROUP_ICON + RT_ICON.
func buildIconSYSO(ico []byte, machine, relocType uint16) ([]byte, error) {
	imgs, err := parseICO(ico)
	if err != nil {
		return nil, err
	}
	n := len(imgs)

	// Build RT_GROUP_ICON payload (GRPICONDIR: 6B header + N*14B GRPICONDIRENTRY).
	var grpBuf bytes.Buffer
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(1)) // type = icon
	_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(n))
	for i, img := range imgs {
		grpBuf.Write(img.entryPrefix[:])
		_ = binary.Write(&grpBuf, binary.LittleEndian, uint16(i+1)) // RT_ICON resource ID
	}
	grpData := grpBuf.Bytes()

	// Layout inside .rsrc section:
	//   rootDir:        16 + 2*8 = 32
	//   iconNameDir:    16 + n*8
	//   iconLangDirs:   n * (16 + 1*8) = n * 24
	//   grpNameDir:     16 + 1*8 = 24
	//   grpLangDir:     16 + 1*8 = 24
	//   dataEntries:    (n + 1) * 16  (first n for RT_ICON 1..n, last 1 for RT_GROUP_ICON 1)
	//   dataBlobs:      4-byte aligned payloads (grpData followed by imgs[0..n-1])
	const dirHdr = 16
	const dirEnt = 8
	const dataEnt = 16
	const subdirBit = uint32(0x80000000)

	offRoot := uint32(0)
	offIconNames := offRoot + dirHdr + 2*dirEnt
	offIconLangs := offIconNames + dirHdr + uint32(n)*dirEnt
	offGrpNames := offIconLangs + uint32(n)*(dirHdr+dirEnt)
	offGrpLang := offGrpNames + dirHdr + dirEnt
	offDataEntries := offGrpLang + dirHdr + dirEnt
	offBlobs := offDataEntries + uint32(n+1)*dataEnt

	var rsrc bytes.Buffer
	writeDir := func(entries []struct{ id, off uint32 }) {
		// Characteristics, TimeDateStamp, Major, Minor, NumNamed, NumID
		var hdr [16]byte
		binary.LittleEndian.PutUint16(hdr[14:16], uint16(len(entries)))
		rsrc.Write(hdr[:])
		for _, e := range entries {
			_ = binary.Write(&rsrc, binary.LittleEndian, e.id)
			_ = binary.Write(&rsrc, binary.LittleEndian, e.off)
		}
	}

	// 1. Root directory (type IDs sorted ascending: RT_ICON=3, RT_GROUP_ICON=14)
	writeDir([]struct{ id, off uint32 }{
		{id: rtIcon, off: subdirBit | offIconNames},
		{id: rtGroupIcon, off: subdirBit | offGrpNames},
	})

	// 2. RT_ICON name directory (IDs 1..n)
	iconNameEntries := make([]struct{ id, off uint32 }, n)
	for i := 0; i < n; i++ {
		iconNameEntries[i] = struct{ id, off uint32 }{
			id:  uint32(i + 1),
			off: subdirBit | (offIconLangs + uint32(i)*(dirHdr+dirEnt)),
		}
	}
	writeDir(iconNameEntries)

	// 3. RT_ICON language directories (en-US -> dataEntry[i])
	for i := 0; i < n; i++ {
		writeDir([]struct{ id, off uint32 }{
			{id: langEnUS, off: offDataEntries + uint32(i)*dataEnt},
		})
	}

	// 4. RT_GROUP_ICON name directory (ID 1)
	writeDir([]struct{ id, off uint32 }{
		{id: 1, off: subdirBit | offGrpLang},
	})

	// 5. RT_GROUP_ICON language directory (en-US -> dataEntry[n])
	writeDir([]struct{ id, off uint32 }{
		{id: langEnUS, off: offDataEntries + uint32(n)*dataEnt},
	})

	// Compute aligned offsets for each data blob.
	align4 := func(v uint32) uint32 { return (v + 3) &^ 3 }
	cur := offBlobs
	grpBlobOff := cur
	cur = align4(cur + uint32(len(grpData)))
	imgBlobOffs := make([]uint32, n)
	for i, img := range imgs {
		imgBlobOffs[i] = cur
		cur = align4(cur + uint32(len(img.data)))
	}

	// 6. Data entries + record COFF relocation offsets for every OffsetToData field.
	relocAddrs := make([]uint32, 0, n+1)
	writeDataEntry := func(blobOff, blobLen uint32) {
		relocAddrs = append(relocAddrs, uint32(rsrc.Len()))
		_ = binary.Write(&rsrc, binary.LittleEndian, blobOff)
		_ = binary.Write(&rsrc, binary.LittleEndian, blobLen)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // CodePage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Reserved
	}
	for i, img := range imgs {
		writeDataEntry(imgBlobOffs[i], uint32(len(img.data)))
	}
	writeDataEntry(grpBlobOff, uint32(len(grpData)))

	// 7. Data blobs (4-byte aligned).
	writeAlignedBlob := func(b []byte) {
		rsrc.Write(b)
		for rsrc.Len()%4 != 0 {
			rsrc.WriteByte(0)
		}
	}
	writeAlignedBlob(grpData)
	for _, img := range imgs {
		writeAlignedBlob(img.data)
	}

	rsrcBytes := rsrc.Bytes()
	const coffHdrSize = 20
	const secHdrSize = 40
	ptrRawData := uint32(coffHdrSize + secHdrSize)
	ptrRelocs := ptrRawData + uint32(len(rsrcBytes))
	ptrSymTab := ptrRelocs + uint32(len(relocAddrs))*10

	var out bytes.Buffer
	// COFF File Header (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, ptrSymTab)      // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0104)) // Characteristics

	// Section Header ".rsrc" (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                  // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                  // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrcBytes)))     // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, ptrRawData)                 // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, ptrRelocs)                  // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                  // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocAddrs)))    // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                  // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))         // INITIALIZED_DATA | MEM_READ

	// Section Raw Data
	out.Write(rsrcBytes)

	// Relocations (10 bytes each)
	for _, va := range relocAddrs {
		_ = binary.Write(&out, binary.LittleEndian, va)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // SymbolTableIndex = 0 (".rsrc")
		_ = binary.Write(&out, binary.LittleEndian, relocType)
	}

	// Symbol Table: 1 section symbol ".rsrc" (18 bytes) + empty String Table (4 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint32(4)) // String table size (empty)

	return out.Bytes(), nil
}
