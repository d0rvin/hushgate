package ui

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/color"
	"image/png"
	"runtime"

	"github.com/d0rvin/hushgate/internal/model"
	mdui "github.com/egoist/mygo/ui"
)

// PortalGateSVG returns the Scheme A ("Portal Gate / 光穹之门") vector SVG in the given gradient palette.
func PortalGateSVG(gradStart, gradEnd string) string {
	return fmt.Sprintf(`<svg viewBox="0 0 64 64" width="64" height="64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="bg" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%%" stop-color="%s"/>
      <stop offset="100%%" stop-color="%s"/>
    </linearGradient>
    <linearGradient id="inner" x1="32" y1="16" x2="32" y2="52" gradientUnits="userSpaceOnUse">
      <stop offset="0%%" stop-color="#FFFFFF" stop-opacity="0.35"/>
      <stop offset="100%%" stop-color="#FFFFFF" stop-opacity="0.06"/>
    </linearGradient>
  </defs>
  <rect x="3" y="3" width="58" height="58" rx="16" fill="url(#bg)"/>
  <rect x="3.75" y="3.75" width="56.5" height="56.5" rx="15.25" stroke="#FFFFFF" stroke-opacity="0.22" stroke-width="1.5"/>
  <path d="M16 49V30C16 21.163 23.163 14 32 14C40.837 14 48 21.163 48 30V49" stroke="#FFFFFF" stroke-width="5.2" stroke-linecap="round"/>
  <path d="M23.5 49V32.5C23.5 27.806 27.306 24 32 24C36.694 24 40.5 27.806 40.5 32.5V49Z" fill="url(#inner)"/>
  <path d="M25.5 48.5V33C25.5 29.41 28.41 26.5 32 26.5C35.59 26.5 38.5 29.41 38.5 33V48.5" stroke="#FFFFFF" stroke-opacity="0.72" stroke-width="2.4" stroke-linecap="round"/>
  <circle cx="32" cy="36" r="3.4" fill="#FFFFFF"/>
  <path d="M32 39.5V49" stroke="#FFFFFF" stroke-width="2.8" stroke-linecap="round"/>
</svg>`, gradStart, gradEnd)
}

// PortalGateTemplateSVG returns a monochrome transparent-background Portal Gate glyph
// tailored for macOS menu bar Template images (18pt optical box, alpha-only rendering).
// macOS automatically tints template images white on dark menu bars and black on light bars.
func PortalGateTemplateSVG(state model.HealthState) string {
	// Unified symmetric keyhole silhouette (single closed path: circle at (32,36) r=4.6 + stem x=30..34 to y=51).
	const keyholePath = `M34 40.14V51A2 2 0 0 1 30 51V40.14A4.6 4.6 0 1 1 34 40.14Z`
	switch state {
	case model.HealthReconnecting:
		// Full-opacity arch with a crisp corner badge dot indicating transient reconnect.
		return fmt.Sprintf(`<svg viewBox="0 0 64 64" width="64" height="64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 53V30C12 18.954 20.954 10 32 10C43.046 10 52 18.954 52 30V53" stroke="#000000" stroke-width="6.4" stroke-linecap="round"/>
  <path d="M22.5 52V33C22.5 27.753 26.753 23.5 32 23.5C37.247 23.5 41.5 27.753 41.5 33V52" stroke="#000000" stroke-opacity="0.52" stroke-width="3.2" stroke-linecap="round"/>
  <path d="%s" fill="#000000"/>
  <circle cx="55.5" cy="11.5" r="5" fill="#000000"/>
</svg>`, keyholePath)
	case model.HealthStandby:
		// Dimmed monochrome glyph following native macOS standby/paused menu bar conventions.
		return fmt.Sprintf(`<svg viewBox="0 0 64 64" width="64" height="64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 53V30C12 18.954 20.954 10 32 10C43.046 10 52 18.954 52 30V53" stroke="#000000" stroke-opacity="0.45" stroke-width="6.4" stroke-linecap="round"/>
  <path d="M22.5 52V33C22.5 27.753 26.753 23.5 32 23.5C37.247 23.5 41.5 27.753 41.5 33V52" stroke="#000000" stroke-opacity="0.24" stroke-width="3.2" stroke-linecap="round"/>
  <path d="%s" fill="#000000" fill-opacity="0.45"/>
</svg>`, keyholePath)
	default:
		// Active: crisp full-opacity Portal Gate arch & keyhole.
		return fmt.Sprintf(`<svg viewBox="0 0 64 64" width="64" height="64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 53V30C12 18.954 20.954 10 32 10C43.046 10 52 18.954 52 30V53" stroke="#000000" stroke-width="6.4" stroke-linecap="round"/>
  <path d="M22.5 52V33C22.5 27.753 26.753 23.5 32 23.5C37.247 23.5 41.5 27.753 41.5 33V52" stroke="#000000" stroke-opacity="0.52" stroke-width="3.2" stroke-linecap="round"/>
  <path d="%s" fill="#000000"/>
</svg>`, keyholePath)
	}
}

// StatusIcons caches parsed SVGs and crisp rasterized PNGs for the brand logo and status-colored tray icons.
type StatusIcons struct {
	ActiveSVG *mdui.SVG

	Active       []byte // 64x64 colored tray PNG (Windows/Linux)
	Reconnecting []byte // 64x64 colored tray PNG (Windows/Linux)
	Standby      []byte // 64x64 colored tray PNG (Windows/Linux)

	TemplateActive       []byte // 64x64 monochrome template tray PNG (macOS)
	TemplateReconnecting []byte // 64x64 monochrome template tray PNG (macOS)
	TemplateStandby      []byte // 64x64 monochrome template tray PNG (macOS)

	WindowActive []byte // 128x128 window/taskbar/Dock PNG

	NavGroups      *mdui.SVG
	NavGateways    *mdui.SVG
	NavConnections *mdui.SVG
	NavLogs        *mdui.SVG
	NavSettings    *mdui.SVG

	ActProbe        *mdui.SVG
	ActPlus         *mdui.SVG
	ActEdit         *mdui.SVG
	ActTrash        *mdui.SVG
	ActCopy         *mdui.SVG
	ActRefresh      *mdui.SVG
	ActPause        *mdui.SVG
	ActPlay         *mdui.SVG
	ActClose        *mdui.SVG
	ActChevronRight *mdui.SVG
}

func NewStatusIcons() StatusIcons {
	activeSVG := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	reconnSVG := mdui.MustParseSVG([]byte(PortalGateSVG("#FBBF24", "#D97706")))
	standbySVG := mdui.MustParseSVG([]byte(PortalGateSVG("#94A3B8", "#475569")))
	tplActiveSVG := mdui.MustParseSVG([]byte(PortalGateTemplateSVG(model.HealthActive)))
	tplReconnSVG := mdui.MustParseSVG([]byte(PortalGateTemplateSVG(model.HealthReconnecting)))
	tplStandbySVG := mdui.MustParseSVG([]byte(PortalGateTemplateSVG(model.HealthStandby)))

	return StatusIcons{
		ActiveSVG:            activeSVG,
		Active:               rasterizeSVGToPNG(activeSVG, 64),
		Reconnecting:         rasterizeSVGToPNG(reconnSVG, 64),
		Standby:              rasterizeSVGToPNG(standbySVG, 64),
		TemplateActive:       rasterizeSVGToPNG(tplActiveSVG, 64),
		TemplateReconnecting: rasterizeSVGToPNG(tplReconnSVG, 64),
		TemplateStandby:      rasterizeSVGToPNG(tplStandbySVG, 64),
		WindowActive:         rasterizeSVGToPNG(activeSVG, 128),
		NavGroups:          mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>`)),
		NavGateways:        mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><circle cx="6.5" cy="6.5" r="1"/><circle cx="6.5" cy="17.5" r="1"/></svg>`)),
		NavConnections:     mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14.5 14.5 0 0 1 0 18"/><path d="M12 3a14.5 14.5 0 0 0 0 18"/></svg>`)),
		NavLogs:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="3.5" cy="6" r="1"/><circle cx="3.5" cy="12" r="1"/><circle cx="3.5" cy="18" r="1"/></svg>`)),
		NavSettings:        mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`)),
		ActProbe:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`)),
		ActPlus:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`)),
		ActEdit:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>`)),
		ActTrash:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>`)),
		ActCopy:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`)),
		ActRefresh:         mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>`)),
		ActPause:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg>`)),
		ActPlay:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polygon points="6 4 20 12 6 20 6 4"/></svg>`)),
		ActClose:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`)),
		ActChevronRight:    mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="9 6 15 12 9 18"/></svg>`)),
	}
}

func (s StatusIcons) For(h model.HealthState) []byte {
	switch h {
	case model.HealthActive:
		return s.Active
	case model.HealthReconnecting:
		return s.Reconnecting
	default:
		return s.Standby
	}
}

// TrayIsTemplate reports whether the current OS uses monochrome template tray icons.
func (StatusIcons) TrayIsTemplate() bool {
	return runtime.GOOS == "darwin"
}

// TrayFor returns the platform-appropriate tray PNG (monochrome template on macOS,
// status-colored badge on Windows and Linux).
func (s StatusIcons) TrayFor(h model.HealthState) []byte {
	if s.TrayIsTemplate() {
		switch h {
		case model.HealthActive:
			return s.TemplateActive
		case model.HealthReconnecting:
			return s.TemplateReconnecting
		default:
			return s.TemplateStandby
		}
	}
	return s.For(h)
}

// BuildBrandPNG renders the Emerald Green Portal Gate brand SVG into a square PNG of size x size pixels.
func BuildBrandPNG(size int) []byte {
	svg := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	return rasterizeSVGToPNG(svg, size)
}

// BuildBrandICO encodes a multi-resolution Windows .ico (16, 24, 32, 48, 64, 128, 256 px PNG entries)
// from the Emerald Green Portal Gate brand SVG.
func BuildBrandICO() []byte {
	svg := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		pngs[i] = rasterizeSVGToPNG(svg, sz)
	}

	var buf bytes.Buffer
	// ICONDIR header (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // type = 1 (ICO)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0 // ICO spec encodes 256 as 0
		}
		buf.WriteByte(dim)                                     // width
		buf.WriteByte(dim)                                     // height
		buf.WriteByte(0)                                       // color count
		buf.WriteByte(0)                                       // reserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // planes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&buf, binary.LittleEndian, offset)
		offset += uint32(len(pngs[i]))
	}
	for _, p := range pngs {
		buf.Write(p)
	}
	return buf.Bytes()
}

// BuildBrandICNS encodes a multi-resolution macOS .icns archive from the vector brand SVG.
// It intentionally omits legacy icp4/icp5 entries (which macOS IconServices misreads as raw ARGB
// when holding PNG payloads) and supplies crisp ic11..ic10 PNG entries scaled cleanly by macOS.
func BuildBrandICNS() []byte {
	svg := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	rendered := map[int][]byte{}
	getPNG := func(sz int) []byte {
		if b, ok := rendered[sz]; ok {
			return b
		}
		b := rasterizeSVGToPNG(svg, sz)
		rendered[sz] = b
		return b
	}

	entries := []struct {
		kind string
		size int
	}{
		{"ic11", 32},   // 16x16@2x
		{"ic12", 64},   // 32x32@2x
		{"ic07", 128},  // 128x128
		{"ic13", 256},  // 128x128@2x
		{"ic08", 256},  // 256x256
		{"ic14", 512},  // 256x256@2x
		{"ic09", 512},  // 512x512
		{"ic10", 1024}, // 512x512@2x
	}

	var body bytes.Buffer
	for _, e := range entries {
		p := getPNG(e.size)
		body.WriteString(e.kind)
		_ = binary.Write(&body, binary.BigEndian, uint32(len(p)+8))
		body.Write(p)
	}

	var out bytes.Buffer
	out.WriteString("icns")
	_ = binary.Write(&out, binary.BigEndian, uint32(body.Len()+8))
	out.Write(body.Bytes())
	return out.Bytes()
}

func rasterizeSVGToPNG(svg *mdui.SVG, size int) []byte {
	rgba := svg.Image(size, size, color.White)
	var buf bytes.Buffer
	_ = png.Encode(&buf, rgba)
	return buf.Bytes()
}
