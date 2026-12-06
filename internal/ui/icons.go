package ui

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/color"
	"image/png"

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

// StatusIcons caches parsed SVGs and crisp rasterized PNGs for all three service health states.
type StatusIcons struct {
	ActiveSVG       *mdui.SVG
	ReconnectingSVG *mdui.SVG
	StandbySVG      *mdui.SVG

	Active       []byte // 64x64 tray PNG
	Reconnecting []byte // 64x64 tray PNG
	Standby      []byte // 64x64 tray PNG

	WindowActive       []byte // 128x128 window/taskbar PNG
	WindowReconnecting []byte // 128x128 window/taskbar PNG
	WindowStandby      []byte // 128x128 window/taskbar PNG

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
	ActChevronDown  *mdui.SVG
}

func NewStatusIcons() StatusIcons {
	activeSVG := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	reconnSVG := mdui.MustParseSVG([]byte(PortalGateSVG("#FBBF24", "#D97706")))
	standbySVG := mdui.MustParseSVG([]byte(PortalGateSVG("#94A3B8", "#475569")))

	return StatusIcons{
		ActiveSVG:          activeSVG,
		ReconnectingSVG:    reconnSVG,
		StandbySVG:         standbySVG,
		Active:             rasterizeSVGToPNG(activeSVG, 64),
		Reconnecting:       rasterizeSVGToPNG(reconnSVG, 64),
		Standby:            rasterizeSVGToPNG(standbySVG, 64),
		WindowActive:       rasterizeSVGToPNG(activeSVG, 128),
		WindowReconnecting: rasterizeSVGToPNG(reconnSVG, 128),
		WindowStandby:      rasterizeSVGToPNG(standbySVG, 128),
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
		ActPause:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><line x1="10" y1="6" x2="10" y2="18"/><line x1="14" y1="6" x2="14" y2="18"/></svg>`)),
		ActPlay:            mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polygon points="6 4 20 12 6 20 6 4"/></svg>`)),
		ActClose:           mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`)),
		ActChevronRight:    mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="9 6 15 12 9 18"/></svg>`)),
		ActChevronDown:     mdui.MustParseSVG([]byte(`<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg"><polyline points="6 9 12 15 18 9"/></svg>`)),
	}
}

func (s StatusIcons) SVGFor(h model.HealthState) *mdui.SVG {
	switch h {
	case model.HealthActive:
		return s.ActiveSVG
	case model.HealthReconnecting:
		return s.ReconnectingSVG
	default:
		return s.StandbySVG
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

func (s StatusIcons) WindowFor(h model.HealthState) []byte {
	switch h {
	case model.HealthActive:
		return s.WindowActive
	case model.HealthReconnecting:
		return s.WindowReconnecting
	default:
		return s.WindowStandby
	}
}

// BuildBrandICO encodes a multi-resolution Windows .ico (16, 32, 48, 64, 256 px PNG entries)
// from the Emerald Green Portal Gate brand SVG.
func BuildBrandICO() []byte {
	svg := mdui.MustParseSVG([]byte(PortalGateSVG("#34D399", "#059669")))
	sizes := []int{16, 32, 48, 64, 256}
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

func rasterizeSVGToPNG(svg *mdui.SVG, size int) []byte {
	rgba := svg.Image(size, size, color.White)
	var buf bytes.Buffer
	_ = png.Encode(&buf, rgba)
	return buf.Bytes()
}
