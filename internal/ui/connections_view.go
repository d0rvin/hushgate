package ui

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	mdui "github.com/egoist/mygo/ui"
)

func (a *App) renderConnectionsView(c *mdui.Context, pal palette) {
	th := c.Theme()
	cs := a.connSnapshot()

	// 1. Clash-style Top Header Bar: Title + Total Download/Upload + Close All / Clear
	mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
		mdui.Text(c, a.tr("conns.title")).FontSize(18).Bold().TextColor(th.Text).NoWrap()

		mdui.Row(c).Gap(12).AlignItems(mdui.Center).Children(func() {
			mdui.Row(c).Gap(4).AlignItems(mdui.Center).Children(func() {
				mdui.Text(c, a.tr("conns.download")+":").FontSize(12).TextColor(th.TextMuted).NoWrap()
				mdui.Text(c, formatBytes(cs.TotalDownload)).FontSize(12).Bold().TextColor(th.Text).NoWrap()
			})
			mdui.Row(c).Gap(4).AlignItems(mdui.Center).Children(func() {
				mdui.Text(c, a.tr("conns.upload")+":").FontSize(12).TextColor(th.TextMuted).NoWrap()
				mdui.Text(c, formatBytes(cs.TotalUpload)).FontSize(12).Bold().TextColor(th.Text).NoWrap()
			})

			if a.connTabIdx == 0 {
				if len(cs.Active) > 0 {
					if mdui.PrimaryButton(c, a.tr("conns.close_all")).Clicked() {
						a.engine.CloseAllConns()
						a.refreshConnections()
					}
				} else {
					mdui.Button(c, a.tr("conns.close_all")).Disabled(true)
				}
			} else {
				if len(cs.Closed) > 0 {
					if mdui.Button(c, a.tr("conns.clear")).Clicked() {
						a.engine.ClearClosedConns()
						a.refreshConnections()
					}
				} else {
					mdui.Button(c, a.tr("conns.clear")).Disabled(true)
				}
			}
		})
	})

	// 2. Clash-style Filter Row: [活跃 N | 已关闭 M] + Filter Search Input
	mdui.Row(c).FillWidth().AlignItems(mdui.Center).Gap(10).Children(func() {
		a.renderConnSubTabs(c, pal, len(cs.Active), len(cs.Closed))
		mdui.SearchField(c, &a.connFilter).Grow(1).Placeholder(a.tr("conns.filter"))
	})

	// 3. Pick and filter rows
	source := cs.Active
	isActiveView := a.connTabIdx == 0
	if !isActiveView {
		source = cs.Closed
	}

	q := strings.ToLower(strings.TrimSpace(a.connFilter))
	rows := make([]model.ConnInfo, 0, len(source))
	for _, item := range source {
		if q == "" || connMatchesQuery(item, q) {
			rows = append(rows, item)
		}
	}

	dir := a.connTabDir
	if dir == 0 {
		dir = 1
	}

	mdui.Column(c).Key(fmt.Sprintf("conn-panel-%d", a.connTabIdx)).FillWidth().
		Transition(mdui.ElementTransition{
			Duration: 150 * time.Millisecond,
			Ease:     mdui.EaseOut,
			Enter:    &mdui.Motion{X: 10 * dir, Opacity: 0},
		}).Children(func() {
		// Empty State
		if len(source) == 0 {
			msg := a.tr("conns.empty_active")
			if !isActiveView {
				msg = a.tr("conns.empty_closed")
			}
			mdui.Box(c).FillWidth().Padding(36).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
				Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
				mdui.Text(c, msg).FontSize(13).TextColor(th.TextMuted)
			})
			return
		}
		if len(rows) == 0 {
			mdui.Box(c).FillWidth().Padding(28).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
				Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
				mdui.Text(c, a.tr("conns.no_match")).FontSize(13).TextColor(th.TextMuted)
			})
			return
		}

		// 4. Elevated White Connections Table Card (Clash Verge style)
		mdui.Column(c).FillWidth().Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
			Shadow(0, 2, 8, 0, pal.cardShadow).Clip().Children(func() {
			// Table Header
			mdui.Row(c).FillWidth().Padding(9, 14).Gap(8).Background(pal.pillBg).AlignItems(mdui.Center).Children(func() {
				mdui.Text(c, a.tr("conns.col_host")).FontSize(11.5).Bold().TextColor(th.TextMuted).Grow(3).MinWidth(0).SingleLine()
				mdui.Text(c, a.tr("conns.col_down")).FontSize(11.5).Bold().TextColor(th.TextMuted).Width(70).Shrink(0).TextAlign(mdui.End).NoWrap()
				mdui.Text(c, a.tr("conns.col_up")).FontSize(11.5).Bold().TextColor(th.TextMuted).Width(70).Shrink(0).TextAlign(mdui.End).NoWrap()
				mdui.Text(c, a.tr("conns.col_chain")).FontSize(11.5).Bold().TextColor(th.TextMuted).Grow(2).MinWidth(140).PaddingLeft(10).SingleLine()
				mdui.Box(c).Width(26).Shrink(0)
			})

			now := time.Now()
			for idx, item := range rows {
				a.renderConnRow(c, pal, item, isActiveView, now, idx)
			}
		})
	})
}

func (a *App) renderConnSubTabs(c *mdui.Context, pal palette, activeCount, closedCount int) {
	th := c.Theme()
	mdui.Row(c).Padding(2).Radius(9).Background(pal.cardBg).Border(1, pal.cardBorder).Gap(2).Children(func() {
		a.renderConnSubTabBtn(c, 0, fmt.Sprintf("%s %d", a.tr("conns.active"), activeCount), th)
		a.renderConnSubTabBtn(c, 1, fmt.Sprintf("%s %d", a.tr("conns.closed"), closedCount), th)
	})
}

func (a *App) renderConnSubTabBtn(c *mdui.Context, idx int, label string, th *mdui.Theme) {
	selected := a.connTabIdx == idx
	fg := th.TextMuted
	if selected {
		fg = mdui.Hex("#FFFFFF")
	}
	el := mdui.Box(c).Key(fmt.Sprintf("conn-tab-%d", idx)).Radius(7).Cursor(mdui.CursorPointer)
	if !selected && el.Hovered() {
		el.Background(th.Text.Alpha(0.05))
		fg = th.Text
	}
	el.Transition(mdui.ElementTransition{Colors: true, Duration: 130 * time.Millisecond})
	el.Children(func() {
		if selected {
			mdui.Box(c).Key(fmt.Sprintf("conn-seg-pill-%d", idx)).Absolute().Left(0).Top(0).Right(0).Bottom(0).Radius(7).
				Background(th.Accent).PassThrough().ZIndex(0).
				Transition(mdui.ElementTransition{Match: connSegMatch{}, Animation: &navPillSpring})
		}
		mdui.Box(c).Padding(5, 12).ZIndex(1).Children(func() {
			txt := mdui.Text(c, label).FontSize(12).TextColor(fg).NoWrap()
			if selected {
				txt.Bold()
			}
		})
	})
	if el.Clicked() && a.connTabIdx != idx {
		if idx > a.connTabIdx {
			a.connTabDir = 1
		} else {
			a.connTabDir = -1
		}
		a.connTabIdx = idx
	}
}

func (a *App) renderConnRow(c *mdui.Context, pal palette, item model.ConnInfo, isActive bool, now time.Time, idx int) {
	th := c.Theme()

	protoBg := th.Accent.Alpha(0.11)
	protoFg := th.Accent
	protoLabel := "TCP"
	if item.Proto == model.ProtoUDP {
		protoLabel = "UDP"
		protoBg = th.Warning.Alpha(0.14)
		protoFg = th.Warning
	}

	// Line 2 route summary: clean "source -> :localPort" with explicit process or LAN badge
	routeText := fmt.Sprintf(":%d", item.LocalPort)
	if item.SourceAddr != "" {
		routeText = fmt.Sprintf("%s → :%d", item.SourceAddr, item.LocalPort)
	}
	originBadge := item.Process
	if originBadge == "" && isLANSource(item.SourceAddr) {
		originBadge = a.tr("conns.lan_client")
	}

	// Col 4 rule/gateway chain: "RuleName → GatewayName" (clear routing semantics)
	leftPart := item.RuleName
	if leftPart == "" || leftPart == item.RemoteAddr {
		leftPart = item.GroupName
	}
	chain := leftPart
	if item.GatewayName != "" {
		if chain != "" {
			chain += " → " + item.GatewayName
		} else {
			chain = item.GatewayName
		}
	}
	if chain == "" {
		chain = "-"
	}
	chainTip := fmt.Sprintf("%s / %s → %s", item.GroupName, item.RuleName, item.GatewayName)

	tip := fmt.Sprintf("%s → :%d → %s", item.SourceAddr, item.LocalPort, item.RemoteAddr)
	if item.Process != "" {
		tip = item.Process + " (" + tip + ")"
	}

	row := mdui.Row(c).Key(fmt.Sprintf("conn-%d-%d", item.ID, idx)).FillWidth().Padding(9, 14).Gap(8).
		BorderWidth(1, 0, 0, 0).BorderColor(th.Border).AlignItems(mdui.Center)
	if row.Hovered() {
		row.Background(pal.pillBg)
	}

	row.Children(func() {
		// Col 1: Remote Target + Protocol badge, and below it: [Process / LAN] Source → :LocalPort
		hostCol := mdui.Column(c).Grow(3).MinWidth(0).Gap(4).Clip().Cursor(mdui.CursorPointer).Tooltip(tip).Children(func() {
			mdui.Row(c).FillWidth().MinWidth(0).Gap(6).AlignItems(mdui.Center).Children(func() {
				softPill(c, protoLabel, protoBg, protoFg, mdui.Color{})
				mdui.Text(c, item.RemoteAddr).FontSize(12.5).Bold().TextColor(th.Text).Grow(1).MinWidth(0).SingleLine()
			})
			mdui.Row(c).FillWidth().MinWidth(0).Gap(6).AlignItems(mdui.Center).Children(func() {
				if originBadge != "" {
					mdui.Box(c).MaxWidth(116).Shrink(1).MinWidth(0).Padding(1, 6).Radius(5).Background(pal.pillBg).Border(1, pal.pillBorder).Clip().Children(func() {
						mdui.Text(c, originBadge).FontSize(10.5).TextColor(th.Text).SingleLine()
					})
				}
				mdui.Text(c, routeText).FontSize(11).TextColor(th.TextMuted).Grow(1).MinWidth(0).SingleLine()
			})
		})
		if hostCol.Clicked() {
			a.copyToClipboard(item.RemoteAddr, item.RemoteAddr)
		}

		// Col 2: Download bytes + live speed
		mdui.Column(c).Width(70).Shrink(0).Gap(2).AlignItems(mdui.End).Clip().Children(func() {
			mdui.Text(c, formatBytes(item.DownloadBytes)).FontSize(12).TextColor(th.Text).NoWrap()
			if isActive {
				spdColor := th.TextMuted
				if item.DownloadSpeed > 0 {
					spdColor = th.Accent
				}
				mdui.Text(c, formatSpeed(item.DownloadSpeed)).FontSize(10.5).TextColor(spdColor).NoWrap()
			}
		})

		// Col 3: Upload bytes + live speed
		mdui.Column(c).Width(70).Shrink(0).Gap(2).AlignItems(mdui.End).Clip().Children(func() {
			mdui.Text(c, formatBytes(item.UploadBytes)).FontSize(12).TextColor(th.Text).NoWrap()
			if isActive {
				spdColor := th.TextMuted
				if item.UploadSpeed > 0 {
					spdColor = th.Success
				}
				mdui.Text(c, formatSpeed(item.UploadSpeed)).FontSize(10.5).TextColor(spdColor).NoWrap()
			}
		})

		// Col 4: Rule → Gateway + Live Duration OR Friendly Error / Close Time
		mdui.Column(c).Grow(2).MinWidth(140).PaddingLeft(10).Gap(3).Clip().Tooltip(chainTip).Children(func() {
			mdui.Text(c, chain).FontSize(12).TextColor(th.Text).FillWidth().SingleLine()
			switch {
			case item.Error != "":
				errMsg := a.friendlyNetError(item.Error)
				mdui.Text(c, errMsg).FontSize(11).TextColor(th.Danger).Tooltip(errMsg).FillWidth().SingleLine()
			case isActive:
				dur := now.Sub(item.StartedAt)
				mdui.Row(c).FillWidth().MinWidth(0).Gap(5).AlignItems(mdui.Center).Children(func() {
					mdui.Box(c).Size(6, 6).Radius(3).Shrink(0).Background(th.Success)
					mdui.Text(c, a.tr("conns.connected_for")+" "+formatShortDuration(dur)).FontSize(11).TextColor(th.TextMuted).Grow(1).MinWidth(0).SingleLine()
				})
			default:
				dur := item.ClosedAt.Sub(item.StartedAt)
				mdui.Text(c, fmt.Sprintf("%s · %s", item.ClosedAt.Format("15:04:05"), formatShortDuration(dur))).
					FontSize(11).TextColor(th.TextMuted).FillWidth().SingleLine()
			}
		})

		// Col 5: Close button (active) or Status indicator (closed)
		mdui.Box(c).Width(26).Shrink(0).Center().Children(func() {
			if isActive {
				if iconBtn(c, fmt.Sprintf("cls-%d", item.ID), 24, a.icons.ActClose, a.tr("conns.close_one")) {
					a.engine.CloseConn(item.ID)
					a.refreshConnections()
				}
			} else {
				dotColor := th.TextMuted.Alpha(0.35)
				if item.Error != "" {
					dotColor = th.Danger
				}
				mdui.Box(c).Size(7, 7).Radius(4).Background(dotColor)
			}
		})
	})
}

func isLANSource(src string) bool {
	ap, err := netip.ParseAddrPort(src)
	if err != nil {
		return false
	}
	return !ap.Addr().Unmap().IsLoopback()
}

func connMatchesQuery(item model.ConnInfo, q string) bool {
	return strings.Contains(strings.ToLower(item.Process), q) ||
		strings.Contains(strings.ToLower(item.RemoteAddr), q) ||
		strings.Contains(strings.ToLower(item.SourceAddr), q) ||
		strings.Contains(strings.ToLower(item.RuleName), q) ||
		strings.Contains(strings.ToLower(item.GroupName), q) ||
		strings.Contains(strings.ToLower(item.GatewayName), q) ||
		strings.Contains(strings.ToLower(string(item.Proto)), q) ||
		strings.Contains(fmt.Sprintf("%d", item.LocalPort), q)
}

func formatBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.2f MB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatSpeed(bps int64) string {
	if bps <= 0 {
		return "0 B/s"
	}
	return formatBytes(bps) + "/s"
}

func formatShortDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		m := int(d.Minutes())
		s := int(d.Seconds()) % 60
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh%dm", h, m)
}
