package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	mdui "github.com/egoist/mygo/ui"
)

func (a *App) viewTrayPopover(c *mdui.Context) {
	th := c.Theme()
	pal := makePalette(th)
	snap := a.snapshot()

	mdui.Column(c).FillWidth().Background(pal.canvasBg).Children(func() {
		// Header on crisp white surface
		mdui.Row(c).FillWidth().Padding(12, 14).Background(pal.cardBg).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(8).Children(func() {
			mdui.Row(c).Gap(9).AlignItems(mdui.Center).Children(func() {
				mdui.Image(c, a.icons.SVGFor(snap.Health)).Size(26, 26)
				mdui.Column(c).Gap(1).Children(func() {
					mdui.Text(c, "HushGate").FontSize(13).Bold().TextColor(th.Text)
					sub := fmt.Sprintf("%d/%d %s", snap.ReachableGatewayCount, len(snap.Config.Gateways), a.tr("status.online"))
					if snap.Health == model.HealthReconnecting {
						sub = a.tr("status.reconnecting")
					} else if len(snap.Config.Gateways) == 0 {
						sub = a.tr("status.standby")
					}
					mdui.Text(c, sub).FontSize(11).TextColor(th.TextMuted)
				})
			})

			if len(snap.Config.Groups) > 0 {
				pauseLbl := a.tr("status.pause_all")
				if snap.PausedAll {
					pauseLbl = a.tr("status.resume_all")
				}
				if mdui.Button(c, pauseLbl).Clicked() {
					a.engine.SetPausedAll(!snap.PausedAll)
				}
			}
		})

		mdui.Box(c).FillWidth().Height(1).Background(pal.cardBorder)

		// Body: Floating pure-white group cards on soft cool gray canvas
		if len(snap.Config.Groups) == 0 {
			mdui.Column(c).FillWidth().Padding(18, 16).Gap(10).AlignItems(mdui.Center).Children(func() {
				if len(snap.Config.Gateways) == 0 {
					mdui.Text(c, a.tr("tray.empty_no_gw")).FontSize(12).TextColor(th.TextMuted).TextAlign(mdui.Center)
					if mdui.PrimaryButton(c, a.tr("tray.setup_gw")).Clicked() {
						a.openGatewayModal(nil)
						a.showMainWindowOnTab("gateways")
					}
				} else {
					mdui.Text(c, a.tr("tray.empty_no_group")).FontSize(12).TextColor(th.TextMuted).TextAlign(mdui.Center)
					if mdui.PrimaryButton(c, a.tr("tray.create_group")).Clicked() {
						a.openCreateGroupModal(snap, nil)
						a.showMainWindowOnTab("groups")
					}
				}
			})
		} else {
			mdui.Scroll(c).FillWidth().MaxHeight(280).Children(func() {
				mdui.Column(c).FillWidth().Padding(10, 10).Gap(8).Children(func() {
					for _, grp := range snap.Config.Groups {
						gwSt := snap.Gateways[grp.GatewayID]
						active := grp.Enabled && !snap.PausedAll && gwSt.State == model.GatewayConnected
						reconn := grp.Enabled && !snap.PausedAll && (gwSt.State == model.GatewayReconnecting || gwSt.State == model.GatewayConnecting)

						dot := th.Border
						if active {
							dot = th.Success
						} else if reconn {
							dot = th.Warning
						} else if grp.Enabled && !snap.PausedAll {
							dot = th.TextMuted.Alpha(0.55)
						}

						mdui.Column(c).Key("pop-"+grp.ID).FillWidth().Padding(9, 11).Radius(10).
							Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 1, 3, 0, pal.cardShadow).Gap(5).Children(func() {
							mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
								mdui.Row(c).Gap(7).AlignItems(mdui.Center).Children(func() {
									mdui.Box(c).Size(8, 8).Radius(4).Background(dot)
									mdui.Text(c, grp.Name).FontSize(12).Bold().TextColor(th.Text)
								})
								on := grp.Enabled && !snap.PausedAll
								if mdui.Switch(c, &on).Changed() {
									_ = a.engine.SetGroupEnabled(grp.ID, on)
								}
							})

							if active {
								for _, rule := range grp.Rules {
									if !rule.Enabled {
										continue
									}
									addr := rule.ListenAddr()
									proto := strings.ToUpper(string(rule.NormalizedProto()))
									if rule.NormalizedProto() == model.ProtoBoth {
										proto = "T+U"
									}
									row := mdui.Row(c).Key("pop-r-"+rule.ID).FillWidth().Padding(4, 7).Radius(7).
										Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Cursor(mdui.CursorPointer)
									if row.Hovered() {
										row.Background(pal.pillBg)
									}
									row.Children(func() {
										mdui.Text(c, rule.Name).FontSize(12).TextColor(th.TextMuted).NoWrap()
										mdui.Row(c).Gap(5).AlignItems(mdui.Center).Children(func() {
											softPill(c, proto, pal.pillBg, th.TextMuted, mdui.Color{})
											mdui.Text(c, fmt.Sprintf(":%d", rule.LocalPort)).FontSize(12).Bold().TextColor(th.Text).NoWrap()
										})
									})
									if row.Clicked() {
										a.copyToClipboard(addr, fmt.Sprintf("%s (%s)", rule.Name, addr))
									}
								}
							}
						})
					}
				})
			})
		}

		if a.toastMsg != "" && time.Now().Before(a.toastUntil) {
			mdui.Box(c).FillWidth().Padding(6, 12).Background(th.Accent.Alpha(0.12)).Center().Children(func() {
				mdui.Text(c, a.toastMsg).FontSize(11).Bold().TextColor(th.Accent)
			})
		}

		mdui.Box(c).FillWidth().Height(1).Background(pal.cardBorder)

		// Footer on crisp white surface
		mdui.Row(c).FillWidth().Padding(10, 14).Background(pal.cardBg).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
			if mdui.Button(c, a.tr("tray.open_main")).Clicked() {
				a.showMainWindow()
			}
			if mdui.Button(c, a.tr("tray.quit")).Clicked() {
				a.quitApp()
			}
		})
	})
}
