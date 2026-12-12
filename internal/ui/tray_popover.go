package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	mdui "github.com/egoist/mygo/ui"
)

func (a *App) togglePopoverGroupExpanded(groupID string) {
	if a.popoverExpandedGroup == groupID {
		a.popoverExpandedGroup = ""
		return
	}
	a.popoverExpandedGroup = groupID
}

func (a *App) viewTrayPopover(c *mdui.Context) {
	th := c.Theme()
	pal := makePalette(th)
	snap := a.snapshot()

	mdui.Column(c).Fill().Background(pal.canvasBg).Children(func() {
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
			mdui.Column(c).FillWidth().Grow(1).Padding(18, 16).Gap(10).Center().Children(func() {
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
			mdui.Scroll(c).FillWidth().Grow(1).Children(func() {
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

						isOpen := a.popoverExpandedGroup == grp.ID

						mdui.Column(c).Key("pop-"+grp.ID).FillWidth().Padding(9, 11).Radius(10).Clip().
							Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 1, 3, 0, pal.cardShadow).Gap(6).
							Transition(mdui.ElementTransition{
								Position: true,
								Height:   true,
								Duration: 200 * time.Millisecond,
								Ease:     mdui.EaseOut,
							}).Children(func() {
							mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(8).Children(func() {
								left := mdui.Row(c).Grow(1).MinWidth(0).Gap(7).AlignItems(mdui.Center).Clip().Cursor(mdui.CursorPointer).Children(func() {
									mdui.Box(c).Size(8, 8).Radius(4).Shrink(0).Background(dot)
									mdui.Text(c, grp.Name).FontSize(12).Bold().TextColor(th.Text).Grow(1).MinWidth(0).SingleLine()
								})
								if left.Clicked() {
									a.togglePopoverGroupExpanded(grp.ID)
								}

								mdui.Row(c).Gap(6).Shrink(0).AlignItems(mdui.Center).Children(func() {
									on := grp.Enabled && !snap.PausedAll
									if mdui.Switch(c, &on).Changed() {
										_ = a.engine.SetGroupEnabled(grp.ID, on)
									}
									countPill(c, len(grp.Rules))
									chevTip := a.tr("groups.expand")
									if isOpen {
										chevTip = a.tr("groups.collapse")
									}
									if chevronBtn(c, "pop-exp-"+grp.ID, 24, a.icons.ActChevronRight, isOpen, chevTip) {
										a.togglePopoverGroupExpanded(grp.ID)
									}
								})
							})

							if isOpen {
								mdui.Column(c).Key("pop-body-"+grp.ID).FillWidth().Gap(6).
									Transition(mdui.ElementTransition{
										Duration:     200 * time.Millisecond,
										Ease:         mdui.EaseOut,
										ExitDuration: 200 * time.Millisecond,
										ExitEase:     mdui.EaseOut,
										Enter:        &mdui.Motion{Collapse: true, Y: -4, Opacity: 0},
										Exit:         &mdui.Motion{Collapse: true, Y: -4, Opacity: 0},
									}).Children(func() {
									mdui.Box(c).FillWidth().Height(1).Background(pal.cardBorder)
									if len(grp.Rules) == 0 {
										mdui.Box(c).FillWidth().Padding(4, 6).Children(func() {
											mdui.Text(c, a.tr("groups.empty_rules")).FontSize(11.5).TextColor(th.TextMuted)
										})
									} else {
										mdui.Column(c).FillWidth().Gap(2).Children(func() {
											for _, rule := range grp.Rules {
												addr := rule.ListenAddr()
												proto := strings.ToUpper(string(rule.NormalizedProto()))
												if rule.NormalizedProto() == model.ProtoBoth {
													proto = "T+U"
												}
												ruleActive := active && rule.Enabled
												nameColor := th.TextMuted
												portColor := th.Text
												if !ruleActive {
													nameColor = th.TextMuted.Alpha(0.6)
													portColor = th.TextMuted.Alpha(0.75)
												}
												row := mdui.Row(c).Key("pop-r-"+rule.ID).FillWidth().Padding(4, 7).Radius(7).
													Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(6).Cursor(mdui.CursorPointer)
												if row.Hovered() {
													row.Background(pal.pillBg)
												}
												row.Transition(mdui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
												row.Children(func() {
													mdui.Text(c, rule.Name).FontSize(12).TextColor(nameColor).Grow(1).MinWidth(0).SingleLine()
													mdui.Row(c).Gap(5).Shrink(0).AlignItems(mdui.Center).Children(func() {
														softPill(c, proto, pal.pillBg, nameColor, mdui.Color{})
														mdui.Text(c, fmt.Sprintf(":%d", rule.LocalPort)).FontSize(12).Bold().TextColor(portColor).NoWrap()
													})
												})
												if row.Clicked() {
													a.copyToClipboard(addr, fmt.Sprintf("%s (%s)", rule.Name, addr))
												}
											}
										})
									}
								})
							}
						})
					}
				})
			})
		}

		if a.toastMsg != "" && time.Now().Before(a.toastUntil) {
			mdui.Box(c).Key("pop-toast").FillWidth().Padding(6, 12).Background(th.Accent.Alpha(0.12)).Center().
				Transition(mdui.ElementTransition{
					Duration:     160 * time.Millisecond,
					Ease:         mdui.EaseOut,
					ExitDuration: 140 * time.Millisecond,
					Enter:        &mdui.Motion{Collapse: true, Opacity: 0},
					Exit:         &mdui.Motion{Collapse: true, Opacity: 0},
				}).Children(func() {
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
