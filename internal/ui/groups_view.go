package ui

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	mdui "github.com/egoist/mygo/ui"
)

func (a *App) expandOnlyGroup(groupID string) {
	clear(a.expandedGroups)
	if groupID != "" {
		a.expandedGroups[groupID] = true
	}
}

func (a *App) toggleGroupExpanded(groupID string) {
	if a.expandedGroups[groupID] {
		clear(a.expandedGroups)
		return
	}
	a.expandOnlyGroup(groupID)
}

func (a *App) renderGroupsView(c *mdui.Context, snap model.Snapshot, pal palette) {
	th := c.Theme()

	// Top Header Bar
	mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
		mdui.Row(c).Gap(8).AlignItems(mdui.Center).Children(func() {
			mdui.Text(c, a.tr("groups.title")).FontSize(18).Bold().TextColor(th.Text)
			countPill(c, len(snap.Config.Groups))
		})

		mdui.Row(c).Gap(8).AlignItems(mdui.Center).Children(func() {
			if len(snap.Config.Groups) > 0 {
				mdui.SearchField(c, &a.searchQuery).Width(168).Placeholder(a.tr("groups.search"))
			}

			if mdui.PrimaryButton(c, a.tr("groups.new")).Clicked() {
				a.openCreateGroupModal(snap, nil)
			}
		})
	})

	// Guided Onboarding Empty State
	if len(snap.Config.Groups) == 0 {
		if len(snap.Config.Gateways) == 0 {
			mdui.Column(c).FillWidth().Padding(24).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
				Shadow(0, 2, 8, 0, pal.cardShadow).Gap(12).Children(func() {
				mdui.Text(c, a.tr("groups.onboard_title")).FontSize(15).Bold().TextColor(th.Text)
				mdui.Column(c).Gap(6).Children(func() {
					mdui.Text(c, a.tr("groups.onboard_step1")).FontSize(13).TextColor(th.TextMuted)
					mdui.Text(c, a.tr("groups.onboard_step2")).FontSize(13).TextColor(th.TextMuted)
					mdui.Text(c, a.tr("groups.onboard_step3")).FontSize(13).TextColor(th.TextMuted)
					mdui.Text(c, a.tr("groups.onboard_step4")).FontSize(13).TextColor(th.TextMuted)
					mdui.Text(c, a.tr("groups.onboard_step5")).FontSize(13).TextColor(th.TextMuted)
				})
				mdui.Row(c).Gap(8).PaddingTop(4).Children(func() {
					if mdui.PrimaryButton(c, a.tr("gateways.add")).Clicked() {
						a.openGatewayModal(nil)
					}
				})
			})
			return
		}
		mdui.Box(c).FillWidth().Padding(32).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
			Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
			mdui.Text(c, a.tr("groups.empty")).FontSize(13).TextColor(th.TextMuted)
		})
		return
	}

	q := strings.ToLower(strings.TrimSpace(a.searchQuery))
	gwByID := make(map[string]model.GatewayConfig, len(snap.Config.Gateways))
	for _, gw := range snap.Config.Gateways {
		gwByID[gw.ID] = gw
	}

	matchedCount := 0
	mdui.Column(c).FillWidth().Gap(12).Children(func() {
		for _, grp := range snap.Config.Groups {
			if q != "" && !groupMatchesQuery(grp, q) {
				continue
			}
			matchedCount++
			a.renderGroupSection(c, snap, pal, grp, gwByID[grp.GatewayID], q != "")
		}
	})

	if matchedCount == 0 {
		mdui.Box(c).FillWidth().Padding(28).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
			Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
			mdui.Text(c, a.tr("groups.no_match")).FontSize(13).TextColor(th.TextMuted)
		})
	}
}

// renderGroupSection renders an elevated pure-white parent Group Card, and when expanded,
// visually detached indented 2-column floating Child Port Cards connected by a soft tree guide line!
func (a *App) renderGroupSection(c *mdui.Context, snap model.Snapshot, pal palette, grp model.GroupConfig, gw model.GatewayConfig, forceOpen bool) {
	th := c.Theme()
	gwSt := snap.Gateways[grp.GatewayID]

	isActive := grp.Enabled && !snap.PausedAll && gwSt.State == model.GatewayConnected
	isReconnecting := grp.Enabled && !snap.PausedAll && (gwSt.State == model.GatewayReconnecting || gwSt.State == model.GatewayConnecting)
	isWaiting := grp.Enabled && !snap.PausedAll && !isActive && !isReconnecting

	dotColor := th.Border
	statusWord := a.tr("status.disabled")
	statusPillBg := pal.pillBg
	statusPillFg := th.TextMuted
	switch {
	case isActive:
		dotColor = th.Success
		statusWord = a.tr("status.online")
		statusPillBg = th.Success.Alpha(0.12)
		statusPillFg = th.Success
	case isReconnecting:
		dotColor = th.Warning
		statusWord = a.tr("status.reconnecting")
		statusPillBg = th.Warning.Alpha(0.14)
		statusPillFg = th.Warning
	case isWaiting:
		dotColor = th.TextMuted.Alpha(0.55)
		statusWord = a.tr("status.waiting")
	}

	isOpen := a.expandedGroups[grp.ID] || forceOpen

	mdui.Column(c).Key("grp-sec-" + grp.ID).FillWidth().Gap(8).
		Transition(mdui.ElementTransition{Position: true, Duration: 200 * time.Millisecond, Ease: mdui.EaseOut}).Children(func() {
		// 1. PARENT CARD: Independent elevated pure-white card (Clash Verge style)
		parentCard := mdui.Row(c).FillWidth().Padding(13, 16).Radius(12).
			Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 2, 8, 0, pal.cardShadow).
			Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10)

		parentCard.Children(func() {
			// Left clickable region toggles expand/collapse
			left := mdui.Column(c).Grow(1).MinWidth(0).Gap(5).Clip().Cursor(mdui.CursorPointer).Children(func() {
				mdui.Row(c).FillWidth().MinWidth(0).Gap(8).AlignItems(mdui.Center).Children(func() {
					mdui.Box(c).Size(9, 9).Radius(5).Shrink(0).Background(dotColor)
					mdui.Text(c, grp.Name).FontSize(14).Bold().TextColor(th.Text).Grow(1).MinWidth(0).SingleLine()
				})
				gwLabel := gw.Name
				gwColor := th.TextMuted
				if gw.ID == "" {
					gwLabel = a.tr("groups.no_gw")
					gwColor = th.Warning
				}
				mdui.Row(c).FillWidth().MinWidth(0).Gap(6).AlignItems(mdui.Center).PaddingLeft(17).Children(func() {
					softPill(c, statusWord, statusPillBg, statusPillFg, mdui.Color{})
					mdui.Text(c, gwLabel).FontSize(12).TextColor(gwColor).Grow(1).MinWidth(0).SingleLine()
				})
			})
			if left.Clicked() {
				a.toggleGroupExpanded(grp.ID)
			}

			// Right Clean Borderless Icon Toolbar + Direct Delete + Switch + Soft Blue Count Pill + Chevron
			delKey := "grp:" + grp.ID
			mdui.Row(c).Gap(4).AlignItems(mdui.Center).Children(func() {
				if iconBtn(c, "probe-"+grp.ID, 28, a.icons.ActProbe, a.tr("groups.probe")) {
					a.expandOnlyGroup(grp.ID)
					switch {
					case !grp.Enabled || snap.PausedAll:
						a.showToast(a.tr("groups.probe_need_enable"))
					case gwSt.State != model.GatewayConnected:
						a.showToast(a.tr("groups.probe_need_online"))
					default:
						go a.engine.ProbeGroup(grp.ID)
						a.showToast(grp.Name + " · " + a.tr("groups.probe"))
					}
				}
				if iconBtn(c, "add-"+grp.ID, 28, a.icons.ActPlus, a.tr("groups.add_rule")) {
					a.openRuleModal(grp.ID, nil)
				}
				if iconBtn(c, "edit-"+grp.ID, 28, a.icons.ActEdit, a.tr("groups.edit")) {
					gCopy := grp
					a.openCreateGroupModal(snap, &gCopy)
				}
				if a.isDeleteArmed(delKey) {
					confirmPill := mdui.Box(c).Padding(3, 8).Radius(6).Background(th.Danger.Alpha(0.14)).Cursor(mdui.CursorPointer).Children(func() {
						mdui.Text(c, a.tr("groups.confirm_delete")).FontSize(11).Bold().TextColor(th.Danger).NoWrap()
					})
					if confirmPill.Clicked() && a.armOrConfirmDelete(delKey) {
						if err := a.engine.DeleteGroup(grp.ID); err != nil {
							a.showToast(a.tr("err.save_failed"))
						}
					}
				} else if iconBtn(c, "rmgrp-"+grp.ID, 28, a.icons.ActTrash, a.tr("groups.delete")) {
					a.armOrConfirmDelete(delKey)
				}

				mdui.Box(c).Width(4)
				on := grp.Enabled && !snap.PausedAll
				if mdui.Switch(c, &on).Changed() {
					if err := a.engine.SetGroupEnabled(grp.ID, on); err != nil {
						a.showToast(a.tr("err.save_failed"))
					}
				}
				mdui.Box(c).Width(2)

				countPill(c, len(grp.Rules))

				chevTip := a.tr("groups.expand")
				if isOpen {
					chevTip = a.tr("groups.collapse")
				}
				if chevronBtn(c, "exp-"+grp.ID, 28, a.icons.ActChevronRight, isOpen, chevTip) {
					a.toggleGroupExpanded(grp.ID)
				}
			})
		})

		// 2. CHILD CONTAINER: Indented with soft vertical tree connector + 2-column floating child cards!
		if isOpen {
			mdui.Row(c).Key("grp-body-"+grp.ID).FillWidth().PaddingLeft(10).Gap(10).AlignItems(mdui.Stretch).
				Transition(mdui.ElementTransition{
					Duration:     200 * time.Millisecond,
					Ease:         mdui.EaseOut,
					ExitDuration: 200 * time.Millisecond,
					ExitEase:     mdui.EaseOut,
					Enter:        &mdui.Motion{Collapse: true, Y: -4, Opacity: 0},
					Exit:         &mdui.Motion{Collapse: true, Y: -4, Opacity: 0},
				}).Children(func() {
				// Soft vertical hierarchy guide bar making Parent -> Child unmistakably clear
				mdui.Box(c).Width(2).Shrink(0).Radius(1).Background(pal.treeLine).MarginY(4)

				mdui.Column(c).Grow(1).MinWidth(0).Children(func() {
					if len(grp.Rules) == 0 {
						mdui.Row(c).FillWidth().Padding(14, 16).Radius(11).
							Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 1, 4, 0, pal.cardShadow).
							Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
							mdui.Text(c, a.tr("groups.empty_rules")).FontSize(12).TextColor(th.TextMuted)
							if mdui.Button(c, a.tr("groups.add_rule")).Clicked() {
								a.openRuleModal(grp.ID, nil)
							}
						})
						return
					}

					// Clash Verge inspired 2-column floating pure-white child cards!
					mdui.Grid(c).FillWidth().Columns(2).Gap(10).Children(func() {
						for _, rule := range grp.Rules {
							a.renderChildPortCard(c, snap, pal, grp.ID, rule, isActive, isReconnecting, isWaiting)
						}
					})
				})
			})
		}
	})
}

// renderChildPortCard draws a compact Clash-style floating child card:
//   Row 1: ● Name                           14ms
//   Row 2: 127.0.0.1:19030 → 10.20.1.15:9030 (or :19030 → ... when Allow LAN is on)
//   Row 3: [TCP]                 [copy] [edit] [pause] [trash]
func (a *App) renderChildPortCard(c *mdui.Context, snap model.Snapshot, pal palette, groupID string, rule model.RuleConfig, grpActive, grpReconnecting, grpWaiting bool) {
	th := c.Theme()
	rs := snap.Rules[rule.ID]

	live := grpActive && rule.Enabled && rs.Listening
	dotColor := th.TextMuted.Alpha(0.35)
	statusText := a.tr("status.paused")
	statusColor := th.TextMuted
	statusTip := ""

	switch {
	case !rule.Enabled || (!grpActive && !grpReconnecting && !grpWaiting):
		statusText = a.tr("status.paused")
	case grpReconnecting:
		dotColor = th.Warning
		statusText = a.tr("status.reconnecting")
		statusColor = th.Warning
	case grpWaiting:
		dotColor = th.TextMuted.Alpha(0.55)
		statusText = a.tr("status.standby")
	case live:
		if rule.NormalizedProto() == model.ProtoBoth && rs.LastError != "" && isLocalBindError(rs.LastError) {
			dotColor = th.Danger
			if isBindPermissionError(rs.LastError) {
				statusText = a.tr("status.port_denied")
			} else {
				statusText = a.tr("status.port_in_use")
			}
			statusColor = th.Danger
			statusTip = a.friendlyNetError(rs.LastError)
		} else if rs.Probed && !rs.Reachable && rule.NormalizedProto() != model.ProtoUDP {
			dotColor = th.Danger
			statusText = a.tr("status.refused")
			statusColor = th.Danger
			statusTip = a.friendlyNetError(rs.LastError)
		} else {
			dotColor = th.Success
			statusColor = th.Success
			switch {
			case rule.NormalizedProto() == model.ProtoUDP:
				statusText = a.tr("status.udp_ready")
				if rs.RTTMs > 0 {
					statusText = fmt.Sprintf("%dms", rs.RTTMs)
				}
			case rs.RTTMs > 0:
				statusText = fmt.Sprintf("%dms", rs.RTTMs)
			default:
				statusText = a.tr("status.online")
			}
		}
	case rs.LastError != "":
		dotColor = th.Danger
		if isBindPermissionError(rs.LastError) {
			statusText = a.tr("status.port_denied")
		} else {
			statusText = a.tr("status.port_in_use")
		}
		statusColor = th.Danger
		statusTip = a.friendlyNetError(rs.LastError)
	}

	protoBadge := strings.ToUpper(string(rule.NormalizedProto()))
	if rule.NormalizedProto() == model.ProtoBoth {
		protoBadge = "TCP+UDP"
	}

	copyAddr := rule.ListenAddr()
	listenDisplay := rule.ListenAddrFor(snap.Config.Settings.AllowLAN)
	delKey := "rule:" + rule.ID

	card := mdui.Column(c).Key("rule-"+rule.ID).FillWidth().Padding(11, 13).Radius(11).
		Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 1, 5, 0, pal.cardShadow).Gap(6).Clip()
	if card.Hovered() {
		card.Border(1, th.Accent.Alpha(0.38))
	}

	card.Children(func() {
		// Row 1 + Row 2 clickable area copies local address
		clickBody := mdui.Column(c).FillWidth().MinWidth(0).Gap(4).Clip().Cursor(mdui.CursorPointer).Tooltip(fmt.Sprintf("%s → %s", listenDisplay, rule.RemoteAddr)).Children(func() {
			mdui.Row(c).FillWidth().MinWidth(0).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(6).Children(func() {
				mdui.Row(c).Grow(1).MinWidth(0).Gap(7).AlignItems(mdui.Center).Children(func() {
					mdui.Box(c).Size(7, 7).Radius(4).Shrink(0).Background(dotColor)
					mdui.Text(c, rule.Name).FontSize(13).Bold().TextColor(th.Text).Grow(1).MinWidth(0).SingleLine()
				})
				stEl := mdui.Text(c, statusText).FontSize(12).Bold().TextColor(statusColor).Shrink(0).NoWrap()
				if statusTip != "" {
					stEl.Tooltip(statusTip)
				}
			})

			mdui.Text(c, fmt.Sprintf("%s → %s", listenDisplay, rule.RemoteAddr)).
				FontSize(11.5).TextColor(th.TextMuted).FillWidth().PaddingLeft(14).SingleLine()
		})
		if clickBody.Clicked() {
			a.copyToClipboard(copyAddr, fmt.Sprintf("%s (%s)", rule.Name, copyAddr))
		}

		// Row 3: Delicate Clash-style protocol pills on left + quiet 24px micro icons on right
		mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).PaddingTop(2).Children(func() {
			mdui.Row(c).Gap(5).AlignItems(mdui.Center).PaddingLeft(14).Children(func() {
				softPill(c, protoBadge, pal.pillBg, th.TextMuted, pal.pillBorder)
			})

			mdui.Row(c).Gap(2).AlignItems(mdui.Center).Children(func() {
				if iconBtn(c, "cp-"+rule.ID, 24, a.icons.ActCopy, copyAddr) {
					a.copyToClipboard(copyAddr, fmt.Sprintf("%s (%s)", rule.Name, copyAddr))
				}
				if iconBtn(c, "ed-"+rule.ID, 24, a.icons.ActEdit, a.tr("groups.edit")) {
					rCopy := rule
					a.openRuleModal(groupID, &rCopy)
				}
				toggleIcon := a.icons.ActPause
				toggleTip := a.tr("groups.pause")
				if !rule.Enabled {
					toggleIcon = a.icons.ActPlay
					toggleTip = a.tr("groups.enable")
				}
				if iconBtn(c, "tg-"+rule.ID, 24, toggleIcon, toggleTip) {
					if err := a.engine.ToggleRule(groupID, rule.ID); err != nil {
						a.showToast(a.tr("err.save_failed"))
					}
				}
				if a.isDeleteArmed(delKey) {
					confirmPill := mdui.Box(c).Padding(2, 7).Radius(6).Background(th.Danger.Alpha(0.14)).Cursor(mdui.CursorPointer).Children(func() {
						mdui.Text(c, a.tr("groups.confirm_delete")).FontSize(11).Bold().TextColor(th.Danger).NoWrap()
					})
					if confirmPill.Clicked() && a.armOrConfirmDelete(delKey) {
						if err := a.engine.DeleteRule(groupID, rule.ID); err != nil {
							a.showToast(a.tr("err.save_failed"))
						}
					}
				} else if iconBtn(c, "rm-"+rule.ID, 24, a.icons.ActTrash, a.tr("groups.delete")) {
					a.armOrConfirmDelete(delKey)
				}
			})
		})
	})
}

func (a *App) openCreateGroupModal(snap model.Snapshot, edit *model.GroupConfig) {
	a.groupFormErr = ""
	a.groupFormNameDirty = false
	a.groupFormSubmitted = false
	if edit != nil {
		a.groupEditID = edit.ID
		a.groupFormName = edit.Name
		a.groupFormGWID = gatewayIDOrDefault(snap.Config.Gateways, edit.GatewayID)
	} else {
		a.groupEditID = ""
		a.groupFormName = ""
		a.groupFormGWID = gatewayIDOrDefault(snap.Config.Gateways, "")
	}
	a.groupModalOpen = true
}

func (a *App) renderGroupModal(c *mdui.Context, snap model.Snapshot) {
	if !a.groupModalOpen {
		return
	}
	th := c.Theme()
	gateways := snap.Config.Gateways
	a.groupFormGWID = gatewayIDOrDefault(gateways, a.groupFormGWID)

	nameErr := ""
	if a.groupFormNameDirty || a.groupFormSubmitted {
		nameErr = a.validateGroupName(snap, a.groupFormName, a.groupEditID)
	}
	gwErr := ""
	if a.groupFormSubmitted && len(gateways) == 0 {
		gwErr = a.tr("modal.group_need_gw")
	}

	submit := func() {
		a.groupFormSubmitted = true
		if a.validateGroupName(snap, a.groupFormName, a.groupEditID) != "" {
			return
		}
		if len(gateways) == 0 {
			return
		}
		gwID := gatewayIDOrDefault(gateways, a.groupFormGWID)
		grp, err := a.engine.UpsertGroup(a.groupEditID, strings.TrimSpace(a.groupFormName), gwID)
		if err != nil {
			a.groupFormErr = a.tr("err.save_failed")
		} else {
			if a.groupEditID == "" {
				a.expandOnlyGroup(grp.ID)
			}
			a.groupModalOpen = false
		}
	}

	animatedModal(c, "group", &a.groupModalOpen, func() {
		mdui.Column(c).Width(400).Padding(4).Gap(14).Children(func() {
			title := a.tr("modal.group_new")
			if a.groupEditID != "" {
				title = a.tr("modal.group_edit")
			}
			mdui.Text(c, title).FontSize(15).Bold().TextColor(th.Text)

			mdui.Field(c, a.tr("modal.group_name"), func() {
				inp := mdui.TextInput(c, &a.groupFormName).FillWidth().OnSubmit(submit)
				if inp.Changed() {
					a.groupFormNameDirty = true
					a.groupFormErr = ""
				}
			}).FillWidth().Error(nameErr)

			mdui.Field(c, a.tr("modal.group_gw"), func() {
				if len(gateways) == 0 {
					mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(8).Children(func() {
						mdui.Text(c, a.tr("modal.group_need_gw")).FontSize(12).TextColor(th.Warning)
						if mdui.Button(c, a.tr("gateways.add")).Clicked() {
							a.groupModalOpen = false
							a.openGatewayModal(nil)
						}
					})
				} else {
					selectedLabel := ""
					for _, gw := range gateways {
						if gw.ID == a.groupFormGWID {
							selectedLabel = gatewayOptionLabel(gw)
							break
						}
					}
					sel := mdui.SelectBase[string](c, &a.groupFormGWID)
					trig := sel.Trigger.FillWidth().
						Padding(th.Space(1.5), th.Space(3.5)).Gap(th.Space(1.5)).Radius(th.Radius).
						Justify(mdui.SpaceBetween).AlignItems(mdui.Center).
						Background(th.Surface).TextColor(th.Text).Border(1, th.Border).
						Cursor(mdui.CursorPointer)
					if trig.Pressed() {
						trig.Background(th.SurfacePressed)
					} else if trig.Hovered() {
						trig.Background(th.SurfaceHover)
					}
					trig.Children(func() {
						mdui.Text(c, selectedLabel).Grow(1).MinWidth(0).SingleLine()
						mdui.Icon(c, a.icons.ActChevronRight).FontSize(12).TextColor(th.TextMuted).Rotate(90)
					})
					sel.Popup(func(panel mdui.Element) {
						panel.Margin(th.Space(1), 0, 0, 0).Padding(th.Space(1)).Radius(th.Radius+2).
							Background(th.Background).Border(1, th.Border).
							Shadow(0, 6, 20, 0, mdui.RGBA(0, 0, 0, 0.18))
						mdui.Scroll(c).FillWidth().MaxHeight(220).Children(func() {
							for _, gw := range gateways {
								item := sel.Item(gw.ID).Padding(th.Space(1.5), th.Space(2.5)).Radius(th.Radius).Cursor(mdui.CursorPointer)
								switch {
								case item.Highlighted():
									item.Background(th.Accent).TextColor(th.AccentText)
								case gw.ID == a.groupFormGWID:
									item.Background(th.Surface)
								}
								item.Children(func() {
									mdui.Text(c, gatewayOptionLabel(gw)).SingleLine()
								})
							}
						})
					})
				}
			}).FillWidth().Error(gwErr)

			if a.groupFormErr != "" {
				mdui.Text(c, a.groupFormErr).FontSize(12).TextColor(th.Danger)
			}

			mdui.Row(c).FillWidth().Justify(mdui.End).Gap(8).PaddingTop(4).Children(func() {
				if mdui.Button(c, a.tr("modal.cancel")).Clicked() {
					a.groupModalOpen = false
				}
				btnLabel := a.tr("modal.create")
				if a.groupEditID != "" {
					btnLabel = a.tr("modal.save")
				}
				if mdui.PrimaryButton(c, btnLabel).Clicked() {
					submit()
				}
			})
		})
	})
}

func (a *App) openRuleModal(groupID string, edit *model.RuleConfig) {
	a.ruleModalGroupID = groupID
	a.ruleFormErr = ""
	a.ruleLocalPortDirty = false
	a.ruleRemoteHostDirty = false
	a.ruleRemotePortDirty = false
	a.ruleFormSubmitted = false
	if edit != nil {
		a.ruleEditID = edit.ID
		a.ruleFormName = edit.Name
		a.ruleFormLocalPort = strconv.Itoa(edit.LocalPort)
		if h, p, err := net.SplitHostPort(edit.RemoteAddr); err == nil {
			a.ruleFormRemoteHost = h
			a.ruleFormRemotePort = p
		} else {
			a.ruleFormRemoteHost = edit.RemoteAddr
			a.ruleFormRemotePort = ""
		}
		a.ruleFormPrevRemoteHost = a.ruleFormRemoteHost
		switch edit.NormalizedProto() {
		case model.ProtoUDP:
			a.ruleFormProtoIdx = 1
		case model.ProtoBoth:
			a.ruleFormProtoIdx = 2
		default:
			a.ruleFormProtoIdx = 0
		}
	} else {
		a.ruleEditID = ""
		a.ruleFormName = ""
		a.ruleFormProtoIdx = 0
		a.ruleFormLocalPort = ""
		a.ruleFormRemoteHost = ""
		a.ruleFormPrevRemoteHost = ""
		a.ruleFormRemotePort = ""
	}
	a.ruleModalOpen = true
}

func (a *App) renderRuleModal(c *mdui.Context, snap model.Snapshot) {
	if !a.ruleModalOpen {
		return
	}
	th := c.Theme()
	protos := []model.Protocol{model.ProtoTCP, model.ProtoUDP, model.ProtoBoth}
	proto := protos[a.ruleFormProtoIdx%len(protos)]

	// Live frontend per-field validation (never exposes raw backend Go errors!)
	ruleNameErr := a.validateRuleName(a.ruleFormName)
	localPortErr := ""
	if a.ruleLocalPortDirty || a.ruleFormSubmitted {
		_, localPortErr = a.validateLocalPort(snap, a.ruleFormLocalPort, proto, a.ruleEditID)
	}
	remoteHostErr := ""
	if a.ruleRemoteHostDirty || a.ruleFormSubmitted {
		remoteHostErr = a.validateRemoteHost(a.ruleFormRemoteHost)
	}
	remotePortErr := ""
	if a.ruleRemotePortDirty || a.ruleFormSubmitted {
		_, remotePortErr = a.validatePortText(a.ruleFormRemotePort)
	}

	submit := func() {
		a.ruleFormSubmitted = true
		rnErr := a.validateRuleName(a.ruleFormName)
		localPort, lpErr := a.validateLocalPort(snap, a.ruleFormLocalPort, proto, a.ruleEditID)
		rhErr := a.validateRemoteHost(a.ruleFormRemoteHost)
		remotePort, rpErr := a.validatePortText(a.ruleFormRemotePort)
		if rnErr != "" || lpErr != "" || rhErr != "" || rpErr != "" {
			return
		}

		host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(a.ruleFormRemoteHost), "["), "]")
		remoteAddr := net.JoinHostPort(host, strconv.Itoa(remotePort))
		name := strings.TrimSpace(a.ruleFormName)
		if name == "" {
			name = remoteAddr
		}
		rc := model.RuleConfig{
			ID:         a.ruleEditID,
			Name:       name,
			Proto:      proto,
			LocalHost:  "127.0.0.1",
			LocalPort:  localPort,
			RemoteAddr: remoteAddr,
			Enabled:    true,
		}
		var err error
		if a.ruleEditID != "" {
			_, err = a.engine.UpdateRule(a.ruleModalGroupID, rc)
		} else {
			_, err = a.engine.AddRule(a.ruleModalGroupID, rc)
		}
		if err != nil {
			a.ruleFormErr = a.tr("err.save_failed")
		} else {
			a.expandOnlyGroup(a.ruleModalGroupID)
			a.ruleModalOpen = false
		}
	}

	animatedModal(c, "rule", &a.ruleModalOpen, func() {
		mdui.Column(c).Width(440).Padding(4).Gap(14).Children(func() {
			title := a.tr("modal.rule_new")
			if a.ruleEditID != "" {
				title = a.tr("modal.rule_edit")
			}
			mdui.Text(c, title).FontSize(15).Bold().TextColor(th.Text)

			mdui.Field(c, a.tr("modal.rule_name"), func() {
				mdui.TextInput(c, &a.ruleFormName).FillWidth().OnSubmit(submit)
			}).FillWidth().Error(ruleNameErr)

			mdui.Row(c).FillWidth().Gap(12).AlignItems(mdui.Start).Children(func() {
				mdui.Field(c, a.tr("modal.rule_proto"), func() {
					seg := mdui.Segmented(c, &a.ruleFormProtoIdx, "TCP", "UDP", "TCP+UDP")
					if seg.Changed() {
						a.ruleFormErr = ""
					}
				})

				mdui.Field(c, a.tr("modal.rule_lport"), func() {
					inp := mdui.TextInput(c, &a.ruleFormLocalPort).FillWidth().OnSubmit(submit)
					if inp.Changed() {
						a.ruleLocalPortDirty = true
						a.ruleFormErr = ""
					}
				}).Grow(1).Error(localPortErr)
			})

			// Separate Remote Host + Remote Port (auto-splits pasted "host:port"!)
			mdui.Row(c).FillWidth().Gap(12).AlignItems(mdui.Start).Children(func() {
				mdui.Field(c, a.tr("modal.rule_rhost"), func() {
					inp := mdui.TextInput(c, &a.ruleFormRemoteHost).FillWidth().OnSubmit(submit)
					if inp.Changed() {
						if h, p, ok := a.maybeAutoSplitRemoteHost(a.ruleFormPrevRemoteHost, a.ruleFormRemoteHost); ok {
							a.ruleFormRemoteHost = h
							a.ruleFormRemotePort = p
							a.ruleRemotePortDirty = true
						}
						a.ruleFormPrevRemoteHost = a.ruleFormRemoteHost
						a.ruleRemoteHostDirty = true
						a.ruleFormErr = ""
					}
				}).Grow(1).Error(remoteHostErr)

				mdui.Field(c, a.tr("modal.rule_rport"), func() {
					inp := mdui.TextInput(c, &a.ruleFormRemotePort).FillWidth().OnSubmit(submit)
					if inp.Changed() {
						a.ruleRemotePortDirty = true
						a.ruleFormErr = ""
					}
				}).Width(136).Error(remotePortErr)
			})

			if a.ruleFormErr != "" {
				mdui.Text(c, a.ruleFormErr).FontSize(12).TextColor(th.Danger)
			}

			mdui.Row(c).FillWidth().Justify(mdui.End).Gap(8).PaddingTop(4).Children(func() {
				if mdui.Button(c, a.tr("modal.cancel")).Clicked() {
					a.ruleModalOpen = false
				}
				btnLabel := a.tr("modal.create")
				if a.ruleEditID != "" {
					btnLabel = a.tr("modal.save")
				}
				if mdui.PrimaryButton(c, btnLabel).Clicked() {
					submit()
				}
			})
		})
	})
}

func groupMatchesQuery(g model.GroupConfig, q string) bool {
	if strings.Contains(strings.ToLower(g.Name), q) {
		return true
	}
	for _, r := range g.Rules {
		if strings.Contains(strings.ToLower(r.Name), q) ||
			strings.Contains(strconv.Itoa(r.LocalPort), q) ||
			strings.Contains(strings.ToLower(r.RemoteAddr), q) {
			return true
		}
	}
	return false
}

func gatewayOptionLabel(gw model.GatewayConfig) string {
	return fmt.Sprintf("%s (%s)", gw.Name, gw.WSURL())
}

func gatewayIDOrDefault(gws []model.GatewayConfig, id string) string {
	for _, gw := range gws {
		if gw.ID == id {
			return gw.ID
		}
	}
	if len(gws) > 0 {
		return gws[0].ID
	}
	return ""
}
