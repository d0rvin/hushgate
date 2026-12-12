package ui

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
	mdui "github.com/egoist/mygo/ui"
)

const serverDeployCmd = "hushgate-server --listen :8443"

func (a *App) renderGatewaysView(c *mdui.Context, snap model.Snapshot, pal palette) {
	th := c.Theme()

	mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
		mdui.Column(c).Gap(2).Children(func() {
			mdui.Text(c, a.tr("gateways.title")).FontSize(18).Bold().TextColor(th.Text)
			mdui.Text(c, a.tr("gateways.desc")).FontSize(12).TextColor(th.TextMuted)
		})
		mdui.Row(c).Gap(8).Children(func() {
			if mdui.Button(c, a.tr("gateways.deploy_cmd")).Clicked() {
				a.serverCmdOpen = true
			}
			if mdui.PrimaryButton(c, a.tr("gateways.add")).Clicked() {
				a.openGatewayModal(nil)
			}
		})
	})

	if len(snap.Config.Gateways) == 0 {
		mdui.Box(c).FillWidth().Padding(32).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
			Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
			mdui.Text(c, a.tr("gateways.empty")).FontSize(13).TextColor(th.TextMuted)
		})
		return
	}

	mdui.Column(c).FillWidth().Gap(10).Children(func() {
		for _, gw := range snap.Config.Gateways {
			st := snap.Gateways[gw.ID]
			isLegacy := gw.IsLegacyV1()
			dotColor := th.TextMuted.Alpha(0.45)
			stateLabel := a.tr("status.standby")
			stateBg := pal.pillBg
			stateFg := th.TextMuted
			switch st.State {
			case model.GatewayConnected:
				dotColor = th.Success
				stateLabel = fmt.Sprintf("%s · %dms", a.tr("status.online"), st.RTTMs)
				stateBg = th.Success.Alpha(0.12)
				stateFg = th.Success
			case model.GatewayConnecting, model.GatewayReconnecting:
				dotColor = th.Warning
				stateLabel = a.tr("status.reconnecting")
				stateBg = th.Warning.Alpha(0.14)
				stateFg = th.Warning
			case model.GatewayUnreachable:
				dotColor = th.TextMuted.Alpha(0.55)
				stateLabel = a.tr("status.waiting")
			}
			if isLegacy {
				dotColor = th.Warning
			}

			delKey := "gw:" + gw.ID

			mdui.Column(c).Key("gw-"+gw.ID).FillWidth().Padding(14, 16).Radius(12).
				Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 2, 8, 0, pal.cardShadow).Gap(6).Children(func() {
				mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
					mdui.Row(c).Gap(8).AlignItems(mdui.Center).Children(func() {
						mdui.Box(c).Size(9, 9).Radius(5).Background(dotColor)
						mdui.Text(c, gw.Name).FontSize(14).Bold().TextColor(th.Text)
						switch {
						case isLegacy:
							softPill(c, a.tr("gateways.legacy_v1"), th.Warning.Alpha(0.14), th.Warning, mdui.Color{})
						case gw.TLS:
							softPill(c, a.tr("gateways.tag_tls"), th.Accent.Alpha(0.12), th.Accent, mdui.Color{})
							if gw.TLSInsecure {
								softPill(c, a.tr("gateways.tag_insecure"), th.Warning.Alpha(0.14), th.Warning, mdui.Color{})
							}
						default:
							softPill(c, a.tr("gateways.tag_direct"), pal.pillBg, th.TextMuted, pal.pillBorder)
						}
					})
					mdui.Row(c).Gap(6).AlignItems(mdui.Center).Children(func() {
						softPill(c, stateLabel, stateBg, stateFg, mdui.Color{})
						mdui.Box(c).Width(2)
						if iconBtn(c, "rec-"+gw.ID, 28, a.icons.ActRefresh, a.tr("gateways.reconnect")) {
							if a.engine.ReconnectGateway(gw.ID) {
								a.showToast(gw.Name + " · " + a.tr("gateways.reconnecting"))
							} else {
								a.showToast(a.tr("gateways.no_active_grp"))
							}
						}
						if iconBtn(c, "edgw-"+gw.ID, 28, a.icons.ActEdit, a.tr("gateways.edit")) {
							gwCopy := gw
							a.openGatewayModal(&gwCopy)
						}
						if a.isDeleteArmed(delKey) {
							confirmPill := mdui.Box(c).Padding(3, 8).Radius(6).Background(th.Danger.Alpha(0.14)).Cursor(mdui.CursorPointer).Children(func() {
								mdui.Text(c, a.tr("groups.confirm_delete")).FontSize(11).Bold().TextColor(th.Danger).NoWrap()
							})
							if confirmPill.Clicked() && a.armOrConfirmDelete(delKey) {
								_ = a.engine.DeleteGateway(gw.ID)
							}
						} else if iconBtn(c, "rmgw-"+gw.ID, 28, a.icons.ActTrash, a.tr("gateways.delete")) {
							a.armOrConfirmDelete(delKey)
						}
					})
				})

				mdui.Column(c).Gap(3).PaddingLeft(17).Children(func() {
					if isLegacy {
						if gw.Endpoint != "" {
							mdui.Text(c, gw.Endpoint).FontSize(12).TextColor(th.TextMuted)
						}
						mdui.Text(c, a.tr("err.legacy_v1")).FontSize(11).TextColor(th.Warning)
					} else {
						mdui.Text(c, gw.WSURL()).FontSize(12).TextColor(th.TextMuted)
						if st.LastError != "" && st.State != model.GatewayConnected {
							mdui.Text(c, a.friendlyNetError(st.LastError)).FontSize(11).TextColor(th.Warning)
						}
					}
				})
			})
		}
	})
}

func (a *App) openGatewayModal(edit *model.GatewayConfig) {
	a.gwFormErr = ""
	a.gwFormNameDirty = false
	a.gwFormAddrDirty = false
	a.gwFormCodeDirty = false
	a.gwFormTLSDirty = false
	a.gwFormSubmitted = false
	a.gwCmdCopiedUntil = time.Time{}
	if edit != nil {
		a.gwEditID = edit.ID
		a.gwFormName = edit.Name
		a.gwFormAddr = edit.Endpoint
		a.gwFormTLS = edit.TLS
		a.gwFormTLSInsecure = edit.TLS && edit.TLSInsecure
		if edit.IsLegacyV1() {
			a.gwFormCode = ""
		} else {
			a.gwFormCode = protocol.FormatPairingCode(protocol.PairingInfo{
				Path:      edit.Path,
				PublicKey: edit.PublicKey,
				Token:     edit.Token,
			})
		}
	} else {
		a.gwEditID = ""
		a.gwFormName = ""
		a.gwFormAddr = ""
		a.gwFormCode = ""
		a.gwFormTLS = false
		a.gwFormTLSInsecure = false
	}
	a.gwModalOpen = true
}

func (a *App) onGatewayAddrChanged() {
	a.gwFormAddrDirty = true
	a.gwFormErr = ""
	if !a.gwFormTLSDirty {
		if ep, _, err := protocol.ParseGatewayAddress(a.gwFormAddr); err == nil && protocol.EndpointPort(ep) == "443" {
			a.gwFormTLS = true
		}
	}
}

func (a *App) onGatewayCodeChanged() {
	a.gwFormCodeDirty = true
	a.gwFormErr = ""
}

func (a *App) renderGatewayModal(c *mdui.Context, snap model.Snapshot, pal palette) {
	if !a.gwModalOpen {
		return
	}
	th := c.Theme()

	// Real-time frontend validation of Name, Server Address & Pairing Code
	nameErr := ""
	if (a.gwFormNameDirty || a.gwFormSubmitted) && utf8.RuneCountInString(strings.TrimSpace(a.gwFormName)) > 40 {
		nameErr = a.tr("val.gw_name_long")
	}

	parsedEP, parsedPath, _, rawAddrErr, rawCodeErr := a.validateGatewayInput(snap, a.gwFormAddr, a.gwFormCode, a.gwFormTLS, a.gwEditID)
	showAddrErr := func() string {
		if a.gwFormAddrDirty || a.gwFormSubmitted || ((a.gwFormTLSDirty || a.gwFormCodeDirty) && strings.TrimSpace(a.gwFormAddr) != "") {
			return rawAddrErr
		}
		return ""
	}
	showCodeErr := func() string {
		if a.gwFormCodeDirty || a.gwFormSubmitted {
			return rawCodeErr
		}
		return ""
	}

	submit := func() {
		a.gwFormSubmitted = true
		if utf8.RuneCountInString(strings.TrimSpace(a.gwFormName)) > 40 {
			return
		}
		if _, _, _, aErr, cErr := a.validateGatewayInput(snap, a.gwFormAddr, a.gwFormCode, a.gwFormTLS, a.gwEditID); aErr != "" || cErr != "" {
			return
		}
		tlsInsecure := a.gwFormTLS && a.gwFormTLSInsecure
		var err error
		if a.gwEditID != "" {
			_, err = a.engine.UpdateGatewayFromPairing(a.gwEditID, strings.TrimSpace(a.gwFormName), strings.TrimSpace(a.gwFormAddr), strings.TrimSpace(a.gwFormCode), a.gwFormTLS, tlsInsecure)
		} else {
			_, err = a.engine.AddGatewayFromPairing(strings.TrimSpace(a.gwFormName), strings.TrimSpace(a.gwFormAddr), strings.TrimSpace(a.gwFormCode), a.gwFormTLS, tlsInsecure)
		}
		if err != nil {
			a.gwFormErr = a.tr("err.save_failed")
		} else {
			a.gwModalOpen = false
		}
	}

	animatedModal(c, "gateway", &a.gwModalOpen, func() {
		mdui.Column(c).Width(496).Gap(10).Children(func() {
			title := a.tr("modal.gw_new")
			if a.gwEditID != "" {
				title = a.tr("modal.gw_edit")
			}
			mdui.Text(c, title).FontSize(15).Bold().TextColor(th.Text)

			// Inline Server Command helper right inside Add Gateway modal
			if a.gwEditID == "" {
				copied := time.Now().Before(a.gwCmdCopiedUntil)
				mdui.Row(c).FillWidth().Padding(8, 11).Radius(9).Background(pal.pillBg).Border(1, pal.pillBorder).
					Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
					mdui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
						mdui.Text(c, a.tr("modal.server_cmd")).FontSize(11).Bold().TextColor(th.TextMuted)
						mdui.Text(c, serverDeployCmd).FontSize(11.5).TextColor(th.Text).Selectable()
					})
					copyBg := pal.cardBg
					copyBorder := pal.pillBorder
					copyFg := th.Accent
					copyLabel := a.tr("modal.copy")
					if copied {
						copyBg = th.Success.Alpha(0.12)
						copyBorder = th.Success.Alpha(0.45)
						copyFg = th.Success
						copyLabel = "✓ " + a.tr("groups.copied")
					}
					copyBtn := mdui.Row(c).Key("copy-srv-cmd").Shrink(0).Padding(4, 10).Radius(7).Gap(4).AlignItems(mdui.Center).
						Background(copyBg).Border(1, copyBorder).Cursor(mdui.CursorPointer)
					if !copied && copyBtn.Hovered() {
						copyBtn.Border(1, th.Accent.Alpha(0.45))
					}
					copyBtn.Children(func() {
						if !copied {
							mdui.Icon(c, a.icons.ActCopy).FontSize(11).TextColor(copyFg)
						}
						mdui.Text(c, copyLabel).FontSize(11.5).Bold().TextColor(copyFg).NoWrap()
					})
					if copyBtn.Clicked() {
						a.gwCmdCopiedUntil = time.Now().Add(2 * time.Second)
						a.copyToClipboard(serverDeployCmd, a.tr("modal.server_cmd"))
					}
				})
			}

			// Side-by-side Name + Server Address keeps the modal compact and never clips vertically
			mdui.Row(c).FillWidth().Gap(10).AlignItems(mdui.Start).Children(func() {
				mdui.Field(c, a.tr("modal.gw_name"), func() {
					inp := mdui.TextInput(c, &a.gwFormName).FillWidth().OnSubmit(submit)
					if inp.Changed() {
						a.gwFormNameDirty = true
						a.gwFormErr = ""
					}
				}).Width(156).Error(nameErr)

				addrField := mdui.Field(c, a.tr("modal.gw_addr"), func() {
					inp := mdui.TextInput(c, &a.gwFormAddr).FillWidth().Placeholder("127.0.0.1:8443 / tunnel.example.com").OnSubmit(submit)
					if inp.Changed() {
						a.onGatewayAddrChanged()
						parsedEP, parsedPath, _, rawAddrErr, rawCodeErr = a.validateGatewayInput(snap, a.gwFormAddr, a.gwFormCode, a.gwFormTLS, a.gwEditID)
					}
				})
				addrField.Grow(1).MinWidth(0).Error(showAddrErr())
			})

			codeField := mdui.Field(c, a.tr("modal.gw_uri"), func() {
				area := mdui.TextArea(c, &a.gwFormCode).FillWidth().Height(66).Placeholder("hg_...")
				if area.Changed() {
					a.onGatewayCodeChanged()
					parsedEP, parsedPath, _, rawAddrErr, rawCodeErr = a.validateGatewayInput(snap, a.gwFormAddr, a.gwFormCode, a.gwFormTLS, a.gwEditID)
				}
			})
			codeField.FillWidth().Error(showCodeErr())

			// Outer TLS settings card (with nested Skip Verify option when TLS is enabled)
			mdui.Column(c).FillWidth().Padding(8, 11).Radius(9).Background(pal.pillBg).Border(1, pal.pillBorder).Gap(8).Children(func() {
				mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
					mdui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
						mdui.Text(c, a.tr("modal.gw_tls")).FontSize(12.5).Bold().TextColor(th.Text)
						mdui.Text(c, a.tr("modal.gw_tls_hint")).FontSize(11).TextColor(th.TextMuted)
					})
					if mdui.Switch(c, &a.gwFormTLS).Changed() {
						a.gwFormTLSDirty = true
						a.gwFormErr = ""
						if !a.gwFormTLS {
							a.gwFormTLSInsecure = false
						}
						parsedEP, parsedPath, _, rawAddrErr, rawCodeErr = a.validateGatewayInput(snap, a.gwFormAddr, a.gwFormCode, a.gwFormTLS, a.gwEditID)
					}
				})

				if a.gwFormTLS {
					mdui.Box(c).FillWidth().Height(1).Background(pal.cardBorder)
					mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
						mdui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
							mdui.Text(c, a.tr("modal.gw_tls_insecure")).FontSize(12.5).Bold().TextColor(th.Text)
							mdui.Text(c, a.tr("modal.gw_tls_insecure_hint")).FontSize(11).TextColor(th.TextMuted)
						})
						if mdui.Switch(c, &a.gwFormTLSInsecure).Changed() {
							a.gwFormErr = ""
						}
					})
				}
			})

			if rawAddrErr == "" && rawCodeErr == "" && parsedEP != "" {
				dialURL := (model.GatewayConfig{
					Endpoint: parsedEP,
					Path:     parsedPath,
					TLS:      a.gwFormTLS,
				}).WSURL()
				mdui.Row(c).FillWidth().Padding(6, 10).Radius(8).Background(th.Success.Alpha(0.10)).Gap(6).AlignItems(mdui.Center).Children(func() {
					mdui.Box(c).Size(7, 7).Radius(4).Shrink(0).Background(th.Success)
					mdui.Text(c, fmt.Sprintf("%s: %s", a.tr("modal.gw_parsed_ok"), dialURL)).FontSize(12).TextColor(th.Success).Grow(1).MinWidth(0)
				})
			}

			if a.gwFormErr != "" {
				mdui.Text(c, a.gwFormErr).FontSize(12).TextColor(th.Danger)
			}

			mdui.Row(c).FillWidth().Justify(mdui.End).Gap(8).PaddingTop(2).Children(func() {
				if mdui.Button(c, a.tr("modal.cancel")).Clicked() {
					a.gwModalOpen = false
				}
				if mdui.PrimaryButton(c, a.tr("modal.save")).Clicked() {
					submit()
				}
			})
		})
	})
}

func (a *App) renderServerCmdModal(c *mdui.Context, pal palette) {
	if !a.serverCmdOpen {
		return
	}
	th := c.Theme()
	animatedModal(c, "server-cmd", &a.serverCmdOpen, func() {
		mdui.Column(c).Width(460).Padding(4).Gap(12).Children(func() {
			mdui.Text(c, a.tr("modal.server_cmd")).FontSize(15).Bold().TextColor(th.Text)
			mdui.Text(c, a.tr("modal.server_cmd_hint")).FontSize(12).TextColor(th.TextMuted)

			mdui.Box(c).FillWidth().Padding(12).Radius(10).Background(pal.pillBg).Border(1, pal.pillBorder).Children(func() {
				mdui.Text(c, serverDeployCmd).FontSize(12).TextColor(th.Text).Selectable()
			})

			mdui.Row(c).FillWidth().Justify(mdui.End).Gap(8).PaddingTop(2).Children(func() {
				if mdui.Button(c, a.tr("modal.close")).Clicked() {
					a.serverCmdOpen = false
				}
				if mdui.PrimaryButton(c, a.tr("modal.copy")).Clicked() {
					a.copyToClipboard(serverDeployCmd, a.tr("modal.server_cmd"))
					a.serverCmdOpen = false
				}
			})
		})
	})
}
