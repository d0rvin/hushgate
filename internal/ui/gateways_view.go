package ui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
	mdui "github.com/egoist/mygo/ui"
)

const serverDeployCmd = "hushgate-server --listen :8443 --public-addr <HOST_OR_IP>:8443"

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

			delKey := "gw:" + gw.ID

			mdui.Column(c).Key("gw-"+gw.ID).FillWidth().Padding(14, 16).Radius(12).
				Background(pal.cardBg).Border(1, pal.cardBorder).Shadow(0, 2, 8, 0, pal.cardShadow).Gap(6).Children(func() {
				mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Children(func() {
					mdui.Row(c).Gap(8).AlignItems(mdui.Center).Children(func() {
						mdui.Box(c).Size(9, 9).Radius(5).Background(dotColor)
						mdui.Text(c, gw.Name).FontSize(14).Bold().TextColor(th.Text)
					})
					mdui.Row(c).Gap(6).AlignItems(mdui.Center).Children(func() {
						softPill(c, stateLabel, stateBg, stateFg, mdui.Color{})
						mdui.Box(c).Width(2)
						if iconBtn(c, "rec-"+gw.ID, 28, a.icons.ActRefresh, a.tr("gateways.reconnect"), mdui.Color{}) {
							if a.engine.ReconnectGateway(gw.ID) {
								a.showToast(gw.Name + " · " + a.tr("gateways.reconnecting"))
							} else {
								a.showToast(a.tr("gateways.no_active_grp"))
							}
						}
						if iconBtn(c, "edgw-"+gw.ID, 28, a.icons.ActEdit, a.tr("gateways.edit"), mdui.Color{}) {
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
						} else if iconBtn(c, "rmgw-"+gw.ID, 28, a.icons.ActTrash, a.tr("gateways.delete"), mdui.Color{}) {
							a.armOrConfirmDelete(delKey)
						}
					})
				})

				mdui.Column(c).Gap(3).PaddingLeft(17).Children(func() {
					mdui.Text(c, gw.Endpoint).FontSize(12).TextColor(th.TextMuted)
					if st.LastError != "" && st.State != model.GatewayConnected {
						mdui.Text(c, a.friendlyNetError(st.LastError)).FontSize(11).TextColor(th.Warning)
					}
				})
			})
		}
	})
}

func (a *App) openGatewayModal(edit *model.GatewayConfig) {
	a.gwFormErr = ""
	a.gwFormNameDirty = false
	a.gwFormURIDirty = false
	a.gwFormSubmitted = false
	if edit != nil {
		a.gwEditID = edit.ID
		a.gwFormName = edit.Name
		a.gwFormURI = protocol.FormatPairingURI(protocol.PairingInfo{
			Endpoint:    edit.Endpoint,
			Path:        edit.Path,
			Fingerprint: edit.Fingerprint,
			Token:       edit.Token,
		})
	} else {
		a.gwEditID = ""
		a.gwFormName = ""
		a.gwFormURI = ""
	}
	a.gwModalOpen = true
}

func (a *App) renderGatewayModal(c *mdui.Context, snap model.Snapshot, pal palette) {
	if !a.gwModalOpen {
		return
	}
	th := c.Theme()

	// Real-time frontend validation of Name & Pairing URI
	nameErr := ""
	if (a.gwFormNameDirty || a.gwFormSubmitted) && utf8.RuneCountInString(strings.TrimSpace(a.gwFormName)) > 40 {
		nameErr = a.tr("val.gw_name_long")
	}

	parsedInfo, rawURIErr := a.validatePairingInput(snap, a.gwFormURI, a.gwEditID)
	uriErr := ""
	if a.gwFormURIDirty || a.gwFormSubmitted {
		uriErr = rawURIErr
	}

	submit := func() {
		a.gwFormSubmitted = true
		if utf8.RuneCountInString(strings.TrimSpace(a.gwFormName)) > 40 {
			return
		}
		if _, errMsg := a.validatePairingInput(snap, a.gwFormURI, a.gwEditID); errMsg != "" {
			return
		}
		var err error
		if a.gwEditID != "" {
			_, err = a.engine.UpdateGatewayFromPairing(a.gwEditID, strings.TrimSpace(a.gwFormName), strings.TrimSpace(a.gwFormURI))
		} else {
			_, err = a.engine.AddGatewayFromPairing(strings.TrimSpace(a.gwFormName), strings.TrimSpace(a.gwFormURI))
		}
		if err != nil {
			a.gwFormErr = a.tr("err.save_failed")
		} else {
			a.gwModalOpen = false
		}
	}

	animatedModal(c, "gateway", &a.gwModalOpen, func() {
		mdui.Column(c).Width(460).Padding(4).Gap(12).Children(func() {
			title := a.tr("modal.gw_new")
			if a.gwEditID != "" {
				title = a.tr("modal.gw_edit")
			}
			mdui.Text(c, title).FontSize(15).Bold().TextColor(th.Text)

			mdui.Field(c, a.tr("modal.gw_name"), func() {
				inp := mdui.TextInput(c, &a.gwFormName).FillWidth().OnSubmit(submit)
				if inp.Changed() {
					a.gwFormNameDirty = true
					a.gwFormErr = ""
				}
			}).FillWidth().Error(nameErr)

			// Inline Server Command helper right inside Add Gateway modal
			if a.gwEditID == "" {
				mdui.Column(c).FillWidth().Padding(10, 12).Radius(9).Background(pal.pillBg).Border(1, pal.pillBorder).Gap(6).Children(func() {
					mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(8).Children(func() {
						mdui.Text(c, a.tr("modal.server_cmd")).FontSize(11.5).Bold().TextColor(th.TextMuted)
						copyBtn := mdui.Row(c).Padding(2, 8).Radius(6).Gap(4).AlignItems(mdui.Center).
							Background(pal.cardBg).Border(1, pal.pillBorder).Cursor(mdui.CursorPointer)
						if copyBtn.Hovered() {
							copyBtn.Border(1, th.Accent.Alpha(0.45))
						}
						copyBtn.Children(func() {
							mdui.Icon(c, a.icons.ActCopy).FontSize(11).TextColor(th.Accent)
							mdui.Text(c, a.tr("modal.copy")).FontSize(11).TextColor(th.Accent).NoWrap()
						})
						if copyBtn.Clicked() {
							a.copyToClipboard(serverDeployCmd, a.tr("modal.server_cmd"))
						}
					})
					mdui.Text(c, serverDeployCmd).FontSize(11.5).TextColor(th.Text).Selectable()
				})
			}

			mdui.Field(c, a.tr("modal.gw_uri"), func() {
				area := mdui.TextArea(c, &a.gwFormURI).FillWidth().Height(82).Placeholder("hg://wss/jump.corp.internal:8443/ws?fp=sha256:...&tk=...")
				if area.Changed() {
					a.gwFormURIDirty = true
					a.gwFormErr = ""
				}
			}).FillWidth().Error(uriErr)

			if rawURIErr == "" && parsedInfo.Endpoint != "" {
				mdui.Row(c).FillWidth().Padding(7, 10).Radius(8).Background(th.Success.Alpha(0.10)).Gap(6).AlignItems(mdui.Center).Children(func() {
					mdui.Box(c).Size(7, 7).Radius(4).Background(th.Success)
					mdui.Text(c, fmt.Sprintf("%s：%s", a.tr("modal.gw_parsed_ok"), parsedInfo.Endpoint)).FontSize(12).TextColor(th.Success)
				})
			}

			if a.gwFormErr != "" {
				mdui.Text(c, a.gwFormErr).FontSize(12).TextColor(th.Danger)
			}

			mdui.Row(c).FillWidth().Justify(mdui.End).Gap(8).PaddingTop(4).Children(func() {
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
