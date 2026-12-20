package ui

import (
	"strconv"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/version"
	"github.com/egoist/mygo"
	mdui "github.com/egoist/mygo/ui"
)

func (a *App) renderLogsView(c *mdui.Context, snap model.Snapshot, pal palette) {
	th := c.Theme()

	mdui.Row(c).FillWidth().Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
		mdui.Column(c).Gap(2).Children(func() {
			mdui.Text(c, a.tr("logs.title")).FontSize(18).Bold().TextColor(th.Text)
			mdui.Text(c, a.tr("logs.desc")).FontSize(12).TextColor(th.TextMuted)
		})
		if len(snap.Logs) > 0 {
			if mdui.Button(c, a.tr("logs.clear")).Clicked() {
				a.engine.ClearLogs()
			}
		}
	})

	if len(snap.Logs) == 0 {
		mdui.Box(c).FillWidth().Padding(32).Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
			Shadow(0, 2, 8, 0, pal.cardShadow).Center().Children(func() {
			mdui.Text(c, a.tr("logs.empty")).FontSize(13).TextColor(th.TextMuted)
		})
		return
	}

	mdui.Column(c).FillWidth().Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
		Shadow(0, 2, 8, 0, pal.cardShadow).Clip().Children(func() {
		for idx, entry := range snap.Logs {
			msgColor := th.TextMuted
			switch entry.Level {
			case "ok":
				msgColor = th.Success
			case "warn":
				msgColor = th.Warning
			case "error":
				msgColor = th.Danger
			}
			row := mdui.Row(c).Key(idx).FillWidth().Padding(10, 16).Gap(12).AlignItems(mdui.Start)
			if idx > 0 {
				row.BorderWidth(1, 0, 0, 0).BorderColor(th.Border)
			}
			row.Children(func() {
				mdui.Text(c, entry.FormatTime()).FontSize(12).TextColor(th.TextMuted).NoWrap()
				mdui.Text(c, entry.Message).FontSize(12).TextColor(msgColor).Grow(1)
			})
		}
	})
}

func (a *App) syncAdvancedSettingsForm(s model.Settings) {
	s = s.Normalize()
	a.advHandshakeSec = strconv.Itoa(s.HandshakeTimeoutSec)
	a.advKeepAliveSec = strconv.Itoa(s.KeepAliveSec)
	a.advMaxBackoffSec = strconv.Itoa(s.MaxBackoffSec)
	a.advReconnectGraceSec = strconv.Itoa(s.ReconnectGraceSec)
	a.advDialTimeoutSec = strconv.Itoa(s.DialTimeoutSec)
	a.advProbeIntervalSec = strconv.Itoa(s.ProbeIntervalSec)
	a.advUDPIdleSec = strconv.Itoa(s.UDPIdleTimeoutSec)
	a.advSettingsLoaded = true
	a.advFormDirty = [7]bool{}
	a.advFormSubmitted = false
	a.advFormErr = ""
}

func (a *App) renderSettingsView(c *mdui.Context, snap model.Snapshot, pal palette) {
	th := c.Theme()

	mdui.Column(c).Gap(2).Children(func() {
		mdui.Text(c, a.tr("settings.title")).FontSize(18).Bold().TextColor(th.Text)
		mdui.Text(c, a.tr("settings.desc")).FontSize(12).TextColor(th.TextMuted)
	})

	mdui.Column(c).FillWidth().Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
		Shadow(0, 2, 8, 0, pal.cardShadow).Clip().Children(func() {
		// 1. Bilingual Language Selector (Chinese / English)
		mdui.Row(c).FillWidth().Padding(16, 18).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
			mdui.Column(c).Grow(1).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.lang")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.lang_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			langIdx := 0
			if snap.Config.Settings.Language == "en" {
				langIdx = 1
			}
			if mdui.Segmented(c, &langIdx, "简体中文", "English").Changed() {
				lang := "zh"
				if langIdx == 1 {
					lang = "en"
				}
				if err := a.engine.SetLanguage(lang); err != nil {
					a.showToast(a.tr("err.save_failed"))
				}
			}
		})

		// 2. Allow LAN (127.0.0.1 vs 0.0.0.0 live rebind, just like Clash)
		mdui.Row(c).FillWidth().Padding(16, 18).BorderWidth(1, 0, 0, 0).BorderColor(th.Border).
			Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
			mdui.Column(c).Grow(1).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.allow_lan")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.allow_lan_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			allowLAN := snap.Config.Settings.AllowLAN
			if mdui.Switch(c, &allowLAN).Changed() {
				if err := a.engine.SetAllowLAN(allowLAN); err != nil {
					a.showToast(a.tr("err.save_failed"))
				}
			}
		})

		// 3. Launch at Login (OS native via mygo.App)
		mdui.Row(c).FillWidth().Padding(16, 18).BorderWidth(1, 0, 0, 0).BorderColor(th.Border).
			Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
			mdui.Column(c).Grow(1).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.autostart")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.autostart_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			if mdui.Switch(c, &a.openAtLogin).Changed() {
				if err := mygo.App.SetOpenAtLogin(a.openAtLogin); err != nil {
					a.openAtLogin = mygo.App.OpenAtLogin()
					a.showToast(a.tr("err.autostart_failed"))
				}
			}
		})
	})

	// Collapsible Advanced Settings Card (client-side connection tuning parameters)
	a.renderAdvancedSettingsCard(c, snap, pal)

	// Build & Version Information Card
	buildInfo := version.Get()
	mdui.Column(c).FillWidth().Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
		Shadow(0, 2, 8, 0, pal.cardShadow).Clip().Children(func() {
		// 1. Version
		mdui.Row(c).FillWidth().Padding(16, 18).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
			mdui.Column(c).Grow(1).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.version")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.version_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			verPill := mdui.Box(c).Key("copy-version").Shrink(0).Padding(4, 10).Radius(8).
				Background(pal.pillBg).Border(1, pal.pillBorder).Cursor(mdui.CursorPointer)
			if verPill.Hovered() {
				verPill.Border(1, th.Accent.Alpha(0.45))
			}
			verPill.Children(func() {
				mdui.Text(c, buildInfo.Version).FontSize(12).Bold().TextColor(th.Text).NoWrap()
			})
			if verPill.Clicked() {
				a.copyToClipboard(buildInfo.Version, a.tr("settings.version"))
			}
		})

		// 2. Commit ID
		mdui.Row(c).FillWidth().Padding(16, 18).BorderWidth(1, 0, 0, 0).BorderColor(th.Border).
			Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
			mdui.Column(c).Grow(1).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.commit")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.commit_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			commitPill := mdui.Box(c).Key("copy-commit").Shrink(0).Padding(4, 10).Radius(8).
				Background(pal.pillBg).Border(1, pal.pillBorder).Cursor(mdui.CursorPointer)
			if buildInfo.GitCommit != "" && buildInfo.GitCommit != "unknown" {
				commitPill.Tooltip(buildInfo.GitCommit)
			}
			if commitPill.Hovered() {
				commitPill.Border(1, th.Accent.Alpha(0.45))
			}
			commitPill.Children(func() {
				mdui.Text(c, buildInfo.ShortCommit).FontSize(12).TextColor(th.TextMuted).NoWrap()
			})
			if commitPill.Clicked() {
				copyVal := buildInfo.GitCommit
				if copyVal == "" || copyVal == "unknown" {
					copyVal = buildInfo.ShortCommit
				}
				a.copyToClipboard(copyVal, a.tr("settings.commit"))
			}
		})
	})
}

func (a *App) renderAdvancedSettingsCard(c *mdui.Context, snap model.Snapshot, pal palette) {
	th := c.Theme()
	ringW := th.FocusRingWidth
	if ringW <= 0 {
		ringW = 2
	}

	mdui.Column(c).Key("adv-settings-card").FillWidth().Radius(14).Background(pal.cardBg).Border(1, pal.cardBorder).
		Shadow(0, 2, 8, 0, pal.cardShadow).Clip().Children(func() {
		// Collapsible header row with synchronized chevron rotation and height reveal animation
		disc := mdui.CollapsibleBase(c, &a.advSettingsOpen)
		hdr := disc.Trigger.FillWidth().Padding(14, 18).
			Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).
			Cursor(mdui.CursorPointer).FocusRingOffset(-ringW - 2)
		if hdr.Hovered() {
			hdr.Background(th.Text.Alpha(0.03))
		}
		hdr.Transition(mdui.ElementTransition{Colors: true, Duration: 130 * time.Millisecond})

		progress := disc.Progress()
		hdr.Children(func() {
			mdui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
				mdui.Text(c, a.tr("settings.adv_title")).FontSize(13).Bold().TextColor(th.Text)
				mdui.Text(c, a.tr("settings.adv_desc")).FontSize(12).TextColor(th.TextMuted)
			})
			mdui.Icon(c, a.icons.ActChevronRight).FontSize(15).TextColor(th.TextMuted).Rotate(90 * progress)
		})
		if hdr.Changed() && a.advSettingsOpen && !a.advSettingsLoaded {
			a.syncAdvancedSettingsForm(snap.Config.Settings)
		}

		panel := disc.Panel(func() {
			if !a.advSettingsLoaded {
				a.syncAdvancedSettingsForm(snap.Config.Settings)
			}

			parsed, fieldErrs, valid := a.validateAdvancedSettingsForm(snap.Config.Settings)
			saveAdvanced := func() {
				a.advFormSubmitted = true
				p, _, ok := a.validateAdvancedSettingsForm(snap.Config.Settings)
				if !ok {
					return
				}
				if err := a.engine.UpdateAdvancedSettings(p); err != nil {
					a.advFormErr = a.tr("err.save_failed")
					return
				}
				a.syncAdvancedSettingsForm(p)
				a.showToast(a.tr("settings.adv_saved"))
			}

			type advFieldDef struct {
				key   string
				title string
				desc  string
				val   *string
				err   string
			}
			fields := []advFieldDef{
				{"adv-handshake", a.tr("settings.adv_handshake"), a.tr("settings.adv_handshake_desc"), &a.advHandshakeSec, fieldErrs[0]},
				{"adv-keepalive", a.tr("settings.adv_keepalive"), a.tr("settings.adv_keepalive_desc"), &a.advKeepAliveSec, fieldErrs[1]},
				{"adv-backoff", a.tr("settings.adv_max_backoff"), a.tr("settings.adv_max_backoff_desc"), &a.advMaxBackoffSec, fieldErrs[2]},
				{"adv-grace", a.tr("settings.adv_grace"), a.tr("settings.adv_grace_desc"), &a.advReconnectGraceSec, fieldErrs[3]},
				{"adv-dial", a.tr("settings.adv_dial"), a.tr("settings.adv_dial_desc"), &a.advDialTimeoutSec, fieldErrs[4]},
				{"adv-probe", a.tr("settings.adv_probe"), a.tr("settings.adv_probe_desc"), &a.advProbeIntervalSec, fieldErrs[5]},
				{"adv-udp-idle", a.tr("settings.adv_udp_idle"), a.tr("settings.adv_udp_idle_desc"), &a.advUDPIdleSec, fieldErrs[6]},
			}

			for idx, f := range fields {
				showErr := f.err != "" && (a.advFormSubmitted || a.advFormDirty[idx])
				mdui.Row(c).Key(f.key).FillWidth().Padding(11, 18).
					BorderWidth(1, 0, 0, 0).BorderColor(th.Border).
					Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
					mdui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
						mdui.Text(c, f.title).FontSize(12.5).Bold().TextColor(th.Text)
						mdui.Text(c, f.desc).FontSize(11.5).TextColor(th.TextMuted)
						if showErr {
							mdui.Text(c, f.err).FontSize(11).TextColor(th.Danger)
						}
					})
					mdui.Row(c).Shrink(0).AlignItems(mdui.Center).Gap(6).Children(func() {
						inp := mdui.TextInput(c, f.val).Width(74).Invalid(showErr).OnSubmit(saveAdvanced)
						if inp.Changed() {
							a.advFormDirty[idx] = true
							a.advFormErr = ""
							parsed, fieldErrs, valid = a.validateAdvancedSettingsForm(snap.Config.Settings)
						}
						mdui.Text(c, "s").FontSize(12).TextColor(th.TextMuted).NoWrap()
					})
				})
			}

			curNorm := snap.Config.Settings.Normalize()
			changed := !valid || parsed != curNorm || a.advFormErr != ""
			mdui.Row(c).FillWidth().Padding(12, 18).
				BorderWidth(1, 0, 0, 0).BorderColor(th.Border).
				Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(10).Children(func() {
				if mdui.Button(c, a.tr("settings.adv_reset")).Clicked() {
					defaults := model.DefaultSettings()
					defaults.Language = snap.Config.Settings.Language
					defaults.AllowLAN = snap.Config.Settings.AllowLAN
					if err := a.engine.UpdateAdvancedSettings(defaults); err != nil {
						a.advFormErr = a.tr("err.save_failed")
					} else {
						a.syncAdvancedSettingsForm(defaults)
						a.showToast(a.tr("settings.adv_reset_ok"))
					}
				}
				mdui.Row(c).AlignItems(mdui.Center).Gap(10).Children(func() {
					if a.advFormErr != "" {
						mdui.Text(c, a.advFormErr).FontSize(11.5).TextColor(th.Danger)
					}
					saveBtn := mdui.PrimaryButton(c, a.tr("modal.save"))
					if !changed {
						saveBtn.Disabled(true)
					}
					if saveBtn.Clicked() {
						saveAdvanced()
					}
				})
			})
		})
		panel.FillWidth()
		if progress < 1 {
			panel.Opacity(min(float32(1), progress*1.25))
		}
	})
}
