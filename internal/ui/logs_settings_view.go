package ui

import (
	"github.com/d0rvin/hushgate/internal/model"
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
			if idx > 0 {
				mdui.Divider(c)
			}
			msgColor := th.TextMuted
			switch entry.Level {
			case "ok":
				msgColor = th.Success
			case "warn":
				msgColor = th.Warning
			case "error":
				msgColor = th.Danger
			}
			mdui.Row(c).Key(idx).FillWidth().Padding(10, 16).Gap(12).AlignItems(mdui.Start).Children(func() {
				mdui.Text(c, entry.FormatTime()).FontSize(12).TextColor(th.TextMuted).NoWrap()
				mdui.Text(c, entry.Message).FontSize(12).TextColor(msgColor).Grow(1)
			})
		}
	})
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
				if langIdx == 1 {
					_ = a.engine.SetLanguage("en")
				} else {
					_ = a.engine.SetLanguage("zh")
				}
			}
		})

		mdui.Divider(c)

		// 2. Allow LAN (127.0.0.1 vs 0.0.0.0 live rebind, just like Clash)
		mdui.Row(c).FillWidth().Padding(16, 18).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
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

		mdui.Divider(c)

		// 3. Launch at Login (OS native via mygo.App)
		mdui.Row(c).FillWidth().Padding(16, 18).Justify(mdui.SpaceBetween).AlignItems(mdui.Center).Gap(12).Children(func() {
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
}
