//go:generate go run ../../scripts/gen_icons.go

package main

import (
	"errors"
	"log"
	"os"

	"github.com/d0rvin/hushgate/internal/i18n"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/store"
	"github.com/d0rvin/hushgate/internal/tunnel"
	"github.com/d0rvin/hushgate/internal/ui"
)

func main() {
	// Store encrypted config + 0600 local master key in the standard per-OS user config
	// directory (macOS ~/Library/Application Support/HushGate, Windows %AppData%\HushGate,
	// Linux $XDG_CONFIG_HOME/HushGate) so ad-hoc signed / rebuilt upgrades always keep config.
	cfgStore := store.New("")
	_, statErr := os.Stat(cfgStore.Path())
	freshInstall := errors.Is(statErr, os.ErrNotExist)

	cfg, err := cfgStore.Load()
	var startupWarning string
	if err != nil {
		bakPath, bakErr := cfgStore.BackupExisting()
		if bakErr != nil {
			log.Printf("hushgate: load config warning (%v), backup failed (%v), starting with defaults", err, bakErr)
		} else if bakPath != "" {
			log.Printf("hushgate: load config warning (%v), preserved backup at %s, starting with defaults", err, bakPath)
		} else {
			log.Printf("hushgate: load config warning (%v), starting with defaults", err)
		}
		cfg = model.DefaultConfig()
		cfg.Settings.Language = i18n.DetectLanguage()
		if cfg.Settings.Language == "en" {
			startupWarning = "Failed to load saved config; backed up existing file and started with defaults"
		} else {
			startupWarning = "读取配置文件失败，已备份原文件并使用默认配置启动"
		}
	} else if freshInstall {
		cfg.Settings.Language = i18n.DetectLanguage()
	}

	engine := tunnel.NewEngine(cfg, cfgStore)
	app := ui.NewApp(engine)
	if startupWarning != "" {
		app.SetStartupWarning(startupWarning)
	}
	// App.Run acquires the single-instance lock BEFORE starting engine so a second launch
	// simply focuses the existing window without opening duplicate WSS sessions or sockets.
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
