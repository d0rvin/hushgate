//go:generate go run ../../scripts/gen_icons.go

package main

import (
	"log"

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
	cfgStore := store.New("", nil)
	cfg, err := cfgStore.Load()
	if err != nil {
		log.Printf("hushgate: load config warning (%v), starting with defaults", err)
		cfg = model.DefaultConfig()
		cfg.Settings.Language = i18n.DetectLanguage()
	}

	engine := tunnel.NewEngine(cfg, cfgStore)
	app := ui.NewApp(engine)
	// App.Run acquires the single-instance lock BEFORE starting engine so a second launch
	// simply focuses the existing window without opening duplicate WSS sessions or sockets.
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
