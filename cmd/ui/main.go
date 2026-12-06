//go:generate go run ../../scripts/gen_icons.go

package main

import (
	"log"

	"github.com/d0rvin/hushgate/internal/i18n"
	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/store"
	"github.com/d0rvin/hushgate/internal/tunnel"
	"github.com/d0rvin/hushgate/internal/ui"
	"github.com/egoist/mygo"
)

// mygoKeyStore adapts mygo.Secrets (OS Credential Manager / Keychain / Secret Service)
// to store.KeyStore so encrypted local config requires zero UI prompts.
type mygoKeyStore struct{}

func (mygoKeyStore) Get(key string) (string, error) {
	b, err := mygo.Secrets.Service("hushgate").Get(key)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (mygoKeyStore) Set(key, value string) error {
	return mygo.Secrets.Service("hushgate").Set(key, []byte(value))
}

func main() {
	cfgStore := store.New("", mygoKeyStore{})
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
