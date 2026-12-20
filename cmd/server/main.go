package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
	"github.com/d0rvin/hushgate/internal/version"
)

type serverFlagValues struct {
	keepAlive        time.Duration
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	maxHandshakes    int
	udpIdleTimeout   time.Duration
	udpMaxSessions   int
	clockSkew        time.Duration
	shutdownTimeout  time.Duration
}

func validateServerFlags(v serverFlagValues) error {
	if v.keepAlive < time.Second || v.keepAlive > 60*time.Second {
		return fmt.Errorf("--keepalive must be between 1s and 60s (got %s)", v.keepAlive)
	}
	if v.dialTimeout < time.Second || v.dialTimeout > 120*time.Second {
		return fmt.Errorf("--dial-timeout must be between 1s and 120s (got %s)", v.dialTimeout)
	}
	if v.handshakeTimeout < 3*time.Second || v.handshakeTimeout > 60*time.Second {
		return fmt.Errorf("--handshake-timeout must be between 3s and 60s (got %s)", v.handshakeTimeout)
	}
	if v.maxHandshakes < 1 || v.maxHandshakes > 4096 {
		return fmt.Errorf("--max-handshakes must be between 1 and 4096 (got %d)", v.maxHandshakes)
	}
	if v.udpIdleTimeout < 5*time.Second || v.udpIdleTimeout > 600*time.Second {
		return fmt.Errorf("--udp-idle-timeout must be between 5s and 600s (got %s)", v.udpIdleTimeout)
	}
	if v.udpMaxSessions < 16 || v.udpMaxSessions > 65535 {
		return fmt.Errorf("--udp-max-sessions must be between 16 and 65535 (got %d)", v.udpMaxSessions)
	}
	if v.clockSkew < 30*time.Second || v.clockSkew > 30*time.Minute {
		return fmt.Errorf("--clock-skew must be between 30s and 30m (got %s)", v.clockSkew)
	}
	if v.shutdownTimeout < time.Second || v.shutdownTimeout > 60*time.Second {
		return fmt.Errorf("--shutdown-timeout must be between 1s and 60s (got %s)", v.shutdownTimeout)
	}
	return nil
}

func main() {
	var (
		listenAddr       = flag.String("listen", ":8443", "Plain HTTP/WebSocket listen address (e.g. :8443 or 127.0.0.1:8443 behind reverse proxy)")
		wsPath           = flag.String("path", "/ws", "WebSocket endpoint path (consider a random path like /ws-9f3a2c8e)")
		dataDir          = flag.String("data-dir", defaultDataDir(), "Directory to persist Noise static key (noise.key) and 256-bit token")
		allowCIDR        = flag.String("allow-cidr", "", "Optional comma-separated CIDR allowlist for target addresses (e.g. 10.0.0.0/8,172.16.0.0/12)")
		rotate           = flag.Bool("rotate", false, "Regenerate Noise static key and token (invalidates existing Pairing Codes)")
		keepAlive        = flag.Duration("keepalive", 5*time.Second, "Yamux keepalive interval (1s-60s)")
		dialTimeout      = flag.Duration("dial-timeout", 15*time.Second, "Outbound target TCP dial timeout (1s-120s)")
		handshakeTimeout = flag.Duration("handshake-timeout", noise.DefaultHandshakeTimeout, "WS + Noise handshake timeout (3s-60s)")
		maxHandshakes    = flag.Int("max-handshakes", 64, "Max concurrent pre-auth handshakes (1-4096)")
		udpIdleTimeout   = flag.Duration("udp-idle-timeout", tunnel.DefaultUDPIdleTimeout, "Per-peer UDP session idle timeout (5s-600s)")
		udpMaxSessions   = flag.Int("udp-max-sessions", tunnel.DefaultUDPMaxSessions, "Max concurrent UDP peer sessions per stream (16-65535)")
		clockSkew        = flag.Duration("clock-skew", noise.DefaultMaxClockSkew, "Max allowed Noise handshake clock skew (30s-30m)")
		shutdownTimeout  = flag.Duration("shutdown-timeout", 5*time.Second, "Graceful shutdown timeout on SIGINT/SIGTERM (1s-60s)")
		showVersion      = flag.Bool("version", false, "Print version information and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("hushgate-server %s\n", version.String())
		return
	}

	logger := log.New(os.Stdout, "[hushgate-server] ", log.LstdFlags)

	flagVals := serverFlagValues{
		keepAlive:        *keepAlive,
		dialTimeout:      *dialTimeout,
		handshakeTimeout: *handshakeTimeout,
		maxHandshakes:    *maxHandshakes,
		udpIdleTimeout:   *udpIdleTimeout,
		udpMaxSessions:   *udpMaxSessions,
		clockSkew:        *clockSkew,
		shutdownTimeout:  *shutdownTimeout,
	}
	if err := validateServerFlags(flagVals); err != nil {
		logger.Fatalf("invalid flag: %v", err)
	}

	allowlist, err := tunnel.ParseCIDRAllowlist(*allowCIDR)
	if err != nil {
		logger.Fatalf("invalid --allow-cidr: %v", err)
	}

	id, err := noise.LoadOrGenerate(*dataDir, *rotate)
	if err != nil {
		logger.Fatalf("load/generate credentials: %v", err)
	}

	normalizedPath := strings.TrimSpace(*wsPath)
	if normalizedPath == "" {
		normalizedPath = "/ws"
	}
	if !strings.HasPrefix(normalizedPath, "/") {
		normalizedPath = "/" + normalizedPath
	}
	if err := protocol.ValidateWSPath(normalizedPath); err != nil {
		logger.Fatalf("invalid --path %q: %v", normalizedPath, err)
	}

	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      normalizedPath,
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	if pairingCode == "" {
		logger.Fatalf("failed to format pairing code for --path %q", normalizedPath)
	}

	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr:              *listenAddr,
		Path:                    normalizedPath,
		Token:                   id.Token,
		NoiseKey:                id.PrivateKey,
		Allowlist:               allowlist,
		DialTimeout:             *dialTimeout,
		KeepAlive:               *keepAlive,
		HandshakeTimeout:        *handshakeTimeout,
		MaxClockSkew:            *clockSkew,
		MaxConcurrentHandshakes: *maxHandshakes,
		UDPOptions: tunnel.UDPOptions{
			IdleTimeout: *udpIdleTimeout,
			MaxSessions: *udpMaxSessions,
		},
		Logger: logger,
	})

	boundAddr, err := srv.Start()
	if err != nil {
		logger.Fatalf("start server: %v", err)
	}

	fmt.Println("============================================================")
	fmt.Printf("HushGate Relay Server %s (%s) [%s/%s]\n", version.GetVersion(), version.GetShortCommit(), runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Listening   : http://%s%s (plain HTTP/WS + Noise_NKpsk0)\n", boundAddr.String(), normalizedPath)
	fmt.Printf("Data Dir    : %s\n", *dataDir)
	fmt.Printf("Public Key  : %s\n", id.PublicKey)
	if *allowCIDR != "" {
		fmt.Printf("Allow CIDR  : %s\n", *allowCIDR)
	} else {
		fmt.Printf("Allow CIDR  : (unrestricted)\n")
	}
	fmt.Printf("Timeouts    : dial=%s handshake=%s keepalive=%s udp-idle=%s\n", *dialTimeout, *handshakeTimeout, *keepAlive, *udpIdleTimeout)
	fmt.Println("------------------------------------------------------------")
	fmt.Printf("Pairing Code:\n%s\n", pairingCode)
	fmt.Println("============================================================")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var exitCode int
	select {
	case sig := <-sigCh:
		logger.Printf("received signal %s, shutting down...", sig)
	case err := <-srv.ServeErr():
		logger.Printf("server stopped unexpectedly: %v, shutting down...", err)
		exitCode = 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Printf("shutdown error: %v", err)
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".hushgate-server"
	}
	return filepath.Join(home, ".hushgate-server")
}
