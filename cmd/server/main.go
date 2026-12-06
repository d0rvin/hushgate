package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/d0rvin/hushgate/internal/cert"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

func main() {
	var (
		listenAddr = flag.String("listen", ":8443", "TLS/WSS listen address (e.g. :8443)")
		publicAddr = flag.String("public-addr", "", "Public host:port shown in Pairing URI (e.g. jump.corp.internal:8443)")
		wsPath     = flag.String("path", "/ws", "WebSocket endpoint path")
		dataDir    = flag.String("data-dir", defaultDataDir(), "Directory to persist self-signed cert and bearer token")
		allowCIDR  = flag.String("allow-cidr", "", "Optional comma-separated CIDR allowlist for target addresses (e.g. 10.0.0.0/8,172.16.0.0/12)")
		rotate     = flag.Bool("rotate", false, "Regenerate self-signed cert and token (invalidates existing Pairing URIs)")
		keepAlive  = flag.Duration("keepalive", 5*time.Second, "Yamux keepalive interval")
	)
	flag.Parse()

	logger := log.New(os.Stdout, "[hushgate-server] ", log.LstdFlags)

	allowlist, err := tunnel.ParseCIDRAllowlist(*allowCIDR)
	if err != nil {
		logger.Fatalf("invalid --allow-cidr: %v", err)
	}

	id, tlsCert, err := cert.LoadOrGenerate(*dataDir, *rotate)
	if err != nil {
		logger.Fatalf("load/generate credentials: %v", err)
	}

	srv := tunnel.NewServer(tunnel.ServerConfig{
		ListenAddr: *listenAddr,
		Path:       *wsPath,
		Token:      id.Token,
		TLSCert:    tlsCert,
		Allowlist:  allowlist,
		KeepAlive:  *keepAlive,
		Logger:     logger,
	})

	boundAddr, err := srv.Start()
	if err != nil {
		logger.Fatalf("start server: %v", err)
	}

	endpoint := strings.TrimSpace(*publicAddr)
	if endpoint == "" {
		endpoint = defaultEndpoint(boundAddr.String())
	}

	pairingURI := protocol.FormatPairingURI(protocol.PairingInfo{
		Endpoint:    endpoint,
		Path:        *wsPath,
		Fingerprint: id.Fingerprint,
		Token:       id.Token,
	})

	fmt.Println("============================================================")
	fmt.Printf("HushGate WSS Relay Server (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Listening   : %s (path %s)\n", boundAddr.String(), *wsPath)
	fmt.Printf("Data Dir    : %s\n", *dataDir)
	fmt.Printf("Fingerprint : %s\n", id.Fingerprint)
	if *allowCIDR != "" {
		fmt.Printf("Allow CIDR  : %s\n", *allowCIDR)
	} else {
		fmt.Printf("Allow CIDR  : (unrestricted)\n")
	}
	fmt.Println("------------------------------------------------------------")
	fmt.Printf("Pairing URI :\n%s\n", pairingURI)
	fmt.Println("============================================================")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	sig := <-sigCh
	logger.Printf("received signal %s, shutting down...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Printf("shutdown error: %v", err)
	}
}

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".hushgate-server"
	}
	return filepath.Join(home, ".hushgate-server")
}

func defaultEndpoint(bound string) string {
	host, port, err := net.SplitHostPort(bound)
	if err != nil {
		return bound
	}
	if host == "" || host == "::" || host == "0.0.0.0" {
		return net.JoinHostPort("<SERVER_IP>", port)
	}
	return bound
}
