package tunnel_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/noise"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/d0rvin/hushgate/internal/store"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

// --- Local TLS 1.3 Reverse Proxy & WebSocket Frame Inspector ---

type testTLSMaterial struct {
	caPool   *x509.CertPool
	serverTL tls.Certificate
}

func generateTestTLSMaterial(t *testing.T) *testTLSMaterial {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "HushGate Integration Test Root CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create test CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse test CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return &testTLSMaterial{
		caPool: pool,
		serverTL: tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		},
	}
}

// wsLeakInspector inspects EVERY byte passing in plaintext between the TLS-terminating
// reverse proxy and the plain HTTP hushgate-server (HTTP Upgrade headers, raw wire bytes,
// and fully unmasked RFC 6455 WebSocket payloads in both directions) to prove zero plaintext
// leakage of tokens, target addresses, or forwarded payloads.
type wsLeakInspector struct {
	mu           sync.Mutex
	needles      [][]byte
	maxNeedleLen int

	httpUpgradeHeaders []string
	authHeadersSeen    []string
	tlsVersionsSeen    []uint16
	leaksFound         []string
	parseErrors        []string

	c2sFrames       atomic.Int64
	s2cFrames       atomic.Int64
	c2sPayloadBytes atomic.Int64
	s2cPayloadBytes atomic.Int64
	c2sRawBytes     atomic.Int64
	s2cRawBytes     atomic.Int64
}

func newWSLeakInspector(needles ...string) *wsLeakInspector {
	ins := &wsLeakInspector{}
	for _, s := range needles {
		if s == "" {
			continue
		}
		b := []byte(s)
		ins.needles = append(ins.needles, b)
		if len(b) > ins.maxNeedleLen {
			ins.maxNeedleLen = len(b)
		}
	}
	return ins
}

func (ins *wsLeakInspector) recordHTTPRequest(r *http.Request) {
	ins.mu.Lock()
	defer ins.mu.Unlock()
	if r.TLS != nil {
		ins.tlsVersionsSeen = append(ins.tlsVersionsSeen, r.TLS.Version)
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		ins.authHeadersSeen = append(ins.authHeadersSeen, auth)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n", r.Method, r.RequestURI)
	for k, vals := range r.Header {
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\n", k, v)
		}
	}
	hdrText := sb.String()
	ins.httpUpgradeHeaders = append(ins.httpUpgradeHeaders, hdrText)
	for _, needle := range ins.needles {
		if bytes.Contains([]byte(hdrText), needle) {
			ins.leaksFound = append(ins.leaksFound, fmt.Sprintf("HTTP request header leaked %q", string(needle)))
		}
	}
}

func (ins *wsLeakInspector) recordLeak(where string, needle []byte) {
	ins.mu.Lock()
	ins.leaksFound = append(ins.leaksFound, fmt.Sprintf("%s leaked %q", where, string(needle)))
	ins.mu.Unlock()
}

func (ins *wsLeakInspector) recordParseError(where string, err error) {
	ins.mu.Lock()
	ins.parseErrors = append(ins.parseErrors, fmt.Sprintf("%s: %v", where, err))
	ins.mu.Unlock()
}

// slidingScanner scans a byte stream incrementally across chunk boundaries without
// retaining the full history in memory.
type slidingScanner struct {
	ins   *wsLeakInspector
	where string
	tail  []byte
}

func (s *slidingScanner) feed(p []byte) {
	if len(p) == 0 || s.ins.maxNeedleLen == 0 {
		return
	}
	// Check across tail + p boundary.
	if len(s.tail) > 0 {
		combined := make([]byte, len(s.tail)+len(p))
		copy(combined, s.tail)
		copy(combined[len(s.tail):], p)
		for _, needle := range s.ins.needles {
			if bytes.Contains(combined, needle) {
				s.ins.recordLeak(s.where, needle)
			}
		}
	} else {
		for _, needle := range s.ins.needles {
			if bytes.Contains(p, needle) {
				s.ins.recordLeak(s.where, needle)
			}
		}
	}

	keep := s.ins.maxNeedleLen - 1
	if keep <= 0 {
		return
	}
	if len(p) >= keep {
		s.tail = append(s.tail[:0], p[len(p)-keep:]...)
	} else {
		s.tail = append(s.tail, p...)
		if len(s.tail) > keep {
			s.tail = append(s.tail[:0], s.tail[len(s.tail)-keep:]...)
		}
	}
}

// wsStreamParser incrementally parses HTTP/1.1 upgrade headers followed by RFC 6455
// WebSocket frames, unmasking masked payloads and scanning both raw and unmasked data.
type wsStreamParser struct {
	ins         *wsLeakInspector
	dir         string
	isC2S       bool
	rawScanner  slidingScanner
	wsScanner   slidingScanner
	upgraded    bool
	nonWS       bool
	httpBuf     []byte
	wsBuf       []byte
	unmaskChunk []byte
}

func newWSStreamParser(ins *wsLeakInspector, dir string, isC2S bool) *wsStreamParser {
	return &wsStreamParser{
		ins:        ins,
		dir:        dir,
		isC2S:      isC2S,
		rawScanner: slidingScanner{ins: ins, where: dir + " raw"},
		wsScanner:  slidingScanner{ins: ins, where: dir + " unmasked-ws"},
	}
}

func (p *wsStreamParser) feed(data []byte) {
	if len(data) == 0 {
		return
	}
	if p.isC2S {
		p.ins.c2sRawBytes.Add(int64(len(data)))
	} else {
		p.ins.s2cRawBytes.Add(int64(len(data)))
	}
	p.rawScanner.feed(data)

	if p.nonWS {
		return
	}
	if !p.upgraded {
		p.httpBuf = append(p.httpBuf, data...)
		idx := bytes.Index(p.httpBuf, []byte("\r\n\r\n"))
		if idx < 0 {
			return
		}
		headerBytes := p.httpBuf[:idx+4]
		rest := p.httpBuf[idx+4:]
		if p.isC2S {
			if !bytes.Contains(bytes.ToLower(headerBytes), []byte("upgrade: websocket")) {
				p.nonWS = true
				p.httpBuf = nil
				return
			}
		} else {
			if !bytes.HasPrefix(headerBytes, []byte("HTTP/1.1 101")) {
				p.nonWS = true
				p.httpBuf = nil
				return
			}
		}
		p.upgraded = true
		p.wsBuf = append(p.wsBuf, rest...)
		p.httpBuf = nil
	} else {
		p.wsBuf = append(p.wsBuf, data...)
	}

	p.drainWSFrames()
}

func (p *wsStreamParser) drainWSFrames() {
	for {
		if len(p.wsBuf) < 2 {
			return
		}
		b0 := p.wsBuf[0]
		b1 := p.wsBuf[1]
		opcode := b0 & 0x0f
		masked := (b1 & 0x80) != 0
		payloadLen := uint64(b1 & 0x7f)
		hdrLen := 2

		switch payloadLen {
		case 126:
			if len(p.wsBuf) < 4 {
				return
			}
			payloadLen = uint64(binary.BigEndian.Uint16(p.wsBuf[2:4]))
			hdrLen = 4
		case 127:
			if len(p.wsBuf) < 10 {
				return
			}
			payloadLen = binary.BigEndian.Uint64(p.wsBuf[2:10])
			hdrLen = 10
		}

		var maskKey [4]byte
		if masked {
			if len(p.wsBuf) < hdrLen+4 {
				return
			}
			copy(maskKey[:], p.wsBuf[hdrLen:hdrLen+4])
			hdrLen += 4
		}

		if payloadLen > 64*1024*1024 {
			p.ins.recordParseError(p.dir, fmt.Errorf("unexpected huge WS frame length %d", payloadLen))
			p.nonWS = true
			p.wsBuf = nil
			return
		}
		totalLen := uint64(hdrLen) + payloadLen
		if uint64(len(p.wsBuf)) < totalLen {
			return
		}

		payload := p.wsBuf[hdrLen:totalLen]
		if masked {
			if cap(p.unmaskChunk) < len(payload) {
				p.unmaskChunk = make([]byte, len(payload))
			}
			unmasked := p.unmaskChunk[:len(payload)]
			for i := range payload {
				unmasked[i] = payload[i] ^ maskKey[i&3]
			}
			p.wsScanner.feed(unmasked)
		} else {
			p.wsScanner.feed(payload)
		}

		if p.isC2S {
			p.ins.c2sFrames.Add(1)
			if opcode == 0x2 || opcode == 0x0 || opcode == 0x1 {
				p.ins.c2sPayloadBytes.Add(int64(len(payload)))
			}
		} else {
			p.ins.s2cFrames.Add(1)
			if opcode == 0x2 || opcode == 0x0 || opcode == 0x1 {
				p.ins.s2cPayloadBytes.Add(int64(len(payload)))
			}
		}

		remaining := len(p.wsBuf) - int(totalLen)
		if remaining == 0 {
			p.wsBuf = p.wsBuf[:0]
		} else {
			copy(p.wsBuf, p.wsBuf[totalLen:])
			p.wsBuf = p.wsBuf[:remaining]
		}
	}
}

type tapBackendConn struct {
	net.Conn
	wmu     sync.Mutex
	rmu     sync.Mutex
	c2s     *wsStreamParser
	s2c     *wsStreamParser
	onClose func()
	closed  atomic.Bool
}

func (c *tapBackendConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.c2s != nil {
		c.wmu.Lock()
		c.c2s.feed(p[:n])
		c.wmu.Unlock()
	}
	return n, err
}

func (c *tapBackendConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.s2c != nil {
		c.rmu.Lock()
		c.s2c.feed(p[:n])
		c.rmu.Unlock()
	}
	return n, err
}

func (c *tapBackendConn) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.onClose != nil {
		c.onClose()
	}
	return c.Conn.Close()
}

type trackedListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(4 * 1024 * 1024)
		_ = tc.SetWriteBuffer(4 * 1024 * 1024)
	}
	l.mu.Lock()
	l.conns[c] = struct{}{}
	l.mu.Unlock()
	return &trackedConn{Conn: c, onClose: func() {
		l.mu.Lock()
		delete(l.conns, c)
		l.mu.Unlock()
	}}, nil
}

func (l *trackedListener) closeAllConns() {
	l.mu.Lock()
	list := make([]net.Conn, 0, len(l.conns))
	for c := range l.conns {
		list = append(list, c)
	}
	l.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

type trackedConn struct {
	net.Conn
	onClose func()
	closed  atomic.Bool
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.onClose != nil {
		c.onClose()
	}
	return c.Conn.Close()
}

// testTLSReverseProxy simulates a production TLS 1.3-terminating HTTP/WebSocket
// reverse proxy (like Nginx/Caddy) forwarding to a plain HTTP hushgate-server.
type testTLSReverseProxy struct {
	addr       string
	httpServer *http.Server
	frontLn    *trackedListener
	transport  *http.Transport
	backendMu  sync.Mutex
	backends   map[net.Conn]struct{}
	closed     atomic.Bool
}

func startTLSReverseProxy(
	t *testing.T,
	listenAddr string,
	backendAddr string,
	pathFrom string,
	pathTo string,
	mat *testTLSMaterial,
	inspector *wsLeakInspector,
) *testTLSReverseProxy {
	t.Helper()

	var rawLn net.Listener
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		rawLn, err = net.Listen("tcp", listenAddr)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("reverse proxy listen %s: %v", listenAddr, err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{mat.serverTL},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	frontLn := &trackedListener{
		Listener: rawLn,
		conns:    make(map[net.Conn]struct{}),
	}
	tlsLn := tls.NewListener(frontLn, tlsCfg)

	p := &testTLSReverseProxy{
		addr:     rawLn.Addr().String(),
		frontLn:  frontLn,
		backends: make(map[net.Conn]struct{}),
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	p.transport = &http.Transport{
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
		ReadBufferSize:     64 * 1024,
		WriteBufferSize:    64 * 1024,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetReadBuffer(4 * 1024 * 1024)
				_ = tc.SetWriteBuffer(4 * 1024 * 1024)
			}
			p.backendMu.Lock()
			p.backends[c] = struct{}{}
			p.backendMu.Unlock()

			removeFn := func() {
				p.backendMu.Lock()
				delete(p.backends, c)
				p.backendMu.Unlock()
			}
			if inspector != nil {
				return &tapBackendConn{
					Conn:    c,
					c2s:     newWSStreamParser(inspector, "proxy->server", true),
					s2c:     newWSStreamParser(inspector, "server->proxy", false),
					onClose: removeFn,
				}, nil
			}
			return &trackedConn{Conn: c, onClose: removeFn}, nil
		},
	}

	targetURL, err := url.Parse("http://" + backendAddr)
	if err != nil {
		_ = frontLn.Close()
		t.Fatalf("parse backend url: %v", err)
	}
	rp := &httputil.ReverseProxy{
		Transport: p.transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.SetXForwarded()
			if pathFrom != "" && pr.Out.URL.Path == pathFrom {
				pr.Out.URL.Path = pathTo
				pr.Out.URL.RawPath = ""
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inspector != nil {
			inspector.recordHTTPRequest(r)
		}
		rp.ServeHTTP(w, r)
	})

	p.httpServer = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		_ = p.httpServer.Serve(tlsLn)
	}()

	t.Cleanup(p.Stop)
	return p
}

func (p *testTLSReverseProxy) Addr() string {
	return p.addr
}

func (p *testTLSReverseProxy) Stop() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	_ = p.httpServer.Close()
	p.frontLn.closeAllConns()
	p.transport.CloseIdleConnections()

	p.backendMu.Lock()
	conns := make([]net.Conn, 0, len(p.backends))
	for c := range p.backends {
		conns = append(conns, c)
	}
	p.backendMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func startPlainV2Server(t *testing.T, cfg tunnel.ServerConfig) (*tunnel.Server, *noise.Identity, string) {
	t.Helper()
	id, err := noise.Generate()
	if err != nil {
		t.Fatalf("noise.Generate: %v", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Path == "" {
		cfg.Path = "/ws"
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = 2 * time.Second
	}
	cfg.Token = id.Token
	cfg.NoiseKey = id.PrivateKey

	srv := tunnel.NewServer(cfg)
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, id, addr.String()
}

func connectGatewayFromPairingCode(t *testing.T, address, pairingCode string, useTLS bool, opts tunnel.SessionOptions) *tunnel.GatewaySession {
	t.Helper()
	endpoint, pathOv, err := protocol.ParseGatewayAddress(address)
	if err != nil {
		t.Fatalf("ParseGatewayAddress(%q): %v", address, err)
	}
	info, err := protocol.ParsePairingCode(pairingCode)
	if err != nil {
		t.Fatalf("ParsePairingCode(%q): %v", pairingCode, err)
	}
	gw := model.GatewayConfig{
		ID:        "gw-v2-int",
		Name:      "V2 Integration GW",
		TLS:       useTLS,
		Endpoint:  endpoint,
		Path:      protocol.ResolvePairingPath(info.Path, pathOv),
		PublicKey: info.PublicKey,
		Token:     info.Token,
	}
	if opts.KeepAlive <= 0 {
		opts.KeepAlive = 2 * time.Second
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = 50 * time.Millisecond
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 250 * time.Millisecond
	}
	if opts.ReconnectGrace <= 0 {
		opts.ReconnectGrace = 4 * time.Second
	}
	sess, err := tunnel.NewGatewaySession(gw, opts)
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	t.Cleanup(sess.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := sess.WaitSession(ctx, 5*time.Second); err != nil {
		t.Fatalf("WaitSession failed: %v (status=%+v)", err, sess.Status())
	}
	return sess
}

// ============================================================================
// FOCUS 1: TLS Enabled (TLS: true) End-to-End Forwarding & Security Validation
// ============================================================================

func TestV2TLSEndToEndForwardingProbeAndZeroPlaintextLeakage(t *testing.T) {
	// 1. Start plain HTTP/WS hushgate-server (allowlist permits 127.0.0.1/32 only so ACL denial is also verifiable).
	al, err := tunnel.ParseCIDRAllowlist("127.0.0.1/32")
	if err != nil {
		t.Fatalf("ParseCIDRAllowlist: %v", err)
	}
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{
		Path:      "/ws",
		Allowlist: al,
	})

	// 2. Start TCP and UDP targets BEFORE wiring the inspector so their exact host:port
	// strings are added to the forbidden plaintext leak list.
	tcpTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer func() { _ = tcpTargetLn.Close() }()
	tcpTargetAddr := tcpTargetLn.Addr().String()

	// TCP echo target supports both streaming echo and half-close.
	go func() {
		for {
			c, err := tcpTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Dedicated half-close target: reads until client CloseWrite EOF, then sends marker + payload.
	hcTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen half-close target: %v", err)
	}
	defer func() { _ = hcTargetLn.Close() }()
	hcTargetAddr := hcTargetLn.Addr().String()

	go func() {
		for {
			c, err := hcTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				req, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("HALFCLOSE-REPLY-MARKER:"), req...))
			}(c)
		}
	}()

	// Multi-peer UDP target recording distinct source ports to verify NAT isolation.
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp target: %v", err)
	}
	defer func() { _ = udpTarget.Close() }()
	_ = udpTarget.SetReadBuffer(4 * 1024 * 1024)
	_ = udpTarget.SetWriteBuffer(4 * 1024 * 1024)
	udpTargetAddr := udpTarget.LocalAddr().String()

	var udpPortsMu sync.Mutex
	udpObservedPorts := map[int]struct{}{}
	go func() {
		buf := make([]byte, 16384)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			udpPortsMu.Lock()
			udpObservedPorts[addr.Port] = struct{}{}
			udpPortsMu.Unlock()
			reply := append([]byte(fmt.Sprintf("UDP-ECHO-MARKER:%d|", addr.Port)), buf[:n]...)
			_, _ = udpTarget.WriteToUDP(reply, addr)
		}
	}()

	const (
		tcpSecretMarker = "HUSHGATE-V2-TLS-SECRET-TCP-MARKER-9876543210"
		hcSecretMarker  = "HUSHGATE-V2-TLS-HALFCLOSE-MARKER-ABCDEF"
		udpSecretMarker = "HUSHGATE-V2-TLS-SECRET-UDP-DATAGRAM-0123456789"
	)

	// 3. Start real TLS 1.3 reverse proxy rewriting /proxy-ws -> /ws with full frame tap inspector.
	mat := generateTestTLSMaterial(t)
	inspector := newWSLeakInspector(
		id.Token,
		tcpTargetAddr,
		hcTargetAddr,
		udpTargetAddr,
		tcpSecretMarker,
		hcSecretMarker,
		udpSecretMarker,
		"HALFCLOSE-REPLY-MARKER:",
		"UDP-ECHO-MARKER:",
	)
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, inspector)

	// 4. Build v2 Pairing Code (host-independent) and connect to the TLS reverse proxy with path override.
	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	if !strings.HasPrefix(pairingCode, protocol.PairingCodePrefix) {
		t.Fatalf("unexpected v2 pairing code format: %s", pairingCode)
	}

	sess := connectGatewayFromPairingCode(t, proxy.Addr()+"/proxy-ws", pairingCode, true, tunnel.SessionOptions{
		TLSRootCAs: mat.caPool,
	})

	// 5a. TCP forwarding: echo, 16 MiB SHA-256 payload, 16 concurrent streams, and half-close.
	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTargetAddr, sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Echo check with secret marker.
	{
		c, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial tcp echo: %v", err)
		}
		msg := []byte(tcpSecretMarker + "|small-echo-over-tls13")
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write tcp echo: %v", err)
		}
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		_ = c.Close()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("tcp echo mismatch: got=%q want=%q err=%v", string(got), string(msg), err)
		}
	}

	// Large multi-MB (16 MiB) full-duplex echo with SHA-256 verification.
	{
		const largeSize = 16 * 1024 * 1024
		c, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial tcp 16MB: %v", err)
		}
		defer func() { _ = c.Close() }()

		var sendSum, recvSum string
		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		wg.Add(2)

		go func() {
			defer wg.Done()
			h := sha256.New()
			rng := mathrand.New(mathrand.NewPCG(2026, 1337))
			buf := make([]byte, 64*1024)
			rem := largeSize
			first := true
			for rem > 0 {
				n := min(rem, len(buf))
				v2FillDeterministic(rng, buf[:n])
				if first {
					copy(buf[:len(tcpSecretMarker)], tcpSecretMarker)
					first = false
				}
				h.Write(buf[:n])
				if _, err := c.Write(buf[:n]); err != nil {
					errCh <- fmt.Errorf("16MB write: %w", err)
					return
				}
				rem -= n
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				errCh <- fmt.Errorf("16MB CloseWrite: %w", err)
				return
			}
			sendSum = hex.EncodeToString(h.Sum(nil))
		}()

		go func() {
			defer wg.Done()
			h := sha256.New()
			n, err := io.Copy(h, c)
			if err != nil {
				errCh <- fmt.Errorf("16MB read: %w", err)
				return
			}
			if n != largeSize {
				errCh <- fmt.Errorf("16MB short read: got %d want %d", n, largeSize)
				return
			}
			recvSum = hex.EncodeToString(h.Sum(nil))
		}()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
		if sendSum != recvSum {
			t.Fatalf("16 MiB TLS TCP SHA-256 mismatch: send=%s recv=%s", sendSum, recvSum)
		}
	}

	// Concurrent streams (16 parallel Yamux streams over single TLS 1.3 + Noise tunnel).
	{
		const streams = 16
		var wg sync.WaitGroup
		errCh := make(chan error, streams)
		for i := 0; i < streams; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				rng := mathrand.New(mathrand.NewPCG(uint64(idx+10), 999))
				payload := make([]byte, 64*1024+idx*4096)
				v2FillDeterministic(rng, payload)
				copy(payload, []byte(fmt.Sprintf("%s-stream-%d|", tcpSecretMarker, idx)))
				wantHash := sha256.Sum256(payload)

				c, err := net.DialTimeout("tcp", tcpLn.Addr(), 5*time.Second)
				if err != nil {
					errCh <- fmt.Errorf("concurrent stream %d dial: %w", idx, err)
					return
				}
				defer func() { _ = c.Close() }()

				if _, err := c.Write(payload); err != nil {
					errCh <- fmt.Errorf("concurrent stream %d write: %w", idx, err)
					return
				}
				if err := c.(*net.TCPConn).CloseWrite(); err != nil {
					errCh <- fmt.Errorf("concurrent stream %d CloseWrite: %w", idx, err)
					return
				}
				got, err := io.ReadAll(c)
				if err != nil {
					errCh <- fmt.Errorf("concurrent stream %d read: %w", idx, err)
					return
				}
				if sha256.Sum256(got) != wantHash {
					errCh <- fmt.Errorf("concurrent stream %d SHA-256 mismatch (got %dB want %dB)", idx, len(got), len(payload))
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	}

	// Half-close verification through dedicated half-close target.
	{
		hcLn, err := tunnel.StartTCPListener("127.0.0.1:0", hcTargetAddr, sess)
		if err != nil {
			t.Fatalf("StartTCPListener half-close: %v", err)
		}
		defer func() { _ = hcLn.Close() }()

		c, err := net.DialTimeout("tcp", hcLn.Addr(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial half-close: %v", err)
		}
		payload := bytes.Repeat([]byte(hcSecretMarker+"|"), 1024)
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("write half-close: %v", err)
		}
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatalf("CloseWrite half-close: %v", err)
		}
		resp, err := io.ReadAll(c)
		_ = c.Close()
		want := append([]byte("HALFCLOSE-REPLY-MARKER:"), payload...)
		if err != nil || !bytes.Equal(resp, want) {
			t.Fatalf("half-close mismatch: got %dB want %dB err=%v", len(resp), len(want), err)
		}
	}

	// 5b. UDP forwarding: bidirectional datagrams + 8 concurrent peers verifying NAT isolation.
	{
		udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", udpTargetAddr, sess, tunnel.UDPOptions{
			MaxSessions: 32,
			IdleTimeout: 10 * time.Second,
			SweepPeriod: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("StartUDPListener: %v", err)
		}
		defer func() { _ = udpLn.Close() }()

		const numPeers = 8
		var wg sync.WaitGroup
		errCh := make(chan error, numPeers)
		for i := 0; i < numPeers; i++ {
			wg.Add(1)
			go func(peer int) {
				defer wg.Done()
				c, err := net.Dial("udp", udpLn.Addr())
				if err != nil {
					errCh <- fmt.Errorf("udp peer %d dial: %w", peer, err)
					return
				}
				defer func() { _ = c.Close() }()

				buf := make([]byte, 8192)
				for m := 0; m < 4; m++ {
					msg := fmt.Sprintf("%s|peer=%d|seq=%d|%s", udpSecretMarker, peer, m, strings.Repeat("Z", 1024))
					if _, err := c.Write([]byte(msg)); err != nil {
						errCh <- fmt.Errorf("udp peer %d write: %w", peer, err)
						return
					}
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					n, err := c.Read(buf)
					if err != nil {
						errCh <- fmt.Errorf("udp peer %d read: %w", peer, err)
						return
					}
					got := string(buf[:n])
					if !strings.HasPrefix(got, "UDP-ECHO-MARKER:") || !strings.HasSuffix(got, "|"+msg) {
						errCh <- fmt.Errorf("udp peer %d echo corruption (len=%d)", peer, n)
						return
					}
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		udpPortsMu.Lock()
		uniquePorts := len(udpObservedPorts)
		udpPortsMu.Unlock()
		if uniquePorts != numPeers {
			t.Fatalf("expected %d distinct outbound UDP NAT ports, observed %d", numPeers, uniquePorts)
		}
	}

	// 5c. Target Probe (TCP live, TCP dead, TCP ACL-denied, UDP live, UDP ACL-denied).
	{
		if rtt, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, tcpTargetAddr); err != nil || rtt < 1 {
			t.Fatalf("live TCP ProbeTarget failed: rtt=%d err=%v", rtt, err)
		}
		deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
		deadAddr := deadLn.Addr().String()
		_ = deadLn.Close()
		if _, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, deadAddr); err == nil {
			t.Fatalf("expected dead TCP ProbeTarget to fail")
		}
		if _, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, "10.255.255.1:80"); err == nil || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("expected ACL denial on TCP probe outside 127.0.0.1/32, got %v", err)
		}
		if rtt, err := sess.ProbeTarget(context.Background(), model.ProtoUDP, udpTargetAddr); err != nil || rtt < 1 {
			t.Fatalf("live UDP ProbeTarget failed: rtt=%d err=%v", rtt, err)
		}
		if _, err := sess.ProbeTarget(context.Background(), model.ProtoUDP, "10.255.255.1:53"); err == nil || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("expected ACL denial on UDP probe outside 127.0.0.1/32, got %v", err)
		}
	}

	// 5e. Assert ZERO plaintext leakage at the TLS-terminating reverse proxy!
	inspector.mu.Lock()
	leaks := append([]string(nil), inspector.leaksFound...)
	auths := append([]string(nil), inspector.authHeadersSeen...)
	parseErrs := append([]string(nil), inspector.parseErrors...)
	tlsVers := append([]uint16(nil), inspector.tlsVersionsSeen...)
	inspector.mu.Unlock()

	if len(tlsVers) == 0 {
		t.Fatalf("inspector recorded 0 TLS requests; proxy was bypassed")
	}
	for _, v := range tlsVers {
		if v != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3 (0x%04x), negotiated 0x%04x", tls.VersionTLS13, v)
		}
	}
	if len(auths) > 0 {
		t.Fatalf("Authorization header leaked to reverse proxy: %v", auths)
	}
	if len(parseErrs) > 0 {
		t.Fatalf("WebSocket frame parser encountered errors: %v", parseErrs)
	}
	if len(leaks) > 0 {
		t.Fatalf("PLAINTEXT LEAKAGE AT REVERSE PROXY: %v", leaks)
	}

	c2sFrames := inspector.c2sFrames.Load()
	s2cFrames := inspector.s2cFrames.Load()
	c2sBytes := inspector.c2sPayloadBytes.Load()
	s2cBytes := inspector.s2cPayloadBytes.Load()
	if c2sFrames == 0 || s2cFrames == 0 || c2sBytes < 16*1024*1024 || s2cBytes < 16*1024*1024 {
		t.Fatalf("inspector captured insufficient traffic (c2s=%d frames/%dB, s2c=%d frames/%dB)",
			c2sFrames, c2sBytes, s2cFrames, s2cBytes)
	}
	t.Logf("TLS 1.3 proxy tap verified ZERO plaintext leakage across c2s=%d frames (%.2f MiB unmasked) and s2c=%d frames (%.2f MiB)",
		c2sFrames, float64(c2sBytes)/(1024*1024), s2cFrames, float64(s2cBytes)/(1024*1024))
}

func TestV2TLSUntrustedCARejection(t *testing.T) {
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})
	mat := generateTestTLSMaterial(t)
	wrongMat := generateTestTLSMaterial(t)
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, nil)

	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/proxy-ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	info, err := protocol.ParsePairingCode(pairingCode)
	if err != nil {
		t.Fatalf("ParsePairingCode: %v", err)
	}

	cases := []struct {
		name  string
		roots *x509.CertPool
	}{
		{name: "system roots without test CA", roots: nil},
		{name: "mismatched custom CA", roots: wrongMat.caPool},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errCh := make(chan string, 4)
			gw := model.GatewayConfig{
				ID:        "gw-untrusted",
				Name:      "Untrusted TLS",
				TLS:       true,
				Endpoint:  proxy.Addr(),
				Path:      info.Path,
				PublicKey: info.PublicKey,
				Token:     info.Token,
			}
			sess, err := tunnel.NewGatewaySession(gw, tunnel.SessionOptions{
				TLSRootCAs:       tc.roots,
				HandshakeTimeout: 2 * time.Second,
				MinBackoff:       200 * time.Millisecond,
				MaxBackoff:       500 * time.Millisecond,
				ReconnectGrace:   500 * time.Millisecond,
				OnStateChange: func(st model.GatewayStatus) {
					if st.State == model.GatewayUnreachable && st.LastError != "" {
						select {
						case errCh <- st.LastError:
						default:
						}
					}
				},
			})
			if err != nil {
				t.Fatalf("NewGatewaySession: %v", err)
			}
			sess.Start()
			defer sess.Close()

			select {
			case gotErr := <-errCh:
				lower := strings.ToLower(gotErr)
				if !strings.Contains(lower, "x509:") && !strings.Contains(lower, "certificate") && !strings.Contains(lower, "unknown authority") {
					t.Fatalf("expected x509 certificate verification error, got: %s", gotErr)
				}
				t.Logf("Untrusted CA rejected as expected: %s", gotErr)
			case <-time.After(4 * time.Second):
				t.Fatalf("timed out waiting for untrusted CA error; status=%+v", sess.Status())
			}

			if st := sess.Status(); st.State == model.GatewayConnected {
				t.Fatalf("client must NOT connect with untrusted CA")
			}
		})
	}
}

func TestV2TLSSkipVerifySelfSignedCert(t *testing.T) {
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})
	mat := generateTestTLSMaterial(t)
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, nil)

	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer func() { _ = tcpTarget.Close() }()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// With TLS: true, TLSInsecure: true, and NO custom RootCAs, client connects cleanly to self-signed proxy.
	sess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID:          "gw-selfsigned",
		Name:        "Self-Signed TLS",
		TLS:         true,
		TLSInsecure: true,
		Endpoint:    proxy.Addr(),
		Path:        "/proxy-ws",
		PublicKey:   id.PublicKey,
		Token:       id.Token,
	}, tunnel.SessionOptions{
		TLSRootCAs:       nil,
		HandshakeTimeout: 3 * time.Second,
		KeepAlive:        2 * time.Second,
		MinBackoff:       50 * time.Millisecond,
		MaxBackoff:       200 * time.Millisecond,
		ReconnectGrace:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGatewaySession: %v", err)
	}
	sess.Start()
	defer sess.Close()

	if _, err := sess.WaitSession(context.Background(), 5*time.Second); err != nil {
		t.Fatalf("WaitSession with TLSInsecure=true failed: %v", err)
	}
	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTarget.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()
	v2VerifyTCPEcho(t, tcpLn.Addr(), "self-signed-tls-with-noise-auth-ok")

	// Even with TLSInsecure=true, inner Noise PQ authentication must still reject a mismatched token!
	badErrCh := make(chan string, 4)
	badSess, err := tunnel.NewGatewaySession(model.GatewayConfig{
		ID:          "gw-selfsigned-bad-tok",
		Name:        "Self-Signed Bad Token",
		TLS:         true,
		TLSInsecure: true,
		Endpoint:    proxy.Addr(),
		Path:        "/proxy-ws",
		PublicKey:   id.PublicKey,
		Token:       "hgt_wrong_token_must_fail_noise_auth",
	}, tunnel.SessionOptions{
		TLSRootCAs:       nil,
		HandshakeTimeout: 2 * time.Second,
		MinBackoff:       200 * time.Millisecond,
		MaxBackoff:       500 * time.Millisecond,
		ReconnectGrace:   500 * time.Millisecond,
		OnStateChange: func(st model.GatewayStatus) {
			if st.State == model.GatewayUnreachable && st.LastError != "" {
				select {
				case badErrCh <- st.LastError:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("NewGatewaySession(bad): %v", err)
	}
	badSess.Start()
	defer badSess.Close()

	select {
	case gotErr := <-badErrCh:
		t.Logf("TLSInsecure with bad token rejected by Noise layer as expected: %s", gotErr)
	case <-time.After(4 * time.Second):
		t.Fatalf("expected bad token to fail Noise auth even when TLSInsecure=true")
	}
	if badSess.Status().State == model.GatewayConnected {
		t.Fatalf("bad token must NOT connect even with TLSInsecure=true")
	}
}

func TestV2TLSReverseProxyRestartReconnectRecovery(t *testing.T) {
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})
	mat := generateTestTLSMaterial(t)
	proxy1 := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, nil)
	proxyAddr := proxy1.Addr()

	// TCP + UDP echo backends.
	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer func() { _ = tcpTarget.Close() }()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp target: %v", err)
	}
	defer func() { _ = udpTarget.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], a)
		}
	}()

	var connectedCount atomic.Int32
	connectedCh := make(chan int32, 8)
	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/proxy-ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	sess := connectGatewayFromPairingCode(t, proxyAddr, pairingCode, true, tunnel.SessionOptions{
		TLSRootCAs:     mat.caPool,
		KeepAlive:      1 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		MaxBackoff:     200 * time.Millisecond,
		ReconnectGrace: 5 * time.Second,
		OnStateChange: func(st model.GatewayStatus) {
			if st.State == model.GatewayConnected {
				c := connectedCount.Add(1)
				select {
				case connectedCh <- c:
				default:
				}
			}
		},
	})

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTarget.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	udpLn, err := tunnel.StartUDPListener("127.0.0.1:0", udpTarget.LocalAddr().String(), sess, tunnel.UDPOptions{})
	if err != nil {
		t.Fatalf("StartUDPListener: %v", err)
	}
	defer func() { _ = udpLn.Close() }()

	// Verify pre-restart TCP & UDP.
	v2VerifyTCPEcho(t, tcpLn.Addr(), "before-proxy-restart-tcp")
	uc, err := net.Dial("udp", udpLn.Addr())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = uc.Close() }()
	v2VerifyUDPEcho(t, uc, "before-proxy-restart-udp", 2*time.Second)

	// Drain initial connected notification.
	for len(connectedCh) > 0 {
		<-connectedCh
	}

	// Abruptly kill proxy1 (drops active TLS+WS connection!), wait briefly, then start proxy2 on SAME addr.
	proxy1.Stop()
	time.Sleep(150 * time.Millisecond)

	proxy2 := startTLSReverseProxy(t, proxyAddr, backendAddr, "/proxy-ws", "/ws", mat, nil)
	defer proxy2.Stop()

	// Wait for GatewaySession to automatically reconnect through proxy2.
	select {
	case count := <-connectedCh:
		if count < 2 {
			// Wait for the second connection if first was still in flight.
			select {
			case <-connectedCh:
			case <-time.After(5 * time.Second):
				t.Fatalf("did not observe reconnect count >= 2")
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("gateway did not reconnect after TLS reverse proxy restart; status=%+v", sess.Status())
	}

	// Verify BOTH TCP and UDP recover seamlessly on the SAME local listeners.
	v2VerifyTCPEcho(t, tcpLn.Addr(), "after-proxy-restart-tcp")

	var udpRecovered bool
	for attempt := 0; attempt < 10; attempt++ {
		if v2TryUDPEcho(uc, "after-proxy-restart-udp", 500*time.Millisecond) {
			udpRecovered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !udpRecovered {
		t.Fatalf("UDP forwarding did not recover after TLS reverse proxy restart")
	}
}

func TestV2HTTPStealthDirectAndBehindTLSProxy(t *testing.T) {
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})
	mat := generateTestTLSMaterial(t)
	// Also verify matching-path reverse proxy mode (/ws -> /ws).
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "", "", mat, nil)

	endpoints := []struct {
		name   string
		scheme string
		addr   string
		client *http.Client
	}{
		{
			name:   "direct-http",
			scheme: "http",
			addr:   backendAddr,
			client: &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		},
		{
			name:   "tls-proxy",
			scheme: "https",
			addr:   proxy.Addr(),
			client: &http.Client{
				Timeout: 2 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: mat.caPool},
				},
			},
		},
	}

	probes := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{name: "plain GET /ws", path: "/ws"},
		{name: "wrong path", path: "/wrong-path", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade",
			"Sec-WebSocket-Protocol": protocol.Subprotocol,
			"Sec-WebSocket-Version":  "13",
			"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
		}},
		{name: "missing Sec-WebSocket-Protocol", path: "/ws", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade",
			"Sec-WebSocket-Version": "13",
			"Sec-WebSocket-Key":     "dGhlIHNhbXBsZSBub25jZQ==",
		}},
		{name: "wrong Sec-WebSocket-Protocol v1", path: "/ws", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade",
			"Sec-WebSocket-Protocol": "hushgate.v1",
			"Sec-WebSocket-Version":  "13",
			"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
		}},
		{name: "missing Sec-WebSocket-Key", path: "/ws", headers: map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade",
			"Sec-WebSocket-Protocol": protocol.Subprotocol,
			"Sec-WebSocket-Version":  "13",
		}},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			for _, pr := range probes {
				req, _ := http.NewRequest(http.MethodGet, ep.scheme+"://"+ep.addr+pr.path, nil)
				for k, v := range pr.headers {
					req.Header.Set(k, v)
				}
				resp, err := ep.client.Do(req)
				if err != nil {
					t.Fatalf("%s (%s): request failed: %v", ep.name, pr.name, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("%s (%s): expected 404 Not Found, got %d", ep.name, pr.name, resp.StatusCode)
				}
				if resp.Header.Get("Upgrade") != "" || resp.Header.Get("Sec-WebSocket-Version") != "" || resp.Header.Get("Sec-WebSocket-Accept") != "" {
					t.Fatalf("%s (%s): leaked WS response headers on 404: %v", ep.name, pr.name, resp.Header)
				}
			}
		})
	}

	// Confirm matching-path TLS reverse proxy (/ws -> /ws) still connects and forwards normally.
	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	sess := connectGatewayFromPairingCode(t, proxy.Addr(), pairingCode, true, tunnel.SessionOptions{TLSRootCAs: mat.caPool})
	targetLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = targetLn.Close() }()
	if rtt, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, targetLn.Addr().String()); err != nil || rtt < 1 {
		t.Fatalf("matching-path TLS proxy probe failed: rtt=%d err=%v", rtt, err)
	}
}

func TestV2DirectPlainWSIgnoresHTTPProxy(t *testing.T) {
	// Set a bogus HTTP_PROXY to prove direct TLS: false (ws://) sets Proxy: nil and never gets hijacked.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")

	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})

	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer func() { _ = tcpTarget.Close() }()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	sess := connectGatewayFromPairingCode(t, backendAddr, pairingCode, false, tunnel.SessionOptions{})
	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", tcpTarget.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	v2VerifyTCPEcho(t, tcpLn.Addr(), "direct-ws-plaintext-outer-noise-inner-ok")
	if rtt, err := sess.ProbeTarget(context.Background(), model.ProtoTCP, tcpTarget.Addr().String()); err != nil || rtt < 1 {
		t.Fatalf("direct ws ProbeTarget failed: rtt=%d err=%v", rtt, err)
	}
}

func TestV2NoiseMaxFramesTriggersCleanReconnectRekey(t *testing.T) {
	var srvLogs bytes.Buffer
	var srvLogMu sync.Mutex
	srvLogger := log.New(&v2LockedWriter{mu: &srvLogMu, w: &srvLogs}, "", 0)

	// Cap Noise frames at 32 so pushing ~2 MiB (>64 frames) reliably triggers ErrFrameLimitExceeded.
	const lowMaxFrames uint64 = 32
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{
		Path:           "/ws",
		MaxNoiseFrames: lowMaxFrames,
		Logger:         srvLogger,
	})
	mat := generateTestTLSMaterial(t)
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, nil)

	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sink: %v", err)
	}
	defer func() { _ = sinkLn.Close() }()
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var connectedCount atomic.Int32
	reconnectedCh := make(chan int32, 8)
	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/proxy-ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	sess := connectGatewayFromPairingCode(t, proxy.Addr(), pairingCode, true, tunnel.SessionOptions{
		TLSRootCAs:     mat.caPool,
		MaxNoiseFrames: lowMaxFrames,
		KeepAlive:      1 * time.Second,
		MinBackoff:     50 * time.Millisecond,
		MaxBackoff:     200 * time.Millisecond,
		ReconnectGrace: 4 * time.Second,
		OnStateChange: func(st model.GatewayStatus) {
			if st.State == model.GatewayConnected {
				n := connectedCount.Add(1)
				select {
				case reconnectedCh <- n:
				default:
				}
			}
		},
	})

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", sinkLn.Addr().String(), sess)
	if err != nil {
		t.Fatalf("StartTCPListener: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	// Push 2 MiB (> 64 Noise 32 KiB frames > lowMaxFrames=32) to force frame limit teardown.
	c, err := net.DialTimeout("tcp", tcpLn.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	chunk := bytes.Repeat([]byte("R"), 64*1024)
	var hitErr bool
	go func() {
		_, _ = io.Copy(io.Discard, c)
	}()
	for i := 0; i < 64; i++ {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(chunk); err != nil {
			hitErr = true
			break
		}
	}
	_ = c.Close()

	// Wait for automatic reconnect/rekey (session#2 on server).
	deadline := time.Now().Add(6 * time.Second)
	rekeyed := false
	for time.Now().Before(deadline) {
		srvLogMu.Lock()
		hasSession2 := strings.Contains(srvLogs.String(), "session#2 connected")
		srvLogMu.Unlock()
		if connectedCount.Load() >= 2 && hasSession2 && sess.Status().State == model.GatewayConnected {
			rekeyed = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !rekeyed {
		srvLogMu.Lock()
		logDump := srvLogs.String()
		srvLogMu.Unlock()
		t.Fatalf("MaxFrames=%d did not trigger clean reconnect/rekey (hitWriteErr=%v connectedCount=%d status=%+v logs=%q)",
			lowMaxFrames, hitErr, connectedCount.Load(), sess.Status(), logDump)
	}

	// Verify fresh forwarding works cleanly on the newly rekeyed Noise session!
	v2VerifyTCPEcho(t, tcpLn.Addr(), "post-maxframes-rekey-verified")
	t.Logf("Verified MaxFrames=%d triggered automatic Noise reconnect/rekey (connectedCount=%d)", lowMaxFrames, connectedCount.Load())
}

func TestV2LegacyV1ConfigUpgradeEndToEnd(t *testing.T) {
	// 1. Start a live v2 hushgate-server + TCP echo target.
	_, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{Path: "/ws"})

	echoTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	defer func() { _ = echoTarget.Close() }()
	go func() {
		for {
			c, err := echoTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Reserve a free local port for the preserved legacy rule.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	localPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	// 2. Write a real encrypted legacy v1 config.hg on disk (with "fingerprint", without "public_key"/"tls").
	dir := t.TempDir()
	st := store.New(dir)
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	if err := os.WriteFile(st.KeyPath(), []byte(base64.RawStdEncoding.EncodeToString(masterKey)), 0o600); err != nil {
		t.Fatalf("write .master.key: %v", err)
	}

	legacyJSON := fmt.Sprintf(`{
		"version": 1,
		"gateways": [{
			"id": "gw-legacy-1",
			"name": "Old Jump",
			"endpoint": "127.0.0.1:18443",
			"path": "/ws",
			"fingerprint": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"token": "hgt_old_v1_token"
		}],
		"groups": [{
			"id": "grp-legacy-1",
			"name": "Preserved Group",
			"gateway_id": "gw-legacy-1",
			"enabled": true,
			"rules": [{
				"id": "rule-legacy-1",
				"name": "Preserved TCP Rule",
				"proto": "tcp",
				"local_host": "127.0.0.1",
				"local_port": %d,
				"remote_addr": %q,
				"enabled": true
			}]
		}],
		"settings": {
			"language": "en",
			"allow_lan": false,
			"keepalive_sec": 2,
			"probe_interval_sec": 30
		}
	}`, localPort, echoTarget.Addr().String())

	ct := v2EncryptStoreConfig(t, masterKey, []byte(legacyJSON))
	if err := os.WriteFile(st.Path(), ct, 0o600); err != nil {
		t.Fatalf("write legacy config.hg: %v", err)
	}

	// 3. Load legacy config via store.Store -> non-destructive load, no .bak, IsLegacyV1() == true.
	loaded, err := st.Load()
	if err != nil {
		t.Fatalf("Store.Load legacy v1 config: %v", err)
	}
	if _, err := os.Stat(st.Path() + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy v1 load unexpectedly created .bak file")
	}
	if len(loaded.Gateways) != 1 || !loaded.Gateways[0].IsLegacyV1() {
		t.Fatalf("expected legacy v1 gateway, got %+v", loaded.Gateways)
	}
	if len(loaded.Groups) != 1 || len(loaded.Groups[0].Rules) != 1 {
		t.Fatalf("expected preserved group+rule, got %+v", loaded.Groups)
	}

	// 4. Start Engine with loaded v1 config: gateway reports ErrLegacyV1Gateway, no crash.
	eng := tunnel.NewEngine(loaded, st)
	eng.Start()
	defer eng.Stop()

	snap := eng.Snapshot()
	gwSt := snap.Gateways["gw-legacy-1"]
	if gwSt.State != model.GatewayUnreachable || !strings.Contains(gwSt.LastError, "legacy v1") {
		t.Fatalf("expected legacy v1 unreachable status, got %+v", gwSt)
	}
	if snap.Rules["rule-legacy-1"].Listening {
		t.Fatalf("legacy rule should not be listening before upgrade")
	}

	// 5. Re-pair legacy gateway in-place with v2 pairing code -> Engine auto-connects & activates preserved rule!
	v2Code := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	if _, err := eng.UpdateGatewayFromPairing("gw-legacy-1", "Upgraded v2 Jump", backendAddr, v2Code, false, false); err != nil {
		t.Fatalf("UpdateGatewayFromPairing: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := eng.Snapshot()
		if s.Gateways["gw-legacy-1"].State == model.GatewayConnected && s.Rules["rule-legacy-1"].Listening {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	after := eng.Snapshot()
	if after.Gateways["gw-legacy-1"].State != model.GatewayConnected || !after.Rules["rule-legacy-1"].Listening {
		t.Fatalf("upgraded gateway did not activate preserved rule: gw=%+v rule=%+v",
			after.Gateways["gw-legacy-1"], after.Rules["rule-legacy-1"])
	}

	// Forward live TCP data through the preserved rule's local port!
	v2VerifyTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPort), "legacy-v1-upgraded-to-v2-end-to-end")

	// 6. Reload config from disk with a fresh Store to confirm v2 persistence.
	reloaded, err := store.New(dir).Load()
	if err != nil {
		t.Fatalf("reload upgraded config: %v", err)
	}
	if len(reloaded.Gateways) != 1 || reloaded.Gateways[0].IsLegacyV1() || reloaded.Gateways[0].PublicKey != id.PublicKey {
		t.Fatalf("reloaded gateway mismatch: %+v", reloaded.Gateways)
	}
	if len(reloaded.Groups) != 1 || len(reloaded.Groups[0].Rules) != 1 || reloaded.Groups[0].Rules[0].LocalPort != localPort {
		t.Fatalf("reloaded groups/rules mismatch: %+v", reloaded.Groups)
	}
}

// ============================================================================
// FOCUS 2: High-Throughput 1 TiB End-to-End Forwarding Stress Test (TLS: true)
// ============================================================================

const (
	stressBlockSize = 64 * 1024 // 64 KiB (exact divisor of 1 TiB and multiple of Noise 32 KiB frames)
	stressBlockMag  = uint32(0x48475632)
	stressHdrSize   = 24
	stressTrlSize   = 16
	stressDownBit   = uint32(0x80000000)
	oneTiB          = int64(1) << 40  // 1,099,511,627,776 bytes = 1024 GiB
	smoke256MiB     = int64(256) << 20 // 268,435,456 bytes (fast default smoke test)
)

var (
	stressPatternOnce sync.Once
	stressPattern     [stressBlockSize]byte
)

func initStressPattern() {
	stressPatternOnce.Do(func() {
		rng := mathrand.New(mathrand.NewPCG(0x4855534847415445, 0x3230323631544942))
		v2FillDeterministic(rng, stressPattern[:])
		// Ensure non-zero pattern bytes everywhere so zero-fill bugs are caught immediately.
		for i := range stressPattern {
			if stressPattern[i] == 0 {
				stressPattern[i] = byte((i % 251) + 1)
			}
		}
	})
}

func stampStressBlock(buf []byte, streamID uint32, seq uint64) {
	mix := seq ^ (uint64(streamID) << 32) ^ 0xA55A5AA5F00F0FF0
	binary.BigEndian.PutUint32(buf[0:4], stressBlockMag)
	binary.BigEndian.PutUint32(buf[4:8], streamID)
	binary.BigEndian.PutUint64(buf[8:16], seq)
	binary.BigEndian.PutUint64(buf[16:24], mix)

	binary.BigEndian.PutUint64(buf[stressBlockSize-16:stressBlockSize-8], ^seq)
	binary.BigEndian.PutUint64(buf[stressBlockSize-8:stressBlockSize], uint64(streamID)*0x9E3779B97F4A7C15^seq)
}

func verifyStressBlock(buf []byte, wantStreamID uint32, wantSeq uint64) error {
	if gotMag := binary.BigEndian.Uint32(buf[0:4]); gotMag != stressBlockMag {
		return fmt.Errorf("stream=%d seq=%d bad magic 0x%08x", wantStreamID, wantSeq, gotMag)
	}
	if gotStream := binary.BigEndian.Uint32(buf[4:8]); gotStream != wantStreamID {
		return fmt.Errorf("stream=%d seq=%d cross-stream corruption: got stream=%d", wantStreamID, wantSeq, gotStream)
	}
	if gotSeq := binary.BigEndian.Uint64(buf[8:16]); gotSeq != wantSeq {
		return fmt.Errorf("stream=%d seq=%d sequence mismatch: got seq=%d", wantStreamID, wantSeq, gotSeq)
	}
	wantMix := wantSeq ^ (uint64(wantStreamID) << 32) ^ 0xA55A5AA5F00F0FF0
	if gotMix := binary.BigEndian.Uint64(buf[16:24]); gotMix != wantMix {
		return fmt.Errorf("stream=%d seq=%d header mix mismatch", wantStreamID, wantSeq)
	}
	if gotInv := binary.BigEndian.Uint64(buf[stressBlockSize-16 : stressBlockSize-8]); gotInv != ^wantSeq {
		return fmt.Errorf("stream=%d seq=%d trailer inverse seq mismatch", wantStreamID, wantSeq)
	}
	wantHash := uint64(wantStreamID)*0x9E3779B97F4A7C15 ^ wantSeq
	if gotHash := binary.BigEndian.Uint64(buf[stressBlockSize-8 : stressBlockSize]); gotHash != wantHash {
		return fmt.Errorf("stream=%d seq=%d trailer hash mismatch", wantStreamID, wantSeq)
	}
	if !bytes.Equal(buf[stressHdrSize:stressBlockSize-stressTrlSize], stressPattern[stressHdrSize:stressBlockSize-stressTrlSize]) {
		return fmt.Errorf("stream=%d seq=%d payload body byte corruption", wantStreamID, wantSeq)
	}
	return nil
}

// stressTargetServer accepts forwarded TCP connections from hushgate-server and executes
// full-duplex zero-allocation streaming: it verifies every byte of all uploaded 64 KiB
// blocks while simultaneously streaming deterministic 64 KiB download blocks back to the
// client for client-side byte-exact verification.
type stressTargetServer struct {
	ln               *net.TCPListener
	upVerified       *atomic.Int64
	completedStreams atomic.Int64
	completedCh      chan struct{}
	errCh            chan error
	wg               sync.WaitGroup
}

func startStressTargetServer(t *testing.T, upVerified *atomic.Int64) *stressTargetServer {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve target addr: %v", err)
	}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		t.Fatalf("listen target tcp: %v", err)
	}
	s := &stressTargetServer{
		ln:          ln,
		upVerified:  upVerified,
		completedCh: make(chan struct{}, 64),
		errCh:       make(chan error, 64),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *stressTargetServer) resetCompleted() {
	s.completedStreams.Store(0)
	for len(s.completedCh) > 0 {
		<-s.completedCh
	}
}

func (s *stressTargetServer) waitCompleted(want int64, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for s.completedStreams.Load() < want {
		select {
		case err := <-s.errCh:
			return err
		case <-s.completedCh:
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for %d/%d target streams to complete", s.completedStreams.Load(), want)
		}
	}
	return nil
}

func (s *stressTargetServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *stressTargetServer) Close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *stressTargetServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.AcceptTCP()
		if err != nil {
			return
		}
		_ = c.SetNoDelay(true)
		_ = c.SetReadBuffer(4 * 1024 * 1024)
		_ = c.SetWriteBuffer(4 * 1024 * 1024)
		s.wg.Add(1)
		go s.handleConn(c)
	}
}

func (s *stressTargetServer) handleConn(c *net.TCPConn) {
	defer s.wg.Done()
	defer func() { _ = c.Close() }()
	defer func() {
		s.completedStreams.Add(1)
		select {
		case s.completedCh <- struct{}{}:
		default:
		}
	}()

	// Stream control header: [4B streamID][8B upBlocks][8B downBlocks]
	// (upBlocks == 0 && downBlocks == 0 enters probe mode until client CloseWrite EOF).
	var hdr [20]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		s.recordErr(fmt.Errorf("target read stream header: %w", err))
		return
	}
	streamID := binary.BigEndian.Uint32(hdr[0:4])
	upBlocks := binary.BigEndian.Uint64(hdr[4:12])
	downBlocks := binary.BigEndian.Uint64(hdr[12:20])
	probeMode := upBlocks == 0 && downBlocks == 0

	var stopDown atomic.Bool
	var connWG sync.WaitGroup

	// Concurrent download writer (server -> client).
	if downBlocks > 0 || probeMode {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			downID := streamID | stressDownBit
			buf := make([]byte, stressBlockSize)
			copy(buf, stressPattern[:])
			if probeMode {
				for seq := uint64(0); !stopDown.Load(); seq++ {
					stampStressBlock(buf, downID, seq)
					if err := v2WriteAll(c, buf); err != nil {
						s.recordErr(fmt.Errorf("probe target stream=%d seq=%d write: %w", streamID, seq, err))
						return
					}
				}
			} else {
				for seq := uint64(0); seq < downBlocks; seq++ {
					stampStressBlock(buf, downID, seq)
					if err := v2WriteAll(c, buf); err != nil {
						s.recordErr(fmt.Errorf("target stream=%d seq=%d/%d write: %w", streamID, seq, downBlocks, err))
						return
					}
				}
			}
			if err := c.CloseWrite(); err != nil {
				s.recordErr(fmt.Errorf("target stream=%d CloseWrite: %w", streamID, err))
			}
		}()
	}

	// Upload reader + byte-exact verifier (client -> server).
	buf := make([]byte, stressBlockSize)
	if probeMode {
		for seq := uint64(0); ; seq++ {
			_, err := io.ReadFull(c, buf)
			if errors.Is(err, io.EOF) {
				stopDown.Store(true)
				break
			}
			if err != nil {
				stopDown.Store(true)
				s.recordErr(fmt.Errorf("probe target stream=%d seq=%d read: %w", streamID, seq, err))
				break
			}
			if err := verifyStressBlock(buf, streamID, seq); err != nil {
				stopDown.Store(true)
				s.recordErr(err)
				break
			}
			s.upVerified.Add(stressBlockSize)
		}
		connWG.Wait()
		return
	}

	for seq := uint64(0); seq < upBlocks; seq++ {
		if _, err := io.ReadFull(c, buf); err != nil {
			s.recordErr(fmt.Errorf("target stream=%d seq=%d/%d read: %w", streamID, seq, upBlocks, err))
			connWG.Wait()
			return
		}
		if err := verifyStressBlock(buf, streamID, seq); err != nil {
			s.recordErr(err)
			connWG.Wait()
			return
		}
		s.upVerified.Add(stressBlockSize)
	}
	// Assert exact upload byte count (no trailing extra bytes before EOF).
	var extra [1]byte
	if n, err := c.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		s.recordErr(fmt.Errorf("target stream=%d trailing upload data n=%d err=%w", streamID, n, err))
	}
	connWG.Wait()
}

func (s *stressTargetServer) recordErr(err error) {
	select {
	case s.errCh <- err:
	default:
	}
}

func probeStressConcurrency(
	t *testing.T,
	localAddr string,
	target *stressTargetServer,
	upVerified *atomic.Int64,
	downVerified *atomic.Int64,
	candidates []int,
	durationPerCandidate time.Duration,
) int {
	t.Helper()

	bestStreams := candidates[0]
	bestRate := 0.0
	bestMultiStreams := 0
	bestMultiRate := 0.0

	for _, nStreams := range candidates {
		target.resetCompleted()
		startBytes := upVerified.Load() + downVerified.Load()
		stopAt := time.Now().Add(durationPerCandidate)
		startTime := time.Now()

		var wg sync.WaitGroup
		errCh := make(chan error, nStreams*2)
		for i := 0; i < nStreams; i++ {
			wg.Add(1)
			go func(streamID uint32) {
				defer wg.Done()
				c, err := net.DialTimeout("tcp", localAddr, 5*time.Second)
				if err != nil {
					errCh <- err
					return
				}
				tc := c.(*net.TCPConn)
				_ = tc.SetNoDelay(true)
				_ = tc.SetReadBuffer(4 * 1024 * 1024)
				_ = tc.SetWriteBuffer(4 * 1024 * 1024)
				defer func() { _ = tc.Close() }()

				var hdr [20]byte
				binary.BigEndian.PutUint32(hdr[0:4], streamID)
				if err := v2WriteAll(tc, hdr[:]); err != nil {
					errCh <- err
					return
				}

				var dirWG sync.WaitGroup
				dirWG.Add(1)
				go func() {
					defer dirWG.Done()
					downID := streamID | stressDownBit
					rbuf := make([]byte, stressBlockSize)
					for seq := uint64(0); ; seq++ {
						_, err := io.ReadFull(tc, rbuf)
						if errors.Is(err, io.EOF) {
							return
						}
						if err != nil {
							errCh <- fmt.Errorf("probe client stream=%d seq=%d read: %w", streamID, seq, err)
							return
						}
						if err := verifyStressBlock(rbuf, downID, seq); err != nil {
							errCh <- err
							return
						}
						downVerified.Add(stressBlockSize)
					}
				}()

				wbuf := make([]byte, stressBlockSize)
				copy(wbuf, stressPattern[:])
				for seq := uint64(0); time.Now().Before(stopAt); seq++ {
					stampStressBlock(wbuf, streamID, seq)
					if err := v2WriteAll(tc, wbuf); err != nil {
						errCh <- err
						break
					}
				}
				_ = tc.CloseWrite()
				dirWG.Wait()
			}(uint32(1000*nStreams + i + 1))
		}
		wg.Wait()
		if err := target.waitCompleted(int64(nStreams), 10*time.Second); err != nil {
			t.Fatalf("probe (%d streams) target wait: %v", nStreams, err)
		}
		elapsed := time.Since(startTime)
		close(errCh)
		for err := range errCh {
			t.Fatalf("probe (%d streams) client error: %v", nStreams, err)
		}
		select {
		case err := <-target.errCh:
			t.Fatalf("probe (%d streams) target error: %v", nStreams, err)
		default:
		}

		delta := (upVerified.Load() + downVerified.Load()) - startBytes
		rateMiB := float64(delta) / (1024 * 1024) / elapsed.Seconds()
		t.Logf("[1TB probe] streams=%d (full-duplex) | verified=%.2f MiB in %s | throughput=%.2f MiB/s (%.3f GiB/s)",
			nStreams, float64(delta)/(1024*1024), elapsed.Round(time.Millisecond), rateMiB, rateMiB/1024.0)

		if rateMiB > bestRate {
			bestRate = rateMiB
			bestStreams = nStreams
		}
		if nStreams > 1 && rateMiB > bestMultiRate {
			bestMultiRate = rateMiB
			bestMultiStreams = nStreams
		}
	}

	if bestStreams == 1 && bestMultiStreams > 1 && bestMultiRate >= bestRate*0.95 {
		bestStreams = bestMultiStreams
		bestRate = bestMultiRate
	}
	t.Logf("[1TB probe] selected concurrency: %d concurrent full-duplex TCP streams (%.2f MiB/s)", bestStreams, bestRate)
	return bestStreams
}

// TestV2Forward1TB pushes a REAL 1 TiB (1,099,511,627,776 bytes = 1024 GiB: 512 GiB upload
// + 512 GiB simultaneous download, zero double-counting) end-to-end through the full
// HushGate v2 stack with TLS 1.3 enabled:
//   Local TCP Workers <-> TCPListener <-> Yamux <-> noiseConn (AES-256-GCM) <-> WebSocket
//   <-> TLS 1.3 Client <-> Local TLS 1.3 Reverse Proxy <-> plain HTTP hushgate-server
//   <-> noiseConn <-> Yamux <-> Target TCP Server (100% byte-exact verification on BOTH ends).
//
// In normal `go test ./...`, it runs a fast 256 MiB smoke verification (~1s).
// Set HUSHGATE_TEST_1TB=1 to run the full 1 TiB transfer:
//   $env:HUSHGATE_TEST_1TB="1"; go test -v -timeout 90m -run TestV2Forward1TB ./internal/tunnel
func TestV2Forward1TB(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy TLS forwarding test in -short mode")
	}
	initStressPattern()

	full1TB := os.Getenv("HUSHGATE_TEST_1TB") == "1"
	targetBytes := smoke256MiB
	if full1TB {
		targetBytes = oneTiB
	}

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	var baseMS runtime.MemStats
	runtime.ReadMemStats(&baseMS)
	baseGoroutines := runtime.NumGoroutine()

	// 1. Start plain HTTP/WS hushgate-server + TLS 1.3 reverse proxy (no tap overhead).
	var srvLogs bytes.Buffer
	var srvLogMu sync.Mutex
	srv, id, backendAddr := startPlainV2Server(t, tunnel.ServerConfig{
		Path:      "/ws",
		KeepAlive: 5 * time.Second,
		Logger:    log.New(&v2LockedWriter{mu: &srvLogMu, w: &srvLogs}, "", 0),
	})
	mat := generateTestTLSMaterial(t)
	proxy := startTLSReverseProxy(t, "127.0.0.1:0", backendAddr, "/proxy-ws", "/ws", mat, nil)

	var sessConnects atomic.Int32
	var sessDisconnects atomic.Int32
	pairingCode := protocol.FormatPairingCode(protocol.PairingInfo{
		Path:      "/proxy-ws",
		PublicKey: id.PublicKey,
		Token:     id.Token,
	})
	sess := connectGatewayFromPairingCode(t, proxy.Addr(), pairingCode, true, tunnel.SessionOptions{
		TLSRootCAs: mat.caPool,
		KeepAlive:  5 * time.Second,
		OnStateChange: func(st model.GatewayStatus) {
			switch st.State {
			case model.GatewayConnected:
				sessConnects.Add(1)
			case model.GatewayReconnecting, model.GatewayUnreachable:
				sessDisconnects.Add(1)
			}
		},
	})

	var upVerified atomic.Int64
	var downVerified atomic.Int64
	targetSrv := startStressTargetServer(t, &upVerified)

	tcpLn, err := tunnel.StartTCPListener("127.0.0.1:0", targetSrv.Addr(), sess)
	if err != nil {
		targetSrv.Close()
		t.Fatalf("StartTCPListener: %v", err)
	}

	// 2. Pick optimal concurrency via 10-second throughput probe in 1TB mode (1 vs 4 vs 8 streams).
	numStreams := 4
	if full1TB {
		numStreams = probeStressConcurrency(t, tcpLn.Addr(), targetSrv, &upVerified, &downVerified, []int{1, 4, 8}, 3300*time.Millisecond)
	}

	// Reset counters right before the measured transfer.
	targetSrv.resetCompleted()
	upVerified.Store(0)
	downVerified.Store(0)

	totalBlocks := uint64(targetBytes / stressBlockSize)
	if int64(totalBlocks)*stressBlockSize != targetBytes || totalBlocks%2 != 0 {
		t.Fatalf("targetBytes %d must be an even multiple of blockSize %d", targetBytes, stressBlockSize)
	}
	halfBlocks := totalBlocks / 2 // exact 50% upload + 50% download = exact targetBytes total
	blocksPerStream := halfBlocks / uint64(numStreams)
	extraBlocks := halfBlocks % uint64(numStreams)

	t.Logf("Starting %s full-duplex TLS 1.3 transfer: target=%d bytes (%.2f GiB = %.2f GiB up + %.2f GiB down), blocks=%d x %d KiB, streams=%d",
		map[bool]string{true: "FULL 1 TiB", false: "256 MiB SMOKE"}[full1TB],
		targetBytes,
		float64(targetBytes)/(1024*1024*1024),
		float64(targetBytes/2)/(1024*1024*1024),
		float64(targetBytes/2)/(1024*1024*1024),
		totalBlocks, stressBlockSize/1024, numStreams)

	startTime := time.Now()
	var peakHeapAlloc atomic.Uint64
	peakHeapAlloc.Store(baseMS.HeapAlloc)

	// Periodic telemetry reporter (every 15s in 1TB mode, 5s in smoke mode).
	progressDone := make(chan struct{})
	progressInterval := 5 * time.Second
	if full1TB {
		progressInterval = 15 * time.Second
	}
	go func() {
		ticker := time.NewTicker(progressInterval)
		defer ticker.Stop()
		lastBytes := int64(0)
		lastTime := startTime
		var ms runtime.MemStats
		for {
			select {
			case <-progressDone:
				return
			case now := <-ticker.C:
				curUp := upVerified.Load()
				curDown := downVerified.Load()
				curBytes := curUp + curDown
				dt := now.Sub(lastTime).Seconds()
				totalDt := now.Sub(startTime).Seconds()
				instRate := float64(curBytes-lastBytes) / (1024 * 1024) / dt
				avgRate := float64(curBytes) / (1024 * 1024) / totalDt
				pct := float64(curBytes) * 100.0 / float64(targetBytes)
				etaStr := "calc"
				if avgRate > 0 {
					remSec := float64(targetBytes-curBytes) / (1024 * 1024) / avgRate
					etaStr = (time.Duration(remSec) * time.Second).Round(time.Second).String()
				}
				runtime.ReadMemStats(&ms)
				for {
					prev := peakHeapAlloc.Load()
					if ms.HeapAlloc <= prev || peakHeapAlloc.CompareAndSwap(prev, ms.HeapAlloc) {
						break
					}
				}
				t.Logf("[progress] %.2f / %.2f GiB (%.2f%%, up=%.2f down=%.2f) | inst=%.2f MiB/s avg=%.2f MiB/s (%.3f GiB/s) | ETA=%s | HeapAlloc=%.2f MiB HeapInuse=%.2f MiB NumGC=%d | goroutines=%d",
					float64(curBytes)/(1024*1024*1024),
					float64(targetBytes)/(1024*1024*1024),
					pct,
					float64(curUp)/(1024*1024*1024),
					float64(curDown)/(1024*1024*1024),
					instRate,
					avgRate,
					avgRate/1024.0,
					etaStr,
					float64(ms.HeapAlloc)/(1024*1024),
					float64(ms.HeapInuse)/(1024*1024),
					ms.NumGC,
					runtime.NumGoroutine(),
				)
				lastBytes = curBytes
				lastTime = now
			}
		}
	}()

	// 3. Launch concurrent full-duplex streaming workers (zero allocation in inner loop).
	var wg sync.WaitGroup
	cliErrCh := make(chan error, numStreams*2)
	for i := 0; i < numStreams; i++ {
		myBlocks := blocksPerStream
		if uint64(i) < extraBlocks {
			myBlocks++
		}
		wg.Add(1)
		go func(streamID uint32, nBlocks uint64) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", tcpLn.Addr(), 10*time.Second)
			if err != nil {
				cliErrCh <- fmt.Errorf("stream %d dial: %w", streamID, err)
				return
			}
			tc := c.(*net.TCPConn)
			_ = tc.SetNoDelay(true)
			_ = tc.SetReadBuffer(4 * 1024 * 1024)
			_ = tc.SetWriteBuffer(4 * 1024 * 1024)
			defer func() { _ = tc.Close() }()

			var hdr [20]byte
			binary.BigEndian.PutUint32(hdr[0:4], streamID)
			binary.BigEndian.PutUint64(hdr[4:12], nBlocks)
			binary.BigEndian.PutUint64(hdr[12:20], nBlocks)
			if err := v2WriteAll(tc, hdr[:]); err != nil {
				cliErrCh <- fmt.Errorf("stream %d write header: %w", streamID, err)
				return
			}

			var dirWG sync.WaitGroup
			dirWG.Add(2)

			// Upload goroutine (client -> target).
			go func() {
				defer dirWG.Done()
				buf := make([]byte, stressBlockSize)
				copy(buf, stressPattern[:])
				for seq := uint64(0); seq < nBlocks; seq++ {
					stampStressBlock(buf, streamID, seq)
					if err := v2WriteAll(tc, buf); err != nil {
						cliErrCh <- fmt.Errorf("stream %d upload seq %d/%d: %w", streamID, seq, nBlocks, err)
						return
					}
				}
				if err := tc.CloseWrite(); err != nil {
					cliErrCh <- fmt.Errorf("stream %d CloseWrite: %w", streamID, err)
				}
			}()

			// Download goroutine (target -> client) with 100% byte-exact verification.
			go func() {
				defer dirWG.Done()
				downID := streamID | stressDownBit
				buf := make([]byte, stressBlockSize)
				for seq := uint64(0); seq < nBlocks; seq++ {
					if _, err := io.ReadFull(tc, buf); err != nil {
						cliErrCh <- fmt.Errorf("stream %d download seq %d/%d: %w", streamID, seq, nBlocks, err)
						return
					}
					if err := verifyStressBlock(buf, downID, seq); err != nil {
						cliErrCh <- err
						return
					}
					downVerified.Add(stressBlockSize)
				}
				var extra [1]byte
				if n, err := tc.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
					cliErrCh <- fmt.Errorf("stream %d trailing download data n=%d err=%w", streamID, n, err)
				}
			}()

			dirWG.Wait()
		}(uint32(i+1), myBlocks)
	}

	wg.Wait()
	if err := targetSrv.waitCompleted(int64(numStreams), 30*time.Second); err != nil {
		close(progressDone)
		srvLogMu.Lock()
		logDump := srvLogs.String()
		srvLogMu.Unlock()
		t.Fatalf("transfer target wait error: %v (connects=%d disconnects=%d srvLogs=%q)",
			err, sessConnects.Load(), sessDisconnects.Load(), logDump)
	}
	elapsed := time.Since(startTime)
	close(progressDone)

	// Clean teardown of entire stack after all streams are 100% verified on both ends.
	_ = tcpLn.Close()
	sess.Close()
	proxy.Stop()
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutCtx)
	cancelShut()
	targetSrv.Close()

	close(cliErrCh)
	for err := range cliErrCh {
		srvLogMu.Lock()
		logDump := srvLogs.String()
		srvLogMu.Unlock()
		t.Fatalf("transfer client error: %v (connects=%d disconnects=%d srvLogs=%q)",
			err, sessConnects.Load(), sessDisconnects.Load(), logDump)
	}
	select {
	case err := <-targetSrv.errCh:
		t.Fatalf("transfer target integrity error: %v", err)
	default:
	}

	if sessDisconnects.Load() != 0 {
		t.Fatalf("unexpected tunnel disconnects during transfer: connects=%d disconnects=%d",
			sessConnects.Load(), sessDisconnects.Load())
	}

	gotUp := upVerified.Load()
	gotDown := downVerified.Load()
	gotTotal := gotUp + gotDown
	if gotUp != targetBytes/2 || gotDown != targetBytes/2 || gotTotal != targetBytes {
		t.Fatalf("TOTAL VERIFIED BYTES MISMATCH: up=%d down=%d total=%d, want %d", gotUp, gotDown, gotTotal, targetBytes)
	}

	// Capture memory stats and goroutines after clean teardown.
	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	var afterMS runtime.MemStats
	runtime.ReadMemStats(&afterMS)
	if afterMS.HeapAlloc > peakHeapAlloc.Load() {
		peakHeapAlloc.Store(afterMS.HeapAlloc)
	}
	afterGoroutines := runtime.NumGoroutine()

	avgMiBSec := float64(gotTotal) / (1024 * 1024) / elapsed.Seconds()
	avgGiBSec := avgMiBSec / 1024.0
	t.Logf("[FINAL SUMMARY] mode=%s | verified=%d bytes (%.2f GiB: up=%d down=%d) | streams=%d | elapsed=%s | throughput=%.2f MiB/s (%.3f GiB/s) | HeapAlloc base=%.2f MiB peak=%.2f MiB final=%.2f MiB | goroutines base=%d final=%d delta=%d",
		map[bool]string{true: "1TiB-FullDuplex-TLS13", false: "256MiB-Smoke-FullDuplex-TLS13"}[full1TB],
		gotTotal,
		float64(gotTotal)/(1024*1024*1024),
		gotUp,
		gotDown,
		numStreams,
		elapsed.Round(time.Millisecond),
		avgMiBSec,
		avgGiBSec,
		float64(baseMS.HeapAlloc)/(1024*1024),
		float64(peakHeapAlloc.Load())/(1024*1024),
		float64(afterMS.HeapAlloc)/(1024*1024),
		baseGoroutines,
		afterGoroutines,
		afterGoroutines-baseGoroutines,
	)

	// Assert bounded memory (no leak) and clean goroutine reclamation.
	if peakHeapAlloc.Load() > 256*1024*1024 {
		t.Fatalf("excessive peak HeapAlloc: %.2f MiB (limit 256 MiB)", float64(peakHeapAlloc.Load())/(1024*1024))
	}
	if afterMS.HeapAlloc > baseMS.HeapAlloc+64*1024*1024 {
		t.Fatalf("potential heap leak after GC: base=%.2f MiB final=%.2f MiB",
			float64(baseMS.HeapAlloc)/(1024*1024), float64(afterMS.HeapAlloc)/(1024*1024))
	}
	if delta := afterGoroutines - baseGoroutines; delta > 10 {
		t.Fatalf("goroutine leak after clean shutdown: base=%d final=%d delta=%d", baseGoroutines, afterGoroutines, delta)
	}
}

// --- Local Test Helpers ---

func v2FillDeterministic(rng *mathrand.Rand, dst []byte) {
	i := 0
	for ; i+8 <= len(dst); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:i+8], rng.Uint64())
	}
	for ; i < len(dst); i++ {
		dst[i] = byte(rng.Uint64())
	}
}

func v2WriteAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func v2VerifyTCPEcho(t *testing.T, addr, payload string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write tcp %s: %v", addr, err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite %s: %v", addr, err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != payload {
		t.Fatalf("tcp echo mismatch: got=%q want=%q err=%v", string(got), payload, err)
	}
}

func v2VerifyUDPEcho(t *testing.T, uc net.Conn, payload string, timeout time.Duration) {
	t.Helper()
	if !v2TryUDPEcho(uc, payload, timeout) {
		t.Fatalf("udp echo failed for %q", payload)
	}
}

func v2TryUDPEcho(uc net.Conn, payload string, timeout time.Duration) bool {
	if _, err := uc.Write([]byte(payload)); err != nil {
		return false
	}
	_ = uc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, len(payload)+64)
	n, err := uc.Read(buf)
	return err == nil && string(buf[:n]) == payload
}

type v2LockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (lw *v2LockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func v2EncryptStoreConfig(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	const magic = "HGV1"
	out := make([]byte, 0, len(magic)+len(nonce)+len(plain)+gcm.Overhead())
	out = append(out, magic...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plain, []byte(magic))
}
