package tunnel_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/tunnel"
)

// TestEngineConnectionTrackingAndForceClose verifies that Engine accurately tracks live
// TCP and UDP connections (upload/download bytes, metadata, source IP), records failed
// dials in closed history for debugging, and forcibly terminates active connections on demand.
func TestEngineConnectionTrackingAndForceClose(t *testing.T) {
	_, id, srvAddr := startTestServer(t, "")

	targetAddr := startEchoDualProtoTarget(t, "tcp4", "udp4", "127.0.0.1")

	// Reserve a closed port to test failed-dial error recording in Closed history.
	deadLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	localOKPort := reserveFreeDualStackPort(t)
	localDeadPort := reserveFreeDualStackPort(t)

	cfg := model.DefaultConfig()
	cfg.Gateways = []model.GatewayConfig{{
		ID: "gw-ct", Name: "Office GW", TLS: false, Endpoint: srvAddr, Path: "/ws",
		PublicKey: id.PublicKey, Token: id.Token,
	}}
	cfg.Groups = []model.GroupConfig{{
		ID: "grp-ct", Name: "Data Dev", GatewayID: "gw-ct", Enabled: true,
		Rules: []model.RuleConfig{
			{
				ID: "r-ok", Name: "Echo Dual", Proto: model.ProtoBoth,
				LocalHost: "127.0.0.1", LocalPort: localOKPort, RemoteAddr: targetAddr, Enabled: true,
			},
			{
				ID: "r-dead", Name: "Dead Target", Proto: model.ProtoTCP,
				LocalHost: "127.0.0.1", LocalPort: localDeadPort, RemoteAddr: deadAddr, Enabled: true,
			},
		},
	}}

	eng := tunnel.NewEngine(cfg, nil)
	eng.Start()
	defer eng.Stop()

	waitEngineRulesListening(t, eng, "r-ok", "r-dead")

	// 1. Open a live TCP connection and transfer data (keep it open to inspect Active state).
	tcpConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", localOKPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer func() { _ = tcpConn.Close() }()

	payload := "hello-conntrack-tcp-bytes"
	if _, err := tcpConn.Write([]byte(payload)); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	rx := make([]byte, len(payload))
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(tcpConn, rx); err != nil {
		t.Fatalf("tcp read: %v", err)
	}

	// 2. Send a UDP datagram through the same port.
	udpConn, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", localOKPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = udpConn.Close() }()
	udpPayload := "hello-conntrack-udp"
	_, _ = udpConn.Write([]byte(udpPayload))
	ubuf := make([]byte, 128)
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := udpConn.Read(ubuf); err != nil {
		t.Fatalf("udp read: %v", err)
	}

	// Wait briefly and inspect active connections.
	time.Sleep(50 * time.Millisecond)
	cs := eng.ConnSnapshot()
	if len(cs.Active) < 2 {
		t.Fatalf("expected at least 2 active connections (TCP + UDP), got %d: %+v", len(cs.Active), cs.Active)
	}
	if cs.TotalUpload < int64(len(payload)+len(udpPayload)) || cs.TotalDownload < int64(len(payload)+len(udpPayload)) {
		t.Fatalf("unexpected traffic totals: up=%d down=%d", cs.TotalUpload, cs.TotalDownload)
	}
	selfExe := ""
	if exe, err := os.Executable(); err == nil {
		selfExe = filepath.Base(exe)
	}
	foundTCP, foundUDP := false, false
	var tcpConnID uint64
	for _, c := range cs.Active {
		if c.GroupName != "Data Dev" || c.GatewayName != "Office GW" || c.RuleName != "Echo Dual" {
			t.Fatalf("unexpected conn metadata: %+v", c)
		}
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			if c.Process == "" || (selfExe != "" && !strings.EqualFold(c.Process, selfExe)) {
				t.Fatalf("expected resolved local process %q for %s conn, got %q", selfExe, c.Proto, c.Process)
			}
		}
		if c.Proto == model.ProtoTCP {
			foundTCP = true
			tcpConnID = c.ID
		}
		if c.Proto == model.ProtoUDP {
			foundUDP = true
		}
	}
	if !foundTCP || !foundUDP {
		t.Fatalf("expected both TCP and UDP active connections, got %+v", cs.Active)
	}

	// 2b. Also verify IPv6 [::1] TCP + UDP process lookup when IPv6 loopback is available.
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		_ = ln6.Close()
		tcp6, err := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", localOKPort), 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp6: %v", err)
		}
		defer func() { _ = tcp6.Close() }()
		_, _ = tcp6.Write([]byte("v6proc"))
		v6Rx := make([]byte, 6)
		_ = tcp6.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadFull(tcp6, v6Rx)

		udp6, err := net.DialTimeout("udp6", fmt.Sprintf("[::1]:%d", localOKPort), 2*time.Second)
		if err != nil {
			t.Fatalf("dial udp6: %v", err)
		}
		defer func() { _ = udp6.Close() }()
		_, _ = udp6.Write([]byte("v6udp"))
		_ = udp6.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = udp6.Read(ubuf)

		time.Sleep(40 * time.Millisecond)
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			var gotV6TCP, gotV6UDP bool
			for _, c := range eng.ConnSnapshot().Active {
				if strings.HasPrefix(c.SourceAddr, "[::1]:") {
					if c.Process == "" || (selfExe != "" && !strings.EqualFold(c.Process, selfExe)) {
						t.Fatalf("expected resolved IPv6 process %q for %s, got %q", selfExe, c.Proto, c.Process)
					}
					if c.Proto == model.ProtoTCP {
						gotV6TCP = true
					}
					if c.Proto == model.ProtoUDP {
						gotV6UDP = true
					}
				}
			}
			if !gotV6TCP || !gotV6UDP {
				t.Fatalf("expected both IPv6 TCP and IPv6 UDP tracked with process, got tcp=%v udp=%v", gotV6TCP, gotV6UDP)
			}
		}
	}

	// 3. Trigger a failed dial against r-dead and verify it shows up in Closed with an error!
	deadC, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", localDeadPort), 2*time.Second)
	if err == nil {
		_ = deadC.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadAll(deadC)
		_ = deadC.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	foundFailed := false
	for time.Now().Before(deadline) {
		for _, c := range eng.ConnSnapshot().Closed {
			if c.RuleName == "Dead Target" && c.Error != "" {
				foundFailed = true
				break
			}
		}
		if foundFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !foundFailed {
		t.Fatalf("expected failed dial to Dead Target in Closed history with error, got %+v", eng.ConnSnapshot().Closed)
	}

	// 4. Forcibly close the live TCP connection via Engine.CloseConn and verify peer gets EOF/closed!
	eng.CloseConn(tcpConnID)
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	if _, err := tcpConn.Read(one); err == nil {
		t.Fatalf("expected forcibly closed TCP connection to fail read")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("forcibly closed TCP connection timed out instead of closing: %v", err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("forcibly closed TCP connection timed out instead of closing: %v", err)
	}

	// 5. CloseAllConns clears remaining UDP active session, and ClearClosedConns clears closed ring.
	eng.CloseAllConns()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(eng.ConnSnapshot().Active) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(eng.ConnSnapshot().Active); n != 0 {
		t.Fatalf("expected 0 active connections after CloseAllConns, got %d", n)
	}
	if len(eng.ConnSnapshot().Closed) < 2 {
		t.Fatalf("expected closed connections history >= 2, got %d", len(eng.ConnSnapshot().Closed))
	}
	eng.ClearClosedConns()
	if len(eng.ConnSnapshot().Closed) != 0 {
		t.Fatalf("expected 0 closed connections after ClearClosedConns")
	}
}

// TestConnHandleSetCloserRaceAndFinishedGuard verifies that SetCloser invokes a
// pre-forced closer asynchronously (preventing caller-mutex self-deadlock) and
// becomes a no-op once Finish has already been called.
func TestConnHandleSetCloserRaceAndFinishedGuard(t *testing.T) {
	tr := tunnel.NewConnTracker(nil)

	// Case 1: ForceClose fires between Track and SetCloser while caller holds its own mutex.
	h1 := tr.Track(tunnel.ConnMeta{RuleID: "r1", Proto: model.ProtoUDP})
	h1.ForceClose()

	var callerMu sync.Mutex
	closedCh := make(chan struct{}, 1)
	callerMu.Lock()
	h1.SetCloser(func() {
		// Acquiring callerMu inside the closer would self-deadlock if SetCloser ran synchronously.
		callerMu.Lock()
		callerMu.Unlock()
		closedCh <- struct{}{}
	})
	callerMu.Unlock()

	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected pre-forced SetCloser callback to run asynchronously without deadlock")
	}
	h1.Finish("")

	// Case 2: SetCloser after Finish must not invoke the closer even if ForceClose was called.
	h2 := tr.Track(tunnel.ConnMeta{RuleID: "r2", Proto: model.ProtoTCP})
	h2.ForceClose()
	h2.Finish("done")
	var calledAfterFinish atomic.Bool
	h2.SetCloser(func() {
		calledAfterFinish.Store(true)
	})
	time.Sleep(50 * time.Millisecond)
	if calledAfterFinish.Load() {
		t.Fatalf("SetCloser invoked callback after Finish")
	}
}
