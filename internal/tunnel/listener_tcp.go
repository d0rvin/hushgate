package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
)

// TCPListener accepts local TCP connections and forwards each one over an on-demand
// Yamux stream on the associated GatewaySession.
type TCPListener struct {
	listenAddr string
	remoteAddr string
	session    *GatewaySession
	ln         *net.TCPListener
	tracker    *ConnTracker

	metaMu sync.RWMutex
	meta   ConnMeta

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func StartTCPListener(listenAddr, remoteAddr string, session *GatewaySession) (*TCPListener, error) {
	return StartTCPListenerTracked(listenAddr, remoteAddr, session, nil, ConnMeta{})
}

func StartTCPListenerTracked(listenAddr, remoteAddr string, session *GatewaySession, tracker *ConnTracker, meta ConnMeta) (*TCPListener, error) {
	addr, err := net.ResolveTCPAddr("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve local tcp addr %q: %w", listenAddr, err)
	}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %q: %w", listenAddr, err)
	}
	meta.Proto = model.ProtoTCP
	if meta.RemoteAddr == "" {
		meta.RemoteAddr = remoteAddr
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &TCPListener{
		listenAddr: ln.Addr().String(),
		remoteAddr: remoteAddr,
		session:    session,
		ln:         ln,
		tracker:    tracker,
		meta:       meta,
		ctx:        ctx,
		cancel:     cancel,
	}
	l.wg.Add(1)
	go l.acceptLoop()
	return l, nil
}

func (l *TCPListener) Addr() string {
	return l.listenAddr
}

// SetMeta refreshes display metadata (group/rule/gateway names) without rebinding the socket.
func (l *TCPListener) SetMeta(meta ConnMeta) {
	meta.Proto = model.ProtoTCP
	if meta.RemoteAddr == "" {
		meta.RemoteAddr = l.remoteAddr
	}
	l.metaMu.Lock()
	l.meta = meta
	l.metaMu.Unlock()
}

func (l *TCPListener) snapshotMeta() ConnMeta {
	l.metaMu.RLock()
	m := l.meta
	l.metaMu.RUnlock()
	return m
}

func (l *TCPListener) Close() error {
	l.cancel()
	err := l.ln.Close()
	l.wg.Wait()
	return err
}

func (l *TCPListener) acceptLoop() {
	defer l.wg.Done()
	var backoff time.Duration
	for {
		conn, err := l.ln.AcceptTCP()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff *= 2
				if backoff > 200*time.Millisecond {
					backoff = 200 * time.Millisecond
				}
			}
			timer := time.NewTimer(backoff)
			select {
			case <-l.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0
		_ = conn.SetKeepAlive(true)
		go l.handleConn(conn)
	}
}

func (l *TCPListener) handleConn(local *net.TCPConn) {
	defer func() { _ = local.Close() }()

	var handle *ConnHandle
	dialCtx, cancelDial := context.WithCancel(l.ctx)
	defer cancelDial()

	if l.tracker != nil {
		m := l.snapshotMeta()
		var lookupAddr netip.AddrPort
		var lookupPort uint16
		var needLookup bool
		if ra, ok := local.RemoteAddr().(*net.TCPAddr); ok && ra != nil {
			src := ra.AddrPort()
			unmapped := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			m.SourceAddr = unmapped.String()
			lookupAddr = unmapped
			lookupPort = uint16(m.LocalPort)
			if la, ok2 := local.LocalAddr().(*net.TCPAddr); ok2 && la != nil {
				lookupPort = uint16(la.Port)
			}
			needLookup = unmapped.Addr().IsLoopback()
			if needLookup && !procLookupAsync {
				m.Process = lookupLocalProcess(model.ProtoTCP, lookupAddr, lookupPort)
				needLookup = false
			}
		} else if ra := local.RemoteAddr(); ra != nil {
			m.SourceAddr = ra.String()
		}
		handle = l.tracker.Track(m)
		if needLookup {
			go func(h *ConnHandle, addr netip.AddrPort, lp uint16) {
				if proc := lookupLocalProcess(model.ProtoTCP, addr, lp); proc != "" {
					h.SetProcess(proc)
				}
			}(handle, lookupAddr, lookupPort)
		}
		handle.SetCloser(func() {
			cancelDial()
			_ = local.SetDeadline(time.Now())
			_ = local.Close()
		})
	}

	stream, err := l.session.OpenTCP(dialCtx, l.remoteAddr)
	if err != nil {
		if handle != nil {
			handle.Finish(err.Error())
		}
		return
	}
	defer func() { _ = stream.Close() }()

	if handle != nil {
		handle.SetCloser(func() {
			now := time.Now()
			_ = local.SetDeadline(now)
			_ = stream.SetDeadline(now)
			_ = local.Close()
			_ = stream.Close()
		})
		PipeTracked(local, stream, handle.AddUpload, handle.AddDownload)
		handle.Finish("")
		return
	}
	Pipe(local, stream)
}
