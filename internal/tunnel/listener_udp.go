package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/protocol"
	"github.com/hashicorp/yamux"
)

type localUDPPeer struct {
	id         uint32
	addr       netip.AddrPort
	handle     *ConnHandle
	lastActive atomic.Int64
}

// UDPListener binds a local UDP socket, assigns a compact uint32 PeerID per unique source
// AddrPort, and multiplexes datagrams over a persistent Yamux UDP stream. On WSS reconnect,
// the local socket stays bound and transparently opens a fresh UDP stream on the next packet.
type UDPListener struct {
	listenAddr string
	remoteAddr string
	session    *GatewaySession
	opts       UDPOptions
	conn       *net.UDPConn
	tracker    *ConnTracker

	metaMu sync.RWMutex
	meta   ConnMeta

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	peerMu   sync.Mutex
	nextID   uint32
	addrToID map[netip.AddrPort]uint32
	idToPeer map[uint32]*localUDPPeer

	streamMu sync.Mutex
	stream   *yamux.Stream
	writeMu  sync.Mutex
}

func StartUDPListener(listenAddr, remoteAddr string, session *GatewaySession, opts UDPOptions) (*UDPListener, error) {
	return StartUDPListenerTracked(listenAddr, remoteAddr, session, opts, nil, ConnMeta{})
}

func StartUDPListenerTracked(listenAddr, remoteAddr string, session *GatewaySession, opts UDPOptions, tracker *ConnTracker, meta ConnMeta) (*UDPListener, error) {
	opts = opts.withDefaults()
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve local udp addr %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %q: %w", listenAddr, err)
	}
	// Enlarge OS socket buffers to absorb high-concurrency / jumbo UDP bursts without kernel drops.
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	meta.Proto = model.ProtoUDP
	if meta.RemoteAddr == "" {
		meta.RemoteAddr = remoteAddr
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &UDPListener{
		listenAddr: conn.LocalAddr().String(),
		remoteAddr: remoteAddr,
		session:    session,
		opts:       opts,
		conn:       conn,
		tracker:    tracker,
		meta:       meta,
		ctx:        ctx,
		cancel:     cancel,
		addrToID:   make(map[netip.AddrPort]uint32),
		idToPeer:   make(map[uint32]*localUDPPeer),
	}
	l.wg.Add(2)
	go l.inboundLoop()
	go l.sweepLoop()
	return l, nil
}

func (l *UDPListener) Addr() string {
	return l.listenAddr
}

// SetMeta refreshes display metadata (group/rule/gateway names) without rebinding the socket.
func (l *UDPListener) SetMeta(meta ConnMeta) {
	meta.Proto = model.ProtoUDP
	if meta.RemoteAddr == "" {
		meta.RemoteAddr = l.remoteAddr
	}
	l.metaMu.Lock()
	l.meta = meta
	l.metaMu.Unlock()
}

func (l *UDPListener) snapshotMeta() ConnMeta {
	l.metaMu.RLock()
	m := l.meta
	l.metaMu.RUnlock()
	return m
}

func (l *UDPListener) Close() error {
	l.cancel()
	l.clearStream(nil)
	err := l.conn.Close()
	l.wg.Wait()
	l.finishAllPeers()
	return err
}

func (l *UDPListener) finishAllPeers() {
	l.peerMu.Lock()
	peers := make([]*localUDPPeer, 0, len(l.idToPeer))
	for id, p := range l.idToPeer {
		peers = append(peers, p)
		delete(l.idToPeer, id)
		delete(l.addrToID, p.addr)
	}
	l.peerMu.Unlock()
	for _, p := range peers {
		if p.handle != nil {
			p.handle.Finish("")
		}
	}
}

func (l *UDPListener) inboundLoop() {
	defer l.wg.Done()

	bufPtr := getUDPBuf()
	defer putUDPBuf(bufPtr)
	readBuf := (*bufPtr)[:l.opts.MaxDatagram]

	scratchPtr := getUDPBuf()
	defer putUDPBuf(scratchPtr)
	scratch := *scratchPtr

	for {
		n, src, err := l.conn.ReadFromUDPAddrPort(readBuf)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		peerID, handle := l.rememberPeer(src)

		stream, err := l.getOrOpenStream()
		if err != nil {
			l.evictPeerWithError(peerID, err.Error())
			continue
		}
		l.writeMu.Lock()
		werr := protocol.WriteUDPFrame(stream, scratch, peerID, readBuf[:n])
		l.writeMu.Unlock()
		if werr != nil {
			l.clearStream(stream)
		} else if handle != nil {
			handle.AddUpload(int64(n))
		}
	}
}

func (l *UDPListener) getOrOpenStream() (*yamux.Stream, error) {
	l.streamMu.Lock()
	if l.stream != nil {
		s := l.stream
		l.streamMu.Unlock()
		return s, nil
	}
	l.streamMu.Unlock()

	stream, err := l.session.OpenUDP(l.ctx, l.remoteAddr)
	if err != nil {
		return nil, err
	}

	l.streamMu.Lock()
	if l.ctx.Err() != nil {
		l.streamMu.Unlock()
		_ = stream.Close()
		return nil, l.ctx.Err()
	}
	if l.stream != nil {
		existing := l.stream
		l.streamMu.Unlock()
		_ = stream.Close()
		return existing, nil
	}
	l.stream = stream
	l.streamMu.Unlock()

	l.wg.Add(1)
	go l.outboundReadLoop(stream)
	return stream, nil
}

func (l *UDPListener) outboundReadLoop(stream *yamux.Stream) {
	defer l.wg.Done()
	defer l.clearStream(stream)

	bufPtr := getUDPBuf()
	defer putUDPBuf(bufPtr)
	readBuf := (*bufPtr)[:l.opts.MaxDatagram]

	for {
		peerID, n, err := protocol.ReadUDPFrame(stream, readBuf)
		if err != nil {
			// Stream broke (e.g. WS reconnect); clearStream lets next datagram open a new one.
			return
		}
		// Only return packets to locally observed, non-expired peers (anti-reflection).
		addr, handle, ok := l.lookupPeer(peerID)
		if !ok {
			continue
		}
		if wn, werr := l.conn.WriteToUDPAddrPort(readBuf[:n], addr); werr == nil && wn > 0 && handle != nil {
			handle.AddDownload(int64(wn))
		}
	}
}

func (l *UDPListener) clearStream(match *yamux.Stream) {
	l.streamMu.Lock()
	var toClose *yamux.Stream
	if match == nil || l.stream == match {
		toClose = l.stream
		l.stream = nil
	}
	l.streamMu.Unlock()
	if toClose != nil {
		_ = toClose.SetDeadline(time.Now())
		_ = toClose.Close()
	}
}

func (l *UDPListener) rememberPeer(addr netip.AddrPort) (uint32, *ConnHandle) {
	now := time.Now().UnixNano()
	var evicted *ConnHandle

	l.peerMu.Lock()
	if id, ok := l.addrToID[addr]; ok {
		if p, ok2 := l.idToPeer[id]; ok2 {
			p.lastActive.Store(now)
			h := p.handle
			l.peerMu.Unlock()
			return id, h
		}
	}
	if len(l.idToPeer) >= l.opts.MaxSessions {
		evicted = l.evictOldestLocked()
	}

	// Allocate next unused non-zero uint32 PeerID.
	for {
		l.nextID++
		if l.nextID == 0 {
			l.nextID = 1
		}
		if _, exists := l.idToPeer[l.nextID]; !exists {
			break
		}
	}
	id := l.nextID
	var handle *ConnHandle
	var needProcLookup bool
	var lookupPort uint16
	unmapped := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	if l.tracker != nil {
		m := l.snapshotMeta()
		m.SourceAddr = unmapped.String()
		lookupPort = uint16(m.LocalPort)
		handle = l.tracker.Track(m)
		needProcLookup = unmapped.Addr().IsLoopback()
	}
	p := &localUDPPeer{id: id, addr: addr, handle: handle}
	p.lastActive.Store(now)
	l.addrToID[addr] = id
	l.idToPeer[id] = p
	l.peerMu.Unlock()

	// Register closer outside l.peerMu after the peer is inserted into the maps so a
	// concurrent ForceClose (which invokes closer synchronously inside SetCloser)
	// cannot self-deadlock on l.peerMu and properly evicts the new peer.
	if handle != nil {
		peerIDCopy := id
		handle.SetCloser(func() {
			l.evictPeerByID(peerIDCopy)
		})
	}

	if needProcLookup && handle != nil {
		if procLookupAsync {
			go func(h *ConnHandle, a netip.AddrPort, lp uint16) {
				if proc := lookupLocalProcess(model.ProtoUDP, a, lp); proc != "" {
					h.SetProcess(proc)
				}
			}(handle, unmapped, lookupPort)
		} else if proc := lookupLocalProcess(model.ProtoUDP, unmapped, lookupPort); proc != "" {
			handle.SetProcess(proc)
		}
	}
	if evicted != nil {
		evicted.Finish("")
	}
	return id, handle
}

func (l *UDPListener) evictPeerByID(peerID uint32) {
	l.evictPeerWithError(peerID, "")
}

func (l *UDPListener) evictPeerWithError(peerID uint32, errMsg string) {
	l.peerMu.Lock()
	p, ok := l.idToPeer[peerID]
	if ok {
		delete(l.idToPeer, peerID)
		delete(l.addrToID, p.addr)
	}
	l.peerMu.Unlock()
	if ok && p.handle != nil {
		p.handle.Finish(errMsg)
	}
}

func (l *UDPListener) lookupPeer(peerID uint32) (netip.AddrPort, *ConnHandle, bool) {
	now := time.Now().UnixNano()
	cutoff := now - l.opts.IdleTimeout.Nanoseconds()

	l.peerMu.Lock()
	p, ok := l.idToPeer[peerID]
	if !ok {
		l.peerMu.Unlock()
		return netip.AddrPort{}, nil, false
	}
	if p.lastActive.Load() < cutoff {
		delete(l.idToPeer, peerID)
		delete(l.addrToID, p.addr)
		h := p.handle
		l.peerMu.Unlock()
		if h != nil {
			h.Finish("")
		}
		return netip.AddrPort{}, nil, false
	}
	p.lastActive.Store(now)
	addr := p.addr
	h := p.handle
	l.peerMu.Unlock()
	return addr, h, true
}

func (l *UDPListener) evictOldestLocked() *ConnHandle {
	var oldest *localUDPPeer
	for _, p := range l.idToPeer {
		if oldest == nil || p.lastActive.Load() < oldest.lastActive.Load() {
			oldest = p
		}
	}
	if oldest != nil {
		delete(l.idToPeer, oldest.id)
		delete(l.addrToID, oldest.addr)
		return oldest.handle
	}
	return nil
}

func (l *UDPListener) sweepLoop() {
	defer l.wg.Done()
	ticker := time.NewTicker(l.opts.SweepPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-l.opts.IdleTimeout).UnixNano()
			var expired []*ConnHandle
			l.peerMu.Lock()
			for id, p := range l.idToPeer {
				if p.lastActive.Load() < cutoff {
					delete(l.idToPeer, id)
					delete(l.addrToID, p.addr)
					if p.handle != nil {
						expired = append(expired, p.handle)
					}
				}
			}
			l.peerMu.Unlock()
			for _, h := range expired {
				h.Finish("")
			}
		}
	}
}
