package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d0rvin/hushgate/internal/protocol"
)

const (
	DefaultUDPMaxSessions  = 256
	DefaultUDPIdleTimeout  = 30 * time.Second
	DefaultUDPSweepPeriod  = 5 * time.Second
	DefaultUDPDatagramSize = protocol.MaxUDPDatagramSize
)

// UDPOptions tunes UDP relay resource bounds and timeouts.
type UDPOptions struct {
	MaxSessions  int
	IdleTimeout  time.Duration
	SweepPeriod  time.Duration
	MaxDatagram  int
}

func (o UDPOptions) withDefaults() UDPOptions {
	if o.MaxSessions <= 0 {
		o.MaxSessions = DefaultUDPMaxSessions
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultUDPIdleTimeout
	}
	if o.SweepPeriod <= 0 {
		o.SweepPeriod = DefaultUDPSweepPeriod
	}
	if o.MaxDatagram <= 0 || o.MaxDatagram > protocol.MaxUDPDatagramSize {
		o.MaxDatagram = DefaultUDPDatagramSize
	}
	return o
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, protocol.MaxUDPDatagramSize+protocol.UDPFrameHeaderSize)
		return &b
	},
}

func getUDPBuf() *[]byte {
	return udpBufPool.Get().(*[]byte)
}

func putUDPBuf(p *[]byte) {
	udpBufPool.Put(p)
}

type serverUDPSession struct {
	peerID     uint32
	conn       *net.UDPConn
	lastActive atomic.Int64 // unix nanos, refreshed on BOTH read and write
}

type serverUDPRelay struct {
	stream   io.ReadWriteCloser
	writeMu  sync.Mutex // serializes concurrent outbound frame writes and guards scratch
	scratch  []byte
	target   *net.UDPAddr
	opts     UDPOptions
	mu       sync.Mutex
	sessions map[uint32]*serverUDPSession
	closed   atomic.Bool
	wg       sync.WaitGroup
}

// handleUDPStream bridges one Yamux UDP stream to independent per-PeerID egress UDP sockets.
// Each PeerID gets its own local ephemeral UDP port when talking to target, preserving full
// NAT session isolation while enforcing bounded memory/FD usage via LRU + idle eviction.
func handleUDPStream(ctx context.Context, stream io.ReadWriteCloser, target *net.UDPAddr, opts UDPOptions) error {
	opts = opts.withDefaults()
	scratchPtr := getUDPBuf()
	defer putUDPBuf(scratchPtr)

	r := &serverUDPRelay{
		stream:   stream,
		scratch:  *scratchPtr,
		target:   target,
		opts:     opts,
		sessions: make(map[uint32]*serverUDPSession),
	}

	sweepCtx, cancelSweep := context.WithCancel(ctx)
	defer r.wg.Wait()
	defer r.closeAll()
	defer cancelSweep()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.sweepLoop(sweepCtx)
	}()

	readBufPtr := getUDPBuf()
	defer putUDPBuf(readBufPtr)
	readBuf := (*readBufPtr)[:opts.MaxDatagram]

	for {
		peerID, n, err := protocol.ReadUDPFrame(stream, readBuf)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}

		sess, err := r.getOrCreateSession(peerID)
		if err != nil {
			// Single peer dial failure should not tear down other peers on the stream.
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		if _, err := sess.conn.Write(readBuf[:n]); err != nil {
			r.removeSession(peerID, sess)
		}
	}
}

func (r *serverUDPRelay) getOrCreateSession(peerID uint32) (*serverUDPSession, error) {
	r.mu.Lock()
	if s, ok := r.sessions[peerID]; ok {
		r.mu.Unlock()
		return s, nil
	}
	if len(r.sessions) >= r.opts.MaxSessions {
		r.evictOldestLocked()
	}
	r.mu.Unlock()

	conn, err := net.DialUDP("udp", nil, r.target)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(1 * 1024 * 1024)
	_ = conn.SetWriteBuffer(1 * 1024 * 1024)

	now := time.Now().UnixNano()
	s := &serverUDPSession{
		peerID: peerID,
		conn:   conn,
	}
	s.lastActive.Store(now)

	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		_ = conn.Close()
		return nil, io.ErrClosedPipe
	}
	// Re-check in case of race (single reader loop prevents this, but keep defensive).
	if existing, ok := r.sessions[peerID]; ok {
		r.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	if len(r.sessions) >= r.opts.MaxSessions {
		r.evictOldestLocked()
	}
	r.sessions[peerID] = s
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		r.readPeerLoop(s)
	}()
	return s, nil
}

func (r *serverUDPRelay) readPeerLoop(s *serverUDPSession) {
	defer r.removeSession(s.peerID, s)

	bufPtr := getUDPBuf()
	defer putUDPBuf(bufPtr)
	readBuf := (*bufPtr)[:r.opts.MaxDatagram]

	writeTimeout := max(r.opts.IdleTimeout, 5*time.Second)

	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(r.opts.IdleTimeout))
		n, err := s.conn.Read(readBuf)
		if err != nil {
			if os.IsTimeout(err) {
				// Check whether outbound writes kept the session alive recently.
				idle := time.Since(time.Unix(0, s.lastActive.Load()))
				if idle < r.opts.IdleTimeout && !r.closed.Load() {
					continue
				}
			}
			return
		}
		s.lastActive.Store(time.Now().UnixNano())

		r.writeMu.Lock()
		if r.closed.Load() {
			r.writeMu.Unlock()
			return
		}
		sw, hasWD := r.stream.(interface{ SetWriteDeadline(time.Time) error })
		if hasWD {
			_ = sw.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		werr := protocol.WriteUDPFrame(r.stream, r.scratch, s.peerID, readBuf[:n])
		if werr == nil && hasWD {
			_ = sw.SetWriteDeadline(time.Time{})
		}
		r.writeMu.Unlock()
		if werr != nil {
			if d, ok := r.stream.(interface{ SetDeadline(time.Time) error }); ok {
				_ = d.SetDeadline(time.Now())
			}
			_ = r.stream.Close()
			return
		}
	}
}

func (r *serverUDPRelay) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(r.opts.SweepPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-r.opts.IdleTimeout).UnixNano()
			var expired []*serverUDPSession
			r.mu.Lock()
			for id, s := range r.sessions {
				if s.lastActive.Load() < cutoff {
					delete(r.sessions, id)
					expired = append(expired, s)
				}
			}
			r.mu.Unlock()
			for _, s := range expired {
				_ = s.conn.Close()
			}
		}
	}
}

func (r *serverUDPRelay) evictOldestLocked() {
	var oldestID uint32
	var oldest *serverUDPSession
	for id, s := range r.sessions {
		if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
			oldestID = id
			oldest = s
		}
	}
	if oldest != nil {
		delete(r.sessions, oldestID)
		_ = oldest.conn.Close()
	}
}

func (r *serverUDPRelay) removeSession(peerID uint32, target *serverUDPSession) {
	r.mu.Lock()
	if cur, ok := r.sessions[peerID]; ok && cur == target {
		delete(r.sessions, peerID)
	}
	r.mu.Unlock()
	_ = target.conn.Close()
}

func (r *serverUDPRelay) closeAll() {
	r.closed.Store(true)
	if d, ok := r.stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now())
	}
	r.mu.Lock()
	all := make([]*serverUDPSession, 0, len(r.sessions))
	for id, s := range r.sessions {
		all = append(all, s)
		delete(r.sessions, id)
	}
	r.mu.Unlock()
	for _, s := range all {
		_ = s.conn.Close()
	}
}
