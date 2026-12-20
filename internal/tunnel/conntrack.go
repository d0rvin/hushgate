package tunnel

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
)

const maxClosedConnHistory = 200

// ConnMeta holds static routing metadata attached to a forwarded TCP/UDP session.
type ConnMeta struct {
	RuleID      string
	Proto       model.Protocol
	GroupName   string
	RuleName    string
	GatewayName string
	LocalPort   int
	SourceAddr  string
	Process     string
	RemoteAddr  string
}

// ConnHandle tracks a single live TCP/UDP session with lock-free atomic byte counters.
type ConnHandle struct {
	tracker   *ConnTracker
	id        uint64
	meta      ConnMeta
	startedAt time.Time

	upBytes   atomic.Int64
	downBytes atomic.Int64

	// Speed sampling fields guarded by tracker.mu.
	prevUp    int64
	prevDown  int64
	upSpeed   int64
	downSpeed int64

	closeMu     sync.Mutex
	closeFn     func()
	forceClosed bool
	finished    bool
}

// AddUpload atomically records bytes sent from local client toward remote target.
func (h *ConnHandle) AddUpload(n int64) {
	if h == nil || n <= 0 {
		return
	}
	h.upBytes.Add(n)
	h.tracker.totalUp.Add(n)
}

// AddDownload atomically records bytes received from remote target toward local client.
func (h *ConnHandle) AddDownload(n int64) {
	if h == nil || n <= 0 {
		return
	}
	h.downBytes.Add(n)
	h.tracker.totalDown.Add(n)
}

// SetCloser registers or replaces the teardown callback invoked by ForceClose.
// If ForceClose was already triggered concurrently, fn is executed asynchronously
// so callers holding their own mutexes cannot self-deadlock.
func (h *ConnHandle) SetCloser(fn func()) {
	if h == nil {
		return
	}
	h.closeMu.Lock()
	if h.finished {
		h.closeMu.Unlock()
		return
	}
	alreadyForced := h.forceClosed
	h.closeFn = fn
	h.closeMu.Unlock()
	if alreadyForced && fn != nil {
		go fn()
	}
}

// ForceClose interrupts the underlying connection/session immediately.
func (h *ConnHandle) ForceClose() {
	if h == nil {
		return
	}
	h.closeMu.Lock()
	h.forceClosed = true
	fn := h.closeFn
	h.closeMu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetProcess updates the resolved local process name for this session safely.
func (h *ConnHandle) SetProcess(name string) {
	if h == nil || name == "" {
		return
	}
	h.tracker.mu.Lock()
	h.meta.Process = name
	for i := range h.tracker.closed {
		if h.tracker.closed[i].ID == h.id {
			h.tracker.closed[i].Process = name
			break
		}
	}
	h.tracker.mu.Unlock()
}

// Finish marks the session closed and moves its snapshot to the closed history ring.
func (h *ConnHandle) Finish(errMsg string) {
	if h == nil {
		return
	}
	h.closeMu.Lock()
	if h.finished {
		h.closeMu.Unlock()
		return
	}
	h.finished = true
	h.closeFn = nil
	h.closeMu.Unlock()

	h.tracker.finishHandle(h, errMsg)
}

// ConnTracker maintains live and recently closed forwarded connections with minimal
// hot-path overhead (pure atomic increments during data transfer).
type ConnTracker struct {
	nextID    atomic.Uint64
	totalUp   atomic.Int64
	totalDown atomic.Int64

	mu            sync.Mutex
	active        map[uint64]*ConnHandle
	closed        []model.ConnInfo
	lastSampleAt  time.Time
	prevTotalUp   int64
	prevTotalDown int64
	upSpeed       int64
	downSpeed     int64

	onChange func()
}

func NewConnTracker(onChange func()) *ConnTracker {
	return &ConnTracker{
		active:       make(map[uint64]*ConnHandle),
		lastSampleAt: time.Now(),
		onChange:     onChange,
	}
}

func (t *ConnTracker) Track(meta ConnMeta) *ConnHandle {
	if t == nil {
		return nil
	}
	h := &ConnHandle{
		tracker:   t,
		id:        t.nextID.Add(1),
		meta:      meta,
		startedAt: time.Now(),
	}
	t.mu.Lock()
	t.active[h.id] = h
	t.mu.Unlock()
	if t.onChange != nil {
		t.onChange()
	}
	return h
}

func (t *ConnTracker) finishHandle(h *ConnHandle, errMsg string) {
	now := time.Now()
	t.mu.Lock()
	info := model.ConnInfo{
		ID:            h.id,
		Proto:         h.meta.Proto,
		GroupName:     h.meta.GroupName,
		RuleName:      h.meta.RuleName,
		GatewayName:   h.meta.GatewayName,
		LocalPort:     h.meta.LocalPort,
		SourceAddr:    h.meta.SourceAddr,
		Process:       h.meta.Process,
		RemoteAddr:    h.meta.RemoteAddr,
		UploadBytes:   h.upBytes.Load(),
		DownloadBytes: h.downBytes.Load(),
		StartedAt:     h.startedAt,
		ClosedAt:      now,
		Error:         errMsg,
	}
	delete(t.active, h.id)
	t.closed = append([]model.ConnInfo{info}, t.closed...)
	if len(t.closed) > maxClosedConnHistory {
		t.closed = t.closed[:maxClosedConnHistory]
	}
	t.mu.Unlock()

	if t.onChange != nil {
		t.onChange()
	}
}

// Sample recomputes per-connection and global upload/download speeds (bytes/sec).
// Intended to be called roughly once per second by a UI refresh loop.
func (t *ConnTracker) Sample() {
	if t == nil {
		return
	}
	now := time.Now()
	totUp := t.totalUp.Load()
	totDown := t.totalDown.Load()

	t.mu.Lock()
	dt := now.Sub(t.lastSampleAt).Seconds()
	if dt < 0.2 {
		t.mu.Unlock()
		return
	}
	t.lastSampleAt = now

	if d := totUp - t.prevTotalUp; d >= 0 {
		t.upSpeed = int64(float64(d) / dt)
	} else {
		t.upSpeed = 0
	}
	if d := totDown - t.prevTotalDown; d >= 0 {
		t.downSpeed = int64(float64(d) / dt)
	} else {
		t.downSpeed = 0
	}
	t.prevTotalUp = totUp
	t.prevTotalDown = totDown

	for _, h := range t.active {
		u := h.upBytes.Load()
		dn := h.downBytes.Load()
		if du := u - h.prevUp; du >= 0 {
			h.upSpeed = int64(float64(du) / dt)
		} else {
			h.upSpeed = 0
		}
		if dd := dn - h.prevDown; dd >= 0 {
			h.downSpeed = int64(float64(dd) / dt)
		} else {
			h.downSpeed = 0
		}
		h.prevUp = u
		h.prevDown = dn
	}
	t.mu.Unlock()
}

// Snapshot returns an immutable point-in-time view of traffic stats, active sessions, and closed history.
func (t *ConnTracker) Snapshot() model.ConnSnapshot {
	if t == nil {
		return model.ConnSnapshot{}
	}
	t.mu.Lock()
	active := make([]model.ConnInfo, 0, len(t.active))
	for _, h := range t.active {
		active = append(active, model.ConnInfo{
			ID:            h.id,
			Proto:         h.meta.Proto,
			GroupName:     h.meta.GroupName,
			RuleName:      h.meta.RuleName,
			GatewayName:   h.meta.GatewayName,
			LocalPort:     h.meta.LocalPort,
			SourceAddr:    h.meta.SourceAddr,
			Process:       h.meta.Process,
			RemoteAddr:    h.meta.RemoteAddr,
			UploadBytes:   h.upBytes.Load(),
			DownloadBytes: h.downBytes.Load(),
			UploadSpeed:   h.upSpeed,
			DownloadSpeed: h.downSpeed,
			StartedAt:     h.startedAt,
		})
	}
	closed := make([]model.ConnInfo, len(t.closed))
	copy(closed, t.closed)
	upSpd := t.upSpeed
	dnSpd := t.downSpeed
	t.mu.Unlock()

	sort.Slice(active, func(i, j int) bool {
		return active[i].ID > active[j].ID
	})

	return model.ConnSnapshot{
		TotalUpload:   t.totalUp.Load(),
		TotalDownload: t.totalDown.Load(),
		UploadSpeed:   upSpd,
		DownloadSpeed: dnSpd,
		Active:        active,
		Closed:        closed,
	}
}

// CloseByRule forcibly terminates all active TCP/UDP sessions belonging to ruleID.
func (t *ConnTracker) CloseByRule(ruleID string) {
	if t == nil || ruleID == "" {
		return
	}
	t.mu.Lock()
	var victims []*ConnHandle
	for _, h := range t.active {
		if h.meta.RuleID == ruleID {
			victims = append(victims, h)
		}
	}
	t.mu.Unlock()
	for _, h := range victims {
		h.ForceClose()
	}
}

func (t *ConnTracker) CloseConn(id uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	h := t.active[id]
	t.mu.Unlock()
	if h != nil {
		h.ForceClose()
	}
}

func (t *ConnTracker) CloseAll() {
	if t == nil {
		return
	}
	t.mu.Lock()
	all := make([]*ConnHandle, 0, len(t.active))
	for _, h := range t.active {
		all = append(all, h)
	}
	t.mu.Unlock()
	for _, h := range all {
		h.ForceClose()
	}
}

func (t *ConnTracker) ClearClosed() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.closed = nil
	t.mu.Unlock()
	if t.onChange != nil {
		t.onChange()
	}
}
