package tunnel

import (
	"io"
	"sync"
	"time"
)

type closeWriter interface {
	CloseWrite() error
}

var pipeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Pipe copies bidirectionally between a and b, propagating half-close (CloseWrite)
// when one direction reaches clean EOF so protocols with half-closed request/response
// framing never truncate trailing data. Both ends are closed before Pipe returns.
func Pipe(a, b io.ReadWriteCloser) (sent, received int64) {
	return PipeTracked(a, b, nil, nil)
}

// PipeTracked behaves identically to Pipe while reporting incremental byte transfers
// (a -> b via onUpload, b -> a via onDownload) without allocating per copy.
func PipeTracked(a, b io.ReadWriteCloser, onUpload, onDownload func(int64)) (sent, received int64) {
	var wg sync.WaitGroup
	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			now := time.Now()
			if d, ok := a.(interface{ SetDeadline(time.Time) error }); ok {
				_ = d.SetDeadline(now)
			}
			if d, ok := b.(interface{ SetDeadline(time.Time) error }); ok {
				_ = d.SetDeadline(now)
			}
			_ = a.Close()
			_ = b.Close()
		})
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		var err error
		sent, err = copyCounted(b, a, onUpload)
		if err != nil {
			teardown()
			return
		}
		halfCloseWrite(b)
	}()
	go func() {
		defer wg.Done()
		var err error
		received, err = copyCounted(a, b, onDownload)
		if err != nil {
			teardown()
			return
		}
		halfCloseWrite(a)
	}()

	wg.Wait()
	teardown()
	return sent, received
}

func copyCounted(dst io.Writer, src io.Reader, onBytes func(int64)) (int64, error) {
	if onBytes == nil {
		return io.Copy(dst, src)
	}
	bufPtr := pipeBufPool.Get().(*[]byte)
	defer pipeBufPool.Put(bufPtr)
	buf := *bufPtr

	var total int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
				onBytes(int64(nw))
			}
			if werr != nil {
				return total, werr
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

func halfCloseWrite(c io.ReadWriteCloser) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	// yamux.Stream.Close() sends a write-side FIN while keeping reads open until peer closes.
	_ = c.Close()
}
