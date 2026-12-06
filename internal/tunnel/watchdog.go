package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strings"
	"time"
)

// Watchdog detects OS sleep/wake (via dual wall-clock & monotonic jump detection) and
// network interface/IP changes (via stdlib net.Interfaces) using 100% pure Go with zero CGO
// and zero OS permissions across Windows, macOS, and Linux.
type Watchdog struct {
	SamplePeriod  time.Duration // defaults to 2s
	JumpThreshold time.Duration // defaults to 5s
	OnTrigger     func(reason string)
}

func (w *Watchdog) Run(ctx context.Context) {
	period := w.SamplePeriod
	if period <= 0 {
		period = 2 * time.Second
	}
	threshold := w.JumpThreshold
	if threshold <= 0 {
		threshold = 5 * time.Second
	}

	prevTime := time.Now()
	prevNetHash := networkFingerprint()

	ticker := time.NewTicker(period)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			// Dual clock-jump check covers both OSes where monotonic pauses during sleep
			// (wallDelta jumps) and OSes where monotonic includes sleep (monoDelta jumps).
			wallDelta := now.Round(0).Sub(prevTime.Round(0))
			monoDelta := now.Sub(prevTime)
			prevTime = now

			if wallDelta > threshold || wallDelta < -threshold || monoDelta > threshold {
				prevNetHash = networkFingerprint()
				if w.OnTrigger != nil {
					w.OnTrigger("sleep/wake detected")
				}
				continue
			}

			netHash := networkFingerprint()
			if netHash != prevNetHash {
				prevNetHash = netHash
				if w.OnTrigger != nil {
					w.OnTrigger("network interface changed")
				}
			}
		}
	}
}

// networkFingerprint hashes all active non-loopback interface names and IP addresses.
func networkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var entries []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			entries = append(entries, iface.Name+"="+a.String())
		}
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, ";")))
	return hex.EncodeToString(sum[:8])
}
