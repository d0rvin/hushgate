package tunnel

import (
	"context"
	"time"
)

// Watchdog detects OS sleep/wake (via dual wall-clock & monotonic jump detection)
// using 100% pure Go with zero CGO and zero OS permissions across Windows, macOS,
// and Linux. Routine network/route changes are handled by Yamux keepalives and
// OS-native online notifications rather than polling net.Interfaces(), avoiding
// false disconnects caused by ephemeral virtual/link-local interfaces (e.g. awdl0/utun*).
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
				if w.OnTrigger != nil {
					w.OnTrigger("sleep/wake detected")
				}
			}
		}
	}
}
