package device

import (
	"math/rand/v2"
	"time"
)

// Timing rules of the protocol.
const (
	MinInterval      = 15 * time.Second   // lower bound for the server's interval
	MaxInterval      = 3600 * time.Second // upper bound for the server's interval
	DefaultInterval  = 60 * time.Second   // until the server sends one
	PendingMin       = 60 * time.Second   // pending/disabled: at most once a minute
	SlowRetry        = 5 * time.Minute    // unknown/off and other 4xx
	RateLimitDefault = 60 * time.Second   // 429 without Retry-After
	MaxRetryAfter    = time.Hour
	BackoffMin       = 5 * time.Second // first retry after a network error
	AddrPoll         = 5 * time.Second // local address check
	TriggerGap       = 5 * time.Second // address-change reports: at most every 5 s
)

// Scheduler decides when the next report of one server/family is due.
type Scheduler struct {
	interval time.Duration // current interval granted by the server
	failures int           // consecutive network errors
	// Rand returns a number in [0,1) for the backoff jitter.
	Rand func() float64
}

// NewScheduler starts with DefaultInterval.
func NewScheduler() *Scheduler {
	return &Scheduler{interval: DefaultInterval, Rand: rand.Float64}
}

// Interval is the interval currently in effect.
func (s *Scheduler) Interval() time.Duration { return s.interval }

// Next returns the delay until the next report after res, and whether a
// change of the local addresses may bring that report forward.
func (s *Scheduler) Next(res Result) (delay time.Duration, triggers bool) {
	switch res.Status {
	case StatusActive, StatusPending, StatusDisabled:
		s.failures = 0
		if res.Interval > 0 {
			iv := clamp(time.Duration(res.Interval)*time.Second, MinInterval, MaxInterval)
			// Safety net: report well before the unlock expires even if the
			// server's interval is not shorter than its validity.
			if v := time.Duration(res.Valid) * time.Second; v > 0 && iv >= v {
				iv = max(v/2, MinInterval)
			}
			s.interval = iv
		}
		if res.Status != StatusActive {
			return max(s.interval, PendingMin), false
		}
		return s.interval, true
	case StatusUnknown, StatusOff:
		s.failures = 0
		return SlowRetry, false
	case StatusRateLimited:
		d := res.RetryAfter
		if d <= 0 {
			d = RateLimitDefault
		}
		return clamp(d, time.Second, MaxRetryAfter), false
	}
	if res.HTTP >= 400 && res.HTTP < 500 {
		// 400, 404, 413 …: wrong URL or incompatible server – retrying fast
		// does not help.
		s.failures = 0
		return SlowRetry, false
	}
	// network error, TLS error, redirect, 5xx: exponential backoff
	s.failures++
	d := BackoffMin
	for i := 1; i < s.failures && d < s.interval; i++ {
		d *= 2
	}
	d = min(d, s.interval)
	r := 0.5
	if s.Rand != nil {
		r = s.Rand()
	}
	return time.Duration(float64(d) * (0.9 + 0.2*r)), true
}

func clamp(d, lo, hi time.Duration) time.Duration {
	return min(max(d, lo), hi)
}
