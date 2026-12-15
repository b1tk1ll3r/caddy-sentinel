package device

import (
	"testing"
	"time"
)

func fixedScheduler(r float64) *Scheduler {
	s := NewScheduler()
	s.Rand = func() float64 { return r }
	return s
}

func TestSchedulerInterval(t *testing.T) {
	cases := []struct {
		interval, valid int
		want            time.Duration
	}{
		{60, 300, 60 * time.Second},
		{5, 300, MinInterval},          // lower bound
		{7200, 0, MaxInterval},         // upper bound
		{0, 0, DefaultInterval},        // not sent: keep current
		{300, 300, 150 * time.Second},  // interval >= valid: report at valid/2
		{60, 20, MinInterval},          // valid/2 below minimum
		{120, 3600, 120 * time.Second}, // normal
	}
	for _, c := range cases {
		s := fixedScheduler(0.5)
		d, trig := s.Next(Result{Status: StatusActive, Interval: c.interval, Valid: c.valid})
		if d != c.want || !trig {
			t.Errorf("interval %d valid %d: %v (triggers %v), want %v", c.interval, c.valid, d, trig, c.want)
		}
	}
	// a later answer without interval keeps the last one
	s := fixedScheduler(0.5)
	s.Next(Result{Status: StatusActive, Interval: 90})
	if d, _ := s.Next(Result{Status: StatusActive}); d != 90*time.Second {
		t.Errorf("kept interval = %v", d)
	}
}

func TestSchedulerStatuses(t *testing.T) {
	cases := []struct {
		res  Result
		want time.Duration
		trig bool
	}{
		{Result{Status: StatusPending, Interval: 15}, PendingMin, false},
		{Result{Status: StatusDisabled, Interval: 20}, PendingMin, false},
		{Result{Status: StatusPending, Interval: 120}, 120 * time.Second, false},
		{Result{Status: StatusUnknown, HTTP: 401}, 5 * time.Minute, false},
		{Result{Status: StatusOff, HTTP: 403}, 5 * time.Minute, false},
		{Result{Status: StatusRateLimited, HTTP: 429, RetryAfter: 30 * time.Second}, 30 * time.Second, false},
		{Result{Status: StatusRateLimited, HTTP: 429}, RateLimitDefault, false},
		{Result{Status: StatusRateLimited, HTTP: 429, RetryAfter: 5 * time.Hour}, MaxRetryAfter, false},
		{Result{Status: StatusError, HTTP: 404}, SlowRetry, false},
		{Result{Status: StatusError, HTTP: 503}, BackoffMin, true},
		{Result{Status: StatusUnreachable}, BackoffMin, true},
	}
	for _, c := range cases {
		d, trig := fixedScheduler(0.5).Next(c.res)
		if d != c.want || trig != c.trig {
			t.Errorf("%+v: %v (triggers %v), want %v (%v)", c.res, d, trig, c.want, c.trig)
		}
	}
}

func TestSchedulerBackoff(t *testing.T) {
	s := fixedScheduler(0.5) // no jitter
	fail := Result{Status: StatusError}
	want := []time.Duration{5, 10, 20, 40, 60, 60, 60}
	for i, w := range want {
		if d, _ := s.Next(fail); d != w*time.Second {
			t.Errorf("failure %d: %v, want %v", i+1, d, w*time.Second)
		}
	}
	// success resets the backoff
	s.Next(Result{Status: StatusActive, Interval: 30})
	if d, _ := s.Next(fail); d != 5*time.Second {
		t.Errorf("after success: %v", d)
	}
	// capped at the server's interval
	for range 10 {
		s.Next(fail)
	}
	if d, _ := s.Next(fail); d != 30*time.Second {
		t.Errorf("cap: %v", d)
	}
	// jitter ±10 %
	lo, hi := fixedScheduler(0), fixedScheduler(0.999999)
	if d, _ := lo.Next(fail); d != 4500*time.Millisecond {
		t.Errorf("jitter low: %v", d)
	}
	if d, _ := hi.Next(fail); d < 5490*time.Millisecond || d > 5500*time.Millisecond {
		t.Errorf("jitter high: %v", d)
	}
	// with the real random source the delay stays inside the band
	r := NewScheduler()
	for range 100 {
		r.failures = 0
		if d, _ := r.Next(fail); d < 4500*time.Millisecond || d > 5500*time.Millisecond {
			t.Fatalf("jitter out of band: %v", d)
		}
	}
}
