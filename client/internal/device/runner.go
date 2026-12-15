package device

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Runner is the long-running part of the client: one independent worker per
// server and address family, plus a watcher that triggers an immediate
// report when the local addresses change (Wi-Fi switch, VPN, docking).
type Runner struct {
	Config   *Config
	Reporter *Reporter
	Log      *slog.Logger
	Status   *StatusFile // optional

	// Test hooks; zero values mean the defaults.
	LocalIPs     func() []string
	AddrPoll     time.Duration
	TriggerGap   time.Duration
	Families     []Family
	NewScheduler func() *Scheduler

	ips atomic.Pointer[[]string]
}

// Run reports until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) error {
	localIPs := r.LocalIPs
	if localIPs == nil {
		localIPs = LocalIPs
	}
	poll := orDefault(r.AddrPoll, AddrPoll)
	fams := r.Families
	if len(fams) == 0 {
		fams = Families
	}
	ips := localIPs()
	r.ips.Store(&ips)
	if r.Status != nil {
		if err := r.Status.Write(); err != nil {
			r.Log.Warn("Statusdatei nicht schreibbar", "datei", r.Status.Path(), "fehler", err)
		}
	}

	var wg sync.WaitGroup
	var triggers []chan struct{}
	for _, srv := range r.Config.Servers {
		for _, fam := range fams {
			ch := make(chan struct{}, 1)
			triggers = append(triggers, ch)
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.worker(ctx, srv, fam, ch)
			}()
		}
	}

	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-t.C:
			now := localIPs()
			if slices.Equal(now, *r.ips.Load()) {
				continue
			}
			r.Log.Info("Netzwerkadressen geändert – melde neu", "adressen", now)
			r.ips.Store(&now)
			for _, ch := range triggers {
				select {
				case ch <- struct{}{}:
				default: // a trigger is already pending
				}
			}
		}
	}
}

func (r *Runner) request() Request {
	return NewRequest(r.Config.DeviceName(), *r.ips.Load())
}

// worker reports for one server over one family on its own schedule.
func (r *Runner) worker(ctx context.Context, srv Server, fam Family, trigger <-chan struct{}) {
	sched := NewScheduler()
	if r.NewScheduler != nil {
		sched = r.NewScheduler()
	}
	gap := orDefault(r.TriggerGap, TriggerGap)
	log := r.Log.With("server", srv.URL, "familie", fam.Label())
	timer := time.NewTimer(0)
	defer timer.Stop()
	var (
		last, next time.Time
		triggersOK = true
		prev       *Result
	)
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			if !triggersOK {
				continue
			}
			at := last.Add(gap)
			if now := time.Now(); at.Before(now) {
				at = now
			}
			if at.Before(next) {
				next = at
				timer.Reset(time.Until(at))
			}
			continue
		case <-timer.C:
		}

		res := r.Reporter.Report(ctx, fam, srv, r.request())
		if ctx.Err() != nil {
			return
		}
		last = time.Now()
		d, ok := sched.Next(res)
		triggersOK = ok
		next = last.Add(d)
		res.Next = next
		timer.Reset(d)

		logResult(log, prev, res, d)
		prev = &res
		if r.Status != nil {
			if err := r.Status.Update(res); err != nil {
				log.Debug("Statusdatei nicht schreibbar", "fehler", err)
			}
		}
	}
}

// logResult logs changes at info/warn level and repetitions at debug level,
// so a permanently missing IPv6 does not flood the log.
func logResult(log *slog.Logger, prev *Result, res Result, next time.Duration) {
	attrs := []any{"status", res.Status, "naechste_in", next.Round(time.Second).String()}
	if res.IP != "" {
		attrs = append(attrs, "ip", res.IP)
	}
	if res.HTTP != 0 {
		attrs = append(attrs, "http", res.HTTP)
	}
	if t := res.Text(); t != "" {
		attrs = append(attrs, "meldung", t)
	}
	changed := prev == nil || prev.Status != res.Status || prev.IP != res.IP || prev.Text() != res.Text()
	if !changed {
		log.Debug("Meldung", attrs...)
		return
	}
	switch res.Status {
	case StatusActive, StatusPending, StatusUnreachable:
		log.Info("Meldung", attrs...)
	default:
		log.Warn("Meldung", attrs...)
	}
}

// Once sends one report per server and family concurrently and returns the
// results in configuration order (IPv4 before IPv6).
func Once(ctx context.Context, rep *Reporter, cfg *Config, localIPs []string) []Result {
	req := NewRequest(cfg.DeviceName(), localIPs)
	out := make([]Result, len(cfg.Servers)*len(Families))
	var wg sync.WaitGroup
	for i, srv := range cfg.Servers {
		for j, fam := range Families {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out[i*len(Families)+j] = rep.Report(ctx, fam, srv, req)
			}()
		}
	}
	wg.Wait()
	return out
}

// AnyActive reports whether at least one result is "active".
func AnyActive(rs []Result) bool {
	return slices.ContainsFunc(rs, func(r Result) bool { return r.Status == StatusActive })
}

func orDefault(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}
