package device

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Protocol limits and timeouts.
const (
	ProtocolVersion = 1
	MaxBody         = 4096             // request body limit of the server
	RequestTimeout  = 15 * time.Second // whole request incl. TLS and body
	maxResponse     = 64 << 10
	maxMessage      = 300
)

// Family selects the address family a report travels over. The server
// unlocks the source address it sees, so every server gets one report per
// family (separate transports, dialer network "tcp4" or "tcp6").
type Family string

const (
	IPv4 Family = "tcp4"
	IPv6 Family = "tcp6"
)

// Families are both address families, in report order.
var Families = []Family{IPv4, IPv6}

// Label is the user-facing name of the family.
func (f Family) Label() string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

// Report outcomes. The first five are sent by the server, the rest are
// determined by the client.
const (
	StatusActive      = "active"
	StatusPending     = "pending"
	StatusDisabled    = "disabled"
	StatusUnknown     = "unknown"     // 401: token unknown / key wrong
	StatusOff         = "off"         // 403: device unlock disabled in the panel
	StatusRateLimited = "ratelimited" // 429
	StatusError       = "error"       // 5xx, bad response, TLS error, redirect …
	StatusUnreachable = "unreachable" // no connection over this family
)

// Request is the JSON body of a report.
type Request struct {
	V         int      `json:"v"`
	Token     string   `json:"token"`
	EnrollKey string   `json:"enroll_key"`
	Name      string   `json:"name"`
	Hostname  string   `json:"hostname"`
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	Version   string   `json:"version"`
	LocalIPs  []string `json:"local_ips"`
}

// NewRequest fills the device fields of a report (token and key are set per
// server by Report).
func NewRequest(name string, localIPs []string) Request {
	host, _ := os.Hostname()
	return Request{
		V:        ProtocolVersion,
		Name:     truncate(name, maxNameLen),
		Hostname: truncate(host, 255),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  VersionNumber(),
		LocalIPs: localIPs,
	}
}

// response is the JSON answer of the server.
type response struct {
	Status   string `json:"status"`
	IP       string `json:"ip"`
	Interval int    `json:"interval"`
	Valid    int    `json:"valid"`
	Message  string `json:"message"`
}

// Result is the outcome of one report (one server, one family). It is also
// the entry format of the status file.
type Result struct {
	Server   string    `json:"server"`
	Family   Family    `json:"family"`
	Time     time.Time `json:"time"`
	HTTP     int       `json:"http,omitempty"`
	Status   string    `json:"status"`
	IP       string    `json:"ip,omitempty"`       // address the server unlocked
	Interval int       `json:"interval,omitempty"` // seconds, as sent by the server
	Valid    int       `json:"valid,omitempty"`    // seconds, as sent by the server
	Message  string    `json:"message,omitempty"`  // server message
	Error    string    `json:"error,omitempty"`    // client-side error
	Next     time.Time `json:"next,omitzero"`      // next scheduled report (service only)

	RetryAfter time.Duration `json:"-"` // 429 Retry-After
}

// OK reports whether the server accepted the report (any of active,
// pending, disabled).
func (r Result) OK() bool {
	switch r.Status {
	case StatusActive, StatusPending, StatusDisabled:
		return true
	}
	return false
}

// Text is the server message or the client error, whichever is set.
func (r Result) Text() string {
	if r.Error != "" {
		return r.Error
	}
	return r.Message
}

// ReporterOptions configures a Reporter.
type ReporterOptions struct {
	AllowHTTP bool
	CAFile    string        // additional trusted CA certificates (PEM)
	Timeout   time.Duration // per request; 0 = RequestTimeout
}

// Reporter sends reports. It holds one HTTP client per address family; the
// clients follow no redirects, use no proxy (a proxy would replace the
// device's source address) and open a fresh connection for every report,
// so the current source address is always the one that counts.
type Reporter struct {
	clients   map[Family]*http.Client
	allowHTTP bool
}

// errRedirect is returned by CheckRedirect.
var errRedirect = errors.New("Weiterleitung abgelehnt")

// dialError marks errors of the connection setup (no route, no address of
// this family, refused …) as opposed to errors after connecting.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// NewReporter builds the per-family HTTP clients.
func NewReporter(o ReporterOptions) (*Reporter, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("CA-Datei: %v", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA-Datei %s enthält kein PEM-Zertifikat", o.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = RequestTimeout
	}
	r := &Reporter{clients: map[Family]*http.Client{}, allowHTTP: o.AllowHTTP}
	for _, fam := range Families {
		r.clients[fam] = &http.Client{
			Transport: newTransport(fam, tlsCfg, timeout),
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errRedirect
			},
		}
	}
	return r, nil
}

func newTransport(fam Family, tlsCfg *tls.Config, timeout time.Duration) *http.Transport {
	d := &net.Dialer{Timeout: min(timeout, 10*time.Second)}
	network := string(fam)
	return &http.Transport{
		Proxy: nil, // never: the server must see the device's own address
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, &dialError{err}
			}
			return c, nil
		},
		TLSClientConfig:        tlsCfg.Clone(),
		TLSHandshakeTimeout:    min(timeout, 10*time.Second),
		ResponseHeaderTimeout:  timeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxResponse,
	}
}

// Report sends one report for srv over the given family.
func (r *Reporter) Report(ctx context.Context, fam Family, srv Server, req Request) Result {
	res := Result{Server: srv.URL, Family: fam, Time: time.Now()}
	fail := func(status, msg string) Result {
		res.Status, res.Error = status, msg
		return res
	}
	client := r.clients[fam]
	if client == nil {
		return fail(StatusError, "unbekannte Adressfamilie")
	}
	u, err := url.Parse(EndpointURL(srv.URL))
	if err != nil {
		return fail(StatusError, "ungültige URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && r.allowHTTP) {
		return fail(StatusError, "nur HTTPS ist erlaubt")
	}
	req.Token, req.EnrollKey = srv.Token, srv.EnrollKey
	body, err := EncodeRequest(req)
	if err != nil {
		return fail(StatusError, err.Error())
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return fail(StatusError, err.Error())
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "application/json")
	hreq.Header.Set("User-Agent", UserAgent())

	resp, err := client.Do(hreq)
	if err != nil {
		var de *dialError
		switch {
		case errors.As(err, &de):
			return fail(StatusUnreachable, "keine Verbindung über "+fam.Label()+": "+errText(de.err))
		case errors.Is(err, errRedirect):
			loc := ""
			if resp != nil {
				loc = " nach " + sanitize(resp.Header.Get("Location"))
			}
			return fail(StatusError, "Server leitet weiter"+loc+" – Weiterleitungen werden nicht befolgt (Basis-URL prüfen)")
		default:
			return fail(StatusError, errText(err))
		}
	}
	defer resp.Body.Close()
	res.HTTP = resp.StatusCode
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	var body1 response
	jsonErr := json.Unmarshal(data, &body1)
	res.Message = sanitize(body1.Message)

	switch resp.StatusCode {
	case http.StatusOK:
		if jsonErr != nil {
			return fail(StatusError, "ungültige Antwort des Servers (kein JSON)")
		}
		switch body1.Status {
		case StatusActive, StatusPending, StatusDisabled:
		default:
			return fail(StatusError, fmt.Sprintf("unerwarteter Status %q", sanitize(body1.Status)))
		}
		res.Status = body1.Status
		if ip, err := netip.ParseAddr(body1.IP); err == nil {
			res.IP = ip.String()
		}
		res.Interval = max(body1.Interval, 0)
		res.Valid = max(body1.Valid, 0)
		return res
	case http.StatusUnauthorized:
		res.Status = StatusUnknown
		return res
	case http.StatusForbidden:
		res.Status = StatusOff
		return res
	case http.StatusTooManyRequests:
		res.Status = StatusRateLimited
		res.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return res
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if resp.StatusCode == http.StatusNotFound {
		msg += " – Endpunkt fehlt (Sentinel-Version zu alt oder Site ohne Sentinel?)"
	}
	return fail(StatusError, msg)
}

// EncodeRequest marshals a report, dropping trailing local addresses until
// the body fits into MaxBody.
func EncodeRequest(req Request) ([]byte, error) {
	if req.LocalIPs == nil {
		req.LocalIPs = []string{}
	}
	for {
		b, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		if len(b) <= MaxBody {
			return b, nil
		}
		if len(req.LocalIPs) == 0 {
			return nil, errors.New("Meldung ist größer als 4 KiB")
		}
		req.LocalIPs = req.LocalIPs[:len(req.LocalIPs)-1]
	}
}

// parseRetryAfter understands delta-seconds and HTTP dates; 0 = absent.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(min(n, 86400)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// errText shortens net/http errors to their cause.
func errText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return "Zeitüberschreitung"
	}
	return sanitize(err.Error())
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// sanitize makes server-supplied text safe for terminals and logs.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return truncate(strings.TrimSpace(s), maxMessage)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
