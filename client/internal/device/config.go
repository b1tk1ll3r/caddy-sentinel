package device

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// TokenPrefix marks device tokens of protocol version 1.
const TokenPrefix = "sdv1_"

const (
	tokenBytes    = 32
	maxConfigSize = 1 << 20
	maxKeyLen     = 512
	maxNameLen    = 128
)

// Server is one Sentinel site the device reports to.
type Server struct {
	// URL is the base URL of a site protected by Sentinel, normalised by
	// NormalizeURL (no trailing slash).
	URL string `json:"url"`
	// Token identifies the device ("sdv1_…"). It is the device's access
	// credential and must be kept secret.
	Token string `json:"token"`
	// EnrollKey is the shared enrolment key of the panel (optional). It is
	// sent along with the token so the panel can create the device as
	// "pending" on first contact.
	EnrollKey string `json:"enroll_key"`
}

// Config is the content of config.json.
type Config struct {
	Servers   []Server `json:"servers"`
	Name      string   `json:"name"`       // empty: host name
	CAFile    string   `json:"ca_file"`    // additional trusted CA (PEM), optional
	AllowHTTP bool     `json:"allow_http"` // permit http:// server URLs (testing only)
	LogLevel  string   `json:"log_level"`  // debug | info | warn | error
}

// NewToken returns a fresh random device token.
func NewToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ValidToken reports whether t has the "sdv1_" + base64url(32 bytes) form.
func ValidToken(t string) bool {
	rest, ok := strings.CutPrefix(t, TokenPrefix)
	if !ok {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	return err == nil && len(b) == tokenBytes
}

// ValidEnrollKey checks the (otherwise free-form) enrolment key.
func ValidEnrollKey(k string) error {
	if k == "" {
		return errors.New("Registrierungsschlüssel ist leer")
	}
	if len(k) > maxKeyLen {
		return fmt.Errorf("Registrierungsschlüssel ist zu lang (höchstens %d Zeichen)", maxKeyLen)
	}
	for _, r := range k {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("Registrierungsschlüssel enthält Leer- oder Steuerzeichen")
		}
	}
	return nil
}

// NormalizeURL validates a server base URL and returns it in canonical form
// (lower-case scheme and host, no trailing slash). Only https is accepted
// unless allowHTTP is set.
func NormalizeURL(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "", fmt.Errorf("ungültige URL %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return "", fmt.Errorf("URL %q: nur https ist erlaubt (http nur mit --allow-http)", raw)
		}
	default:
		return "", fmt.Errorf("URL %q: Schema muss https sein", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("URL %q: Hostname fehlt", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("URL %q: Benutzerangaben in der URL sind nicht erlaubt", raw)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("URL %q: Query und Fragment sind nicht erlaubt", raw)
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// EndpointURL is the report endpoint of a (normalised) base URL.
func EndpointURL(base string) string {
	return strings.TrimRight(base, "/") + "/.sentinel/device"
}

// Validate checks the configuration and normalises the server URLs in place.
func (c *Config) Validate() error {
	if len(c.Servers) == 0 {
		return errors.New("keine Server konfiguriert")
	}
	seen := map[string]bool{}
	for i := range c.Servers {
		s := &c.Servers[i]
		u, err := NormalizeURL(s.URL, c.AllowHTTP)
		if err != nil {
			return err
		}
		if seen[u] {
			return fmt.Errorf("Server %s ist doppelt eingetragen", u)
		}
		seen[u] = true
		s.URL = u
		if !ValidToken(s.Token) {
			return fmt.Errorf("Server %s: Token fehlt oder hat nicht das Format %s…", u, TokenPrefix)
		}
		if s.EnrollKey != "" {
			if err := ValidEnrollKey(s.EnrollKey); err != nil {
				return fmt.Errorf("Server %s: %v", u, err)
			}
		}
	}
	if len([]rune(c.Name)) > maxNameLen {
		return fmt.Errorf("Gerätename ist zu lang (höchstens %d Zeichen)", maxNameLen)
	}
	if _, err := ParseLevel(c.LogLevel); err != nil {
		return err
	}
	return nil
}

// DeviceName is the configured name or, if empty, the host name.
func (c *Config) DeviceName() string {
	if c.Name != "" {
		return c.Name
	}
	h, _ := os.Hostname()
	return h
}

// ParseLevel maps log_level to a slog level ("" = info).
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unbekannte Protokollstufe %q (debug, info, warn, error)", s)
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("%s: Datei ist zu groß", path)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return &c, nil
}

// SaveConfig validates c and writes it atomically with mode 0600.
func SaveConfig(path string, c *Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// WriteFileAtomic writes data to a temporary file next to path and renames
// it into place, so readers never see a partial file.
func WriteFileAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
