// Package pwcheck refuses weak passwords when an account's password is
// set: a built-in list of about 260,000 common passwords (SecLists, MIT
// licence; stored as hash prefixes), words the organisation forbids (its
// name, product names …), the user name, and optionally the Pwned
// Passwords collection of Have I Been Pwned – online with k-anonymity (only
// the first five characters of the SHA-1 leave the server), through an own
// mirror of the range API, or from a local copy of the hash file.
package pwcheck

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed common.bin
var common []byte

// Config is the password policy (setting "passwords").
type Config struct {
	// Common: refuse passwords from the built-in list.
	Common bool `json:"common"`
	// Words: refuse passwords that contain one of these words (case and
	// simple character substitutions like 0/o, 3/e, @/a ignored).
	Words []string `json:"words"`
	// NoUsername: refuse passwords that contain the user name.
	NoUsername bool `json:"no_username"`
	// HIBP: off | online | file
	HIBP string `json:"hibp"`
	// HIBPURL: range API (default https://api.pwnedpasswords.com/range/;
	// an own mirror works the same way).
	HIBPURL string `json:"hibp_url"`
	// HIBPFile: local copy, one "SHA1:COUNT" per line, sorted by hash
	// (as the haveibeenpwned-downloader writes it in single-file mode).
	HIBPFile string `json:"hibp_file"`
	// HIBPMin: refuse from this many sightings on (default 1).
	HIBPMin int `json:"hibp_min"`
	// FailClosed: refuse when the online check cannot be reached (default:
	// accept and log).
	FailClosed bool `json:"fail_closed"`
}

// Default is the policy of a new installation.
func Default() Config {
	return Config{Common: true, NoUsername: true, HIBP: "off", HIBPURL: DefaultRangeURL, HIBPMin: 1, Words: []string{}}
}

// DefaultRangeURL is the Pwned Passwords range API.
const DefaultRangeURL = "https://api.pwnedpasswords.com/range/"

// Count returns the number of built-in common passwords.
func Count() int { return len(common) / 8 }

// IsCommon reports whether pw is on the built-in list.
func IsCommon(pw string) bool {
	h := sha256.Sum256([]byte(strings.ToLower(pw)))
	k := binary.BigEndian.Uint64(h[:8])
	n := len(common) / 8
	i := sort.Search(n, func(i int) bool { return binary.BigEndian.Uint64(common[i*8:]) >= k })
	return i < n && binary.BigEndian.Uint64(common[i*8:]) == k
}

var leet = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s", "!", "i", "|", "i", "€", "e", "ß", "ss")

func fold(s string) string { return leet.Replace(strings.ToLower(s)) }

// Unreachable is returned (wrapped) when the online check fails.
var ErrUnreachable = errors.New("Pwned-Passwords-Prüfung nicht erreichbar")

// Check returns an error (German, for the user) if pw must not be used.
// A failing online check returns an error wrapping ErrUnreachable only
// when FailClosed is set; otherwise it is reported through warn.
func Check(ctx context.Context, c Config, pw, username string, client *http.Client, warn func(error)) error {
	if c.Common && IsCommon(pw) {
		return errors.New("Dieses Passwort gehört zu den häufig benutzten Passwörtern – bitte ein anderes wählen.")
	}
	f := fold(pw)
	if c.NoUsername {
		for _, part := range usernameParts(username) {
			if len(part) >= 3 && strings.Contains(f, fold(part)) {
				return errors.New("Das Passwort darf den Benutzernamen nicht enthalten.")
			}
		}
	}
	for _, w := range c.Words {
		w = strings.TrimSpace(w)
		if len([]rune(w)) >= 3 && strings.Contains(f, fold(w)) {
			return fmt.Errorf("Das Passwort darf „%s“ nicht enthalten.", w)
		}
	}
	var n int
	var err error
	switch c.HIBP {
	case "online":
		n, err = rangeCount(ctx, client, c.HIBPURL, pw)
	case "file":
		n, err = fileCount(c.HIBPFile, pw)
	default:
		return nil
	}
	if err != nil {
		err = fmt.Errorf("%w: %v", ErrUnreachable, err)
		if c.FailClosed {
			return errors.New("Das Passwort kann gerade nicht gegen bekannte Datenlecks geprüft werden – bitte später erneut versuchen.")
		}
		if warn != nil {
			warn(err)
		}
		return nil
	}
	min := c.HIBPMin
	if min <= 0 {
		min = 1
	}
	if n >= min {
		return fmt.Errorf("Dieses Passwort ist aus Datenlecks bekannt (%s-mal) – bitte ein anderes wählen.", thousands(n))
	}
	return nil
}

func usernameParts(u string) []string {
	u = strings.ToLower(strings.TrimSpace(u))
	if i := strings.IndexByte(u, '\\'); i >= 0 { // DOMAIN\user
		u = u[i+1:]
	}
	if i := strings.IndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	parts := []string{u}
	for _, p := range strings.FieldsFunc(u, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == ' ' }) {
		if p != u {
			parts = append(parts, p)
		}
	}
	return parts
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}

func sha1Hex(pw string) string {
	h := sha1.Sum([]byte(pw))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// rangeCount asks the range API (k-anonymity: only 5 hex characters are
// sent; padding hides the size of the answer).
func rangeCount(ctx context.Context, client *http.Client, base, pw string) (int, error) {
	if base == "" {
		base = DefaultRangeURL
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	h := sha1Hex(pw)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+h[:5], nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Caddy-Sentinel-pwcheck")
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseRange(resp.Body, h[5:])
}

// maxRangeBody: a padded range answer is about 30–40 KB; far more means
// something else answered.
const maxRangeBody = 4 << 20

// parseRange reads a range answer strictly (audit M-17): every line must
// be "35 hex characters:count", the answer must not be empty or cut at the
// size limit. Anything else is an error – never "0 hits".
func parseRange(r io.Reader, suffix string) (int, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxRangeBody+1))
	if err != nil {
		return 0, err
	}
	if len(body) > maxRangeBody {
		return 0, errors.New("Antwort zu groß")
	}
	found, lines := -1, 0
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		suf, cnt, ok := strings.Cut(line, ":")
		if !ok || len(suf) != 35 || !isHex(suf) {
			return 0, fmt.Errorf("ungültige Antwortzeile %d", lines+1)
		}
		n, err := strconv.Atoi(strings.TrimSpace(cnt))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("ungültiger Zähler in Zeile %d", lines+1)
		}
		lines++
		if found < 0 && strings.EqualFold(suf, suffix) {
			found = n
		}
	}
	if lines == 0 {
		return 0, errors.New("leere Antwort")
	}
	return max(found, 0), nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// CheckFile validates a local hash file: readable, "SHA1:COUNT" lines
// sorted by hash (a sample of lines is checked).
func CheckFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.IsDir() || st.Size() < 42 {
		return errors.New("keine Hash-Datei")
	}
	prev := ""
	buf := make([]byte, 256)
	for i := int64(0); i < 64; i++ {
		off := st.Size() * i / 64
		n, err := f.ReadAt(buf, off)
		if err != nil && err != io.EOF {
			return err
		}
		chunk := string(buf[:n])
		if off > 0 {
			j := strings.IndexByte(chunk, '\n')
			if j < 0 {
				continue
			}
			chunk = chunk[j+1:]
		}
		line, _, _ := strings.Cut(chunk, "\n")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hash, cnt, ok := strings.Cut(line, ":")
		if !ok || len(hash) != 40 || !isHex(hash) {
			return errors.New("Format: je Zeile SHA1:ANZAHL (SHA-1 in Großbuchstaben, nach Hash sortiert)")
		}
		if _, err := strconv.Atoi(strings.TrimSpace(cnt)); err != nil {
			return errors.New("Format: je Zeile SHA1:ANZAHL")
		}
		h := strings.ToUpper(hash)
		if h < prev {
			return errors.New("Datei ist nicht nach Hash sortiert (die Version „ordered by hash“ verwenden)")
		}
		prev = h
	}
	return nil
}

// fileCount searches a sorted "SHA1:COUNT" file by bisection.
func fileCount(path, pw string) (int, error) {
	if path == "" {
		return 0, errors.New("keine Datei angegeben")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	want := sha1Hex(pw)
	lo, hi := int64(0), st.Size()
	buf := make([]byte, 256)
	// line starting at or after off
	lineAt := func(off int64) (string, int64, error) {
		if off > 0 {
			// skip to the next line start
			n, err := f.ReadAt(buf, off-1)
			if err != nil && err != io.EOF {
				return "", 0, err
			}
			i := strings.IndexByte(string(buf[:n]), '\n')
			if i < 0 {
				return "", st.Size(), nil
			}
			off += int64(i)
		}
		n, err := f.ReadAt(buf, off)
		if err != nil && err != io.EOF {
			return "", 0, err
		}
		s := string(buf[:n])
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		return strings.TrimSpace(s), off, nil
	}
	for i := 0; i < 64 && lo < hi; i++ {
		mid := lo + (hi-lo)/2
		line, start, err := lineAt(mid)
		if err != nil {
			return 0, err
		}
		if start >= hi || line == "" {
			hi = mid
			continue
		}
		hash, cnt, _ := strings.Cut(line, ":")
		switch c := strings.Compare(strings.ToUpper(hash), want); {
		case c == 0:
			n, _ := strconv.Atoi(strings.TrimSpace(cnt))
			return max(n, 1), nil
		case c < 0:
			lo = start + int64(len(line)) + 1
		default:
			hi = mid
		}
	}
	// the first line is never checked by the loop above when lo = 0 and
	// mid moves past it: check it
	if line, _, err := lineAt(0); err == nil {
		if hash, cnt, _ := strings.Cut(line, ":"); strings.EqualFold(hash, want) {
			n, _ := strconv.Atoi(strings.TrimSpace(cnt))
			return max(n, 1), nil
		}
	}
	return 0, nil
}
