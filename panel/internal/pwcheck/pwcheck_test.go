package pwcheck

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestCommon(t *testing.T) {
	if Count() < 200000 {
		t.Fatalf("count %d", Count())
	}
	for _, pw := range []string{"1234567890", "qwertzuiop", "Passwort123", "PASSWORD123"} {
		if !IsCommon(pw) {
			t.Errorf("%s not common", pw)
		}
	}
	for _, pw := range []string{"Tr0ub4dor&3-Pferd-Batterie", "x7#kQ9!vLm2@pZ"} {
		if IsCommon(pw) {
			t.Errorf("%s common", pw)
		}
	}
}

func TestCheckWordsUser(t *testing.T) {
	c := Default()
	c.Words = []string{"Firma", "xy"}
	cases := map[string]bool{
		"Fırma-Sommer-7781":  true, // dotless i: not folded → allowed
		"F1rm4-Sommer-7781":  false,
		"meinFIRMApasswort":  false,
		"max.mustermann-99!": false,
		"Mustermann#Garten7": false,
		"Garten#Haus#Boot#7": true,
	}
	for pw, ok := range cases {
		err := Check(context.Background(), c, pw, "CORP\\max.mustermann", nil, nil)
		if (err == nil) != ok {
			t.Errorf("%q: err=%v, want ok=%v", pw, err, ok)
		}
	}
}

func sha(pw string) string {
	h := sha1.Sum([]byte(pw))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

func TestRange(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.Header.Get("Add-Padding") != "true" {
			t.Error("no padding header")
		}
		h := sha("Leaked-Password-42")
		fmt.Fprintf(w, "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n%s:4711\r\nFFFF0000000000000000000000000000000:0\r\n", h[5:])
	}))
	defer srv.Close()
	c := Default()
	c.HIBP, c.HIBPURL = "online", srv.URL+"/range"
	err := Check(context.Background(), c, "Leaked-Password-42", "u", srv.Client(), nil)
	if err == nil || !strings.Contains(err.Error(), "4.711") {
		t.Fatalf("leaked: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/range/"+sha("Leaked-Password-42")[:5]) {
		t.Errorf("path %s", gotPath)
	}
	if err := Check(context.Background(), c, "Not-Leaked-Garden-99", "u", srv.Client(), nil); err != nil {
		t.Errorf("not leaked: %v", err)
	}
	// unreachable: accepted with warning, or refused with FailClosed
	c.HIBPURL = "http://127.0.0.1:1/range/"
	warned := false
	if err := Check(context.Background(), c, "Not-Leaked-Garden-99", "u", nil, func(error) { warned = true }); err != nil || !warned {
		t.Errorf("fail open: %v %v", err, warned)
	}
	c.FailClosed = true
	if err := Check(context.Background(), c, "Not-Leaked-Garden-99", "u", nil, nil); err == nil {
		t.Error("fail closed accepted")
	}
}

func TestFile(t *testing.T) {
	var lines []string
	for i := 0; i < 5000; i++ {
		lines = append(lines, fmt.Sprintf("%s:%d", sha(fmt.Sprintf("pw-%d", i)), i+1))
	}
	sort.Strings(lines)
	p := filepath.Join(t.TempDir(), "pwned.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i += 7 {
		n, err := fileCount(p, fmt.Sprintf("pw-%d", i))
		if err != nil || n != i+1 {
			t.Fatalf("pw-%d: %d %v", i, n, err)
		}
	}
	// first and last line
	first, _, _ := strings.Cut(lines[0], ":")
	last, _, _ := strings.Cut(lines[len(lines)-1], ":")
	for _, h := range []string{first, last} {
		found := false
		for i := 0; i < 5000; i++ {
			if sha(fmt.Sprintf("pw-%d", i)) == h {
				n, _ := fileCount(p, fmt.Sprintf("pw-%d", i))
				found = n > 0
			}
		}
		if !found {
			t.Errorf("edge line %s not found", h)
		}
	}
	if n, err := fileCount(p, "not-in-file"); err != nil || n != 0 {
		t.Errorf("absent: %d %v", n, err)
	}
}

// Audit M-17: answers that are no valid range list are errors – with
// FailClosed the password is refused, never "0 hits".
func TestRangeStrict(t *testing.T) {
	big := strings.Repeat("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n", maxRangeBody/38+10)
	for name, body := range map[string]string{
		"html":      "<html><body>Login</body></html>",
		"empty":     "",
		"bad count": "0018A45C4D1DEF81644B54AB7F969B88D65:abc\r\n",
		"negative":  "0018A45C4D1DEF81644B54AB7F969B88D65:-3\r\n",
		"short":     "0018A45C4D1DEF81644B:1\r\n",
		"too big":   big,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		c := Default()
		c.HIBP, c.HIBPURL, c.FailClosed = "online", srv.URL, true
		if err := Check(context.Background(), c, "Not-Leaked-Garden-99", "u", srv.Client(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
	// a valid padded answer without the hash: no hit
	if n, err := parseRange(strings.NewReader("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"), "ABCDEABCDEABCDEABCDEABCDEABCDEABCDE"); err != nil || n != 0 {
		t.Errorf("valid answer: %d %v", n, err)
	}
}

func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	var lines []string
	for i := 0; i < 500; i++ {
		lines = append(lines, fmt.Sprintf("%s:%d", sha(fmt.Sprintf("x%d", i)), i))
	}
	sort.Strings(lines)
	_ = os.WriteFile(good, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if err := CheckFile(good); err != nil {
		t.Errorf("good file: %v", err)
	}
	bad := filepath.Join(dir, "bad.txt")
	sort.Sort(sort.Reverse(sort.StringSlice(lines)))
	_ = os.WriteFile(bad, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if err := CheckFile(bad); err == nil {
		t.Error("unsorted file accepted")
	}
	junk := filepath.Join(dir, "junk.txt")
	_ = os.WriteFile(junk, []byte(strings.Repeat("hello world\n", 100)), 0o600)
	if err := CheckFile(junk); err == nil {
		t.Error("junk accepted")
	}
}
