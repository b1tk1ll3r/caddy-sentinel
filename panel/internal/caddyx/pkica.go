package caddyx

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Certificate authorities in the global options:
//
//	{
//		skip_install_trust
//		pki {
//			ca <id> {
//				name                  "Firma CA"
//				root_cn               "Firma Root"
//				intermediate_cn       "Firma Intermediate"
//				intermediate_lifetime 365d
//				renewal_window_ratio  0.5
//				maintenance_interval  10m
//				root {
//					cert   /etc/caddy/pki/root.crt
//					key    /etc/caddy/pki/root.key
//					format pem_file
//				}
//				intermediate { … }
//			}
//		}
//	}

// CAKeyPair: root or intermediate from files.
type CAKeyPair struct {
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Format string `json:"format,omitempty"`
}

// CASpec: one "ca" block (all options of Caddy's Caddyfile parser).
type CASpec struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name,omitempty"`
	RootCN               string     `json:"root_cn,omitempty"`
	IntermediateCN       string     `json:"intermediate_cn,omitempty"`
	IntermediateLifetime string     `json:"intermediate_lifetime,omitempty"`
	RenewalWindowRatio   string     `json:"renewal_window_ratio,omitempty"`
	MaintenanceInterval  string     `json:"maintenance_interval,omitempty"`
	Root                 *CAKeyPair `json:"root,omitempty"`
	Intermediate         *CAKeyPair `json:"intermediate,omitempty"`
	// lines the form does not know (comments, future options) – kept
	Extra []string `json:"extra,omitempty"`
	// where it is defined
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// PKIGlobals: the CAs plus the global options around them.
type PKIGlobals struct {
	CAs              []CASpec `json:"cas"`
	SkipInstallTrust bool     `json:"skip_install_trust"`
	LocalCerts       bool     `json:"local_certs"`
}

var reCAID = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

// ValidCAID: ids that work as Caddy CA ids and storage folder names.
func ValidCAID(s string) bool { return reCAID.MatchString(s) && s != "." && s != ".." }

// ---------------------------------------------------------------- line tree

// lnode: one logical line of a Caddyfile block with its nested block.
type lnode struct {
	line     int // 1-based
	toks     []caddyfile.Token
	children []*lnode
	close    int  // line of the closing brace (0: no block)
	odd      bool // brace not at line end, closing brace not alone, …
}

func (n *lnode) name() string {
	if len(n.toks) == 0 {
		return ""
	}
	return n.toks[0].Text
}

// args: the tokens after the name, without a trailing "{".
func (n *lnode) args() []string {
	var out []string
	for i, t := range n.toks {
		if i == 0 {
			continue
		}
		if i == len(n.toks)-1 && t.Text == "{" && !t.Quoted() {
			break
		}
		out = append(out, t.Text)
	}
	return out
}

func (n *lnode) find(name string) *lnode {
	for _, c := range n.children {
		if c.name() == name {
			return c
		}
	}
	return nil
}

// globalTree: the global options block as a line tree (nil: none).
func globalTree(src string) (*lnode, *Block, error) {
	blocks, err := Outline(src)
	if err != nil {
		return nil, nil, err
	}
	var g *Block
	for i := range blocks {
		if blocks[i].Kind == "global" {
			g = &blocks[i]
		}
	}
	if g == nil {
		return nil, nil, nil
	}
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return nil, nil, err
	}
	root := &lnode{line: g.OpenLine, close: g.End}
	stack := []*lnode{root}
	var cur *lnode
	prevLine := -1
	for _, t := range toks {
		if t.Line < g.OpenLine || t.Line > g.End {
			continue
		}
		if t.Line == g.OpenLine && t.Text == "{" && len(stack) == 1 && cur == nil {
			continue // the global block's own brace
		}
		lineStart := t.Line != prevLine
		prevLine = t.Line + t.NumLineBreaks()
		top := stack[len(stack)-1]
		switch {
		case !t.Quoted() && t.Text == "}":
			if len(stack) == 1 {
				continue // end of the global block
			}
			top.close = t.Line
			if !lineStart {
				top.odd = true
			}
			stack = stack[:len(stack)-1]
			cur = nil
		case !t.Quoted() && t.Text == "{" && cur != nil:
			cur.toks = append(cur.toks, t)
			stack = append(stack, cur)
			cur = nil
		default:
			if !lineStart && cur == nil && len(stack) > 1 {
				top.odd = true // something after "{" or "}" on the same line
			}
			if lineStart || cur == nil {
				if cur != nil && len(cur.toks) > 0 && cur.toks[len(cur.toks)-1].Text == "{" {
					cur.odd = true
				}
				cur = &lnode{line: t.Line, toks: []caddyfile.Token{t}}
				top.children = append(top.children, cur)
			} else {
				if cur.close != 0 || (len(cur.toks) > 0 && cur.toks[len(cur.toks)-1].Text == "{") {
					cur.odd = true // something after "{" on the same line
				}
				cur.toks = append(cur.toks, t)
			}
		}
	}
	return root, g, nil
}

// ---------------------------------------------------------------- read

// ReadPKIGlobals reads the CAs (and related global options) of a Caddyfile.
func ReadPKIGlobals(src, file string) (PKIGlobals, error) {
	out := PKIGlobals{CAs: []CASpec{}}
	g, _, err := globalTree(src)
	if err != nil || g == nil {
		return out, err
	}
	lines := strings.Split(src, "\n")
	for _, c := range g.children {
		switch c.name() {
		case "skip_install_trust":
			out.SkipInstallTrust = true
		case "local_certs":
			out.LocalCerts = true
		case "pki":
			for _, ca := range c.children {
				if ca.name() != "ca" {
					continue
				}
				sp := caFromNode(ca, lines)
				sp.File = file
				out.CAs = append(out.CAs, sp)
			}
		}
	}
	return out, nil
}

func caFromNode(ca *lnode, lines []string) (sp CASpec) {
	sp = CASpec{ID: "local", Line: ca.line}
	if a := ca.args(); len(a) > 0 {
		sp.ID = a[0]
	}
	raw := func(n *lnode) []string {
		end := n.line
		if n.close > end {
			end = n.close
		}
		var out []string
		for i := n.line; i <= end && i <= len(lines); i++ {
			out = append(out, strings.TrimSpace(lines[i-1]))
		}
		return out
	}
	keyPair := func(n *lnode) (*CAKeyPair, bool) {
		kp := &CAKeyPair{}
		for _, k := range n.children {
			a := k.args()
			if len(a) != 1 || k.children != nil {
				return nil, false
			}
			switch k.name() {
			case "cert":
				kp.Cert = a[0]
			case "key":
				kp.Key = a[0]
			case "format":
				kp.Format = a[0]
			default:
				return nil, false
			}
		}
		return kp, len(n.args()) == 0
	}
	// comment lines are no tokens: keep them as extra lines
	covered := map[int]bool{}
	for _, o := range ca.children {
		end := o.line
		if o.close > end {
			end = o.close
		}
		for i := o.line; i <= end; i++ {
			covered[i] = true
		}
	}
	var comments []string
	for i := ca.line + 1; i < ca.close && i <= len(lines); i++ {
		if l := strings.TrimSpace(lines[i-1]); !covered[i] && strings.HasPrefix(l, "#") {
			comments = append(comments, l)
		}
	}
	defer func() { sp.Extra = append(sp.Extra, comments...) }()
	for _, o := range ca.children {
		a := o.args()
		known := len(a) == 1 && o.children == nil
		switch o.name() {
		case "name":
			sp.Name = a0(a)
		case "root_cn":
			sp.RootCN = a0(a)
		case "intermediate_cn":
			sp.IntermediateCN = a0(a)
		case "intermediate_lifetime":
			sp.IntermediateLifetime = a0(a)
		case "renewal_window_ratio":
			sp.RenewalWindowRatio = a0(a)
		case "maintenance_interval":
			sp.MaintenanceInterval = a0(a)
		case "root", "intermediate":
			kp, ok := keyPair(o)
			known = ok
			if ok && o.name() == "root" {
				sp.Root = kp
			} else if ok {
				sp.Intermediate = kp
			}
		default:
			known = false
		}
		if !known {
			sp.Extra = append(sp.Extra, raw(o)...)
		}
	}
	return sp
}

func a0(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// ---------------------------------------------------------------- write

// CheckCA validates a CA spec the way Caddy's parser would, with clearer
// messages.
func CheckCA(sp CASpec) error {
	if !ValidCAID(sp.ID) {
		return errors.New("CA-ID: nur Buchstaben, Ziffern, „_“, „-“ und „.“ (höchstens 64 Zeichen)")
	}
	dur := func(label, v string, min int64) error {
		if v == "" {
			return nil
		}
		d, err := caddy.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: ungültige Dauer %q (z. B. 7d, 365d, 12h)", label, v)
		}
		if int64(d) < min {
			return fmt.Errorf("%s: zu kurz", label)
		}
		return nil
	}
	if err := dur("Intermediate-Laufzeit", sp.IntermediateLifetime, int64(1e9*3600)); err != nil {
		return err
	}
	if err := dur("Wartungsintervall", sp.MaintenanceInterval, int64(1e9)); err != nil {
		return err
	}
	if sp.RenewalWindowRatio != "" {
		f, err := strconv.ParseFloat(sp.RenewalWindowRatio, 64)
		if err != nil || f <= 0 || f > 1 {
			return errors.New("Erneuerungsfenster: Zahl zwischen 0 und 1 (z. B. 0.2 = im letzten Fünftel der Laufzeit)")
		}
	}
	for _, x := range []struct {
		label string
		kp    *CAKeyPair
	}{{"Root", sp.Root}, {"Intermediate", sp.Intermediate}} {
		if x.kp == nil {
			continue
		}
		if strings.TrimSpace(x.kp.Cert) == "" || strings.TrimSpace(x.kp.Key) == "" {
			return fmt.Errorf("%s aus Dateien: Zertifikat und Schlüssel angeben", x.label)
		}
		if x.kp.Format != "" && x.kp.Format != "pem_file" {
			return fmt.Errorf("%s: Format %q – Caddy kennt nur pem_file", x.label, x.kp.Format)
		}
	}
	if sp.Intermediate != nil && sp.Root == nil {
		return errors.New("ein Intermediate aus Dateien braucht auch die Root aus Dateien")
	}
	for _, s := range []string{sp.Name, sp.RootCN, sp.IntermediateCN} {
		if strings.ContainsAny(s, "\n\r") {
			return errors.New("Zeilenumbrüche sind in Namen nicht erlaubt")
		}
	}
	return nil
}

// cfQuote quotes a Caddyfile argument when needed.
func cfQuote(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"{}#`\\") {
		return strconv.Quote(s)
	}
	return s
}

func caLines(sp CASpec, ind string) []string {
	head := "ca " + sp.ID + " {"
	out := []string{ind + head}
	add := func(k, v string) {
		if v != "" {
			out = append(out, ind+"\t"+k+" "+cfQuote(v))
		}
	}
	add("name", sp.Name)
	add("root_cn", sp.RootCN)
	add("intermediate_cn", sp.IntermediateCN)
	add("intermediate_lifetime", sp.IntermediateLifetime)
	add("renewal_window_ratio", sp.RenewalWindowRatio)
	add("maintenance_interval", sp.MaintenanceInterval)
	for _, x := range []struct {
		name string
		kp   *CAKeyPair
	}{{"root", sp.Root}, {"intermediate", sp.Intermediate}} {
		if x.kp == nil {
			continue
		}
		out = append(out, ind+"\t"+x.name+" {", ind+"\t\tcert "+cfQuote(x.kp.Cert), ind+"\t\tkey "+cfQuote(x.kp.Key))
		if x.kp.Format != "" {
			out = append(out, ind+"\t\tformat "+x.kp.Format)
		}
		out = append(out, ind+"\t}")
	}
	for _, e := range sp.Extra {
		out = append(out, ind+"\t"+e)
	}
	if len(out) == 1 {
		return []string{ind + "ca " + sp.ID}
	}
	return append(out, ind+"}")
}

func findCA(pki *lnode, id string) *lnode {
	if pki == nil {
		return nil
	}
	for _, c := range pki.children {
		if c.name() != "ca" {
			continue
		}
		cid := "local"
		if a := c.args(); len(a) > 0 {
			cid = a[0]
		}
		if cid == id {
			return c
		}
	}
	return nil
}

func indentOfLine(lines []string, n int) string {
	l := lines[n-1]
	return l[:len(l)-len(strings.TrimLeft(l, " \t"))]
}

func spliceLines(lines []string, from, to int, repl []string) []string {
	out := append([]string(nil), lines[:from-1]...)
	out = append(out, repl...)
	return append(out, lines[to:]...)
}

// SetCA creates (create=true) or replaces the CA block with this id.
func SetCA(src string, sp CASpec, create bool) (string, bool, error) {
	if err := CheckCA(sp); err != nil {
		return src, false, err
	}
	g, gb, err := globalTree(src)
	if err != nil {
		return src, false, err
	}
	lines := strings.Split(src, "\n")
	var pki *lnode
	if g != nil {
		pki = g.find("pki")
		if g.close == gb.OpenLine {
			return src, false, errors.New("die globalen Optionen stehen in einer Zeile – bitte im Editor anpassen")
		}
	}
	if pki != nil && (pki.odd || pki.close == 0) {
		return src, false, errors.New("der pki-Block ist ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	if ca := findCA(pki, sp.ID); ca != nil {
		if create {
			return src, false, fmt.Errorf("CA %s gibt es schon", sp.ID)
		}
		if ca.odd {
			return src, false, errors.New("der Block dieser CA ist ungewöhnlich formatiert – bitte im Editor anpassen")
		}
		end := ca.line
		if ca.close > end {
			end = ca.close
		}
		out := strings.Join(spliceLines(lines, ca.line, end, caLines(sp, indentOfLine(lines, ca.line))), "\n")
		return out, out != src, nil
	}
	if !create {
		return src, false, fmt.Errorf("CA %s steht nicht in den globalen Optionen dieser Caddyfile", sp.ID)
	}
	switch {
	case pki != nil:
		ind := indentOfLine(lines, pki.line) + "\t"
		block := caLines(sp, ind)
		if len(pki.children) > 0 {
			block = append([]string{""}, block...)
		}
		return strings.Join(spliceLines(lines, pki.close, pki.close-1, block), "\n"), true, nil
	case g != nil:
		block := append([]string{"\tpki {"}, caLines(sp, "\t\t")...)
		block = append(block, "\t}")
		if gb.End-1 > gb.OpenLine && strings.TrimSpace(lines[gb.End-2]) != "" {
			block = append([]string{""}, block...)
		}
		return strings.Join(spliceLines(lines, gb.End, gb.End-1, block), "\n"), true, nil
	default:
		block := append([]string{"{", "\tpki {"}, caLines(sp, "\t\t")...)
		block = append(block, "\t}", "}", "")
		return strings.Join(append(block, lines...), "\n"), true, nil
	}
}

// DeleteCA removes the CA block (and an empty pki block).
func DeleteCA(src, id string) (string, bool, error) {
	g, _, err := globalTree(src)
	if err != nil {
		return src, false, err
	}
	var pki *lnode
	if g != nil {
		pki = g.find("pki")
	}
	ca := findCA(pki, id)
	if ca == nil {
		return src, false, nil
	}
	if pki.odd || ca.odd {
		return src, false, errors.New("der pki-Block ist ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	lines := strings.Split(src, "\n")
	from, to := ca.line, ca.line
	if ca.close > to {
		to = ca.close
	}
	if len(pki.children) == 1 {
		from, to = pki.line, pki.close
	}
	// a blank line left behind before the removed block
	if from > 1 && strings.TrimSpace(lines[from-2]) == "" && (to >= len(lines) || strings.TrimSpace(lines[to]) == "" || strings.TrimSpace(lines[to]) == "}") {
		from--
	}
	return strings.Join(spliceLines(lines, from, to, nil), "\n"), true, nil
}

// SetGlobalFlag adds or removes a global option without arguments
// (skip_install_trust, local_certs …).
func SetGlobalFlag(src, name string, on bool) (string, bool, error) {
	g, gb, err := globalTree(src)
	if err != nil {
		return src, false, err
	}
	lines := strings.Split(src, "\n")
	var cur *lnode
	if g != nil {
		cur = g.find(name)
	}
	switch {
	case on && cur != nil, !on && cur == nil:
		return src, false, nil
	case !on:
		if len(cur.toks) != 1 || cur.children != nil {
			return src, false, fmt.Errorf("%s hat Argumente – bitte im Editor anpassen", name)
		}
		return strings.Join(spliceLines(lines, cur.line, cur.line, nil), "\n"), true, nil
	case g != nil:
		if g.close == gb.OpenLine {
			return src, false, errors.New("die globalen Optionen stehen in einer Zeile – bitte im Editor anpassen")
		}
		return strings.Join(spliceLines(lines, gb.OpenLine+1, gb.OpenLine, []string{"\t" + name}), "\n"), true, nil
	default:
		return strings.Join(append([]string{"{", "\t" + name, "}", ""}, lines...), "\n"), true, nil
	}
}

// CAReferences lists where a Caddyfile uses CA id outside its definition:
// "ca <id>" in sites (tls issuer, acme_server) and "intermediate <id>" in
// the global sentinel_pki option.
func CAReferences(src, id string) []string {
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return nil
	}
	_, gb, _ := globalTree(src)
	var out []string
	for i := 0; i+1 < len(toks); i++ {
		t, n := toks[i], toks[i+1]
		if n.Line != t.Line || n.Text != id {
			continue
		}
		inGlobal := gb != nil && t.Line >= gb.OpenLine && t.Line <= gb.End
		switch {
		case t.Text == "ca" && !inGlobal:
			out = append(out, fmt.Sprintf("Zeile %d: ca %s", t.Line, id))
		case t.Text == "intermediate" && inGlobal && (i+2 >= len(toks) || toks[i+2].Line != t.Line || toks[i+2].Text == "{"):
			// "intermediate <id> {" in sentinel_pki; pki › ca › intermediate { cert … } has no id
			out = append(out, fmt.Sprintf("Zeile %d: sentinel_pki › intermediate %s", t.Line, id))
		}
	}
	return out
}
