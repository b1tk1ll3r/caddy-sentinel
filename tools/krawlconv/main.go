// krawlconv converts the YARA web rules of Krawl (MIT licence,
// https://github.com/BlessedRebuS/Krawl) into the rule file Caddy Sentinel
// embeds (panel/internal/webrules/krawl.json.gz).
//
//	git clone --depth 1 https://github.com/BlessedRebuS/Krawl /tmp/krawl
//	go run . -rules /tmp/krawl/rules -commit $(git -C /tmp/krawl rev-parse HEAD) \
//	   -out ../../panel/internal/webrules/krawl.json.gz
//
// Sentinel has no YARA engine. Only the subset Krawl's web rules use is
// taken: literal and regular-expression strings, and conditions built from
// scan_target, http_method, header_name, single strings, "any of (…)",
// "any of them", "true", "and", "or" and parentheses. Rules with other
// constructs (hex strings only, counts, offsets, "not", "all of") and
// regular expressions RE2 does not support are skipped and listed.
package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Rule file format (read by panel/internal/webrules).
type File struct {
	Source    string `json:"source"`
	Commit    string `json:"commit"`
	License   string `json:"license"`
	Converted string `json:"converted"`
	Rules     []Rule `json:"rules"`
}

type Rule struct {
	ID   string `json:"id"`
	Type string `json:"type"`           // Krawl attack_type
	Cat  string `json:"cat"`            // exploit | attack | probe | scanner
	Sev  int    `json:"sev"`            // 1..10
	Conf string `json:"conf,omitempty"` // high | medium | low
	CVE  string `json:"cve,omitempty"`
	Desc string `json:"desc"`
	// Benign: normal traffic matches too (e.g. real logins) – label only.
	Benign  bool           `json:"benign,omitempty"`
	MITRE   string         `json:"mitre,omitempty"`
	Strings map[string]Str `json:"strings"`
	Expr    *Node          `json:"expr"`
}

type Str struct {
	Kind string `json:"k"` // l = literal, r = regexp
	V    string `json:"v"`
	CI   bool   `json:"ci,omitempty"` // case-insensitive
}

// Node of a condition: and/or (Args), target (V = path|query|body|header|
// user_agent), method (V), header (V = header name), str (V = $id), any
// (Set = patterns like "$path*", or ["*"] for "them"), true.
type Node struct {
	Op   string   `json:"op"`
	V    string   `json:"v,omitempty"`
	Set  []string `json:"set,omitempty"`
	Args []*Node  `json:"args,omitempty"`
}

var (
	ruleRe   = regexp.MustCompile(`(?ms)^rule\s+(\w+)[^{]*\{(.*?)\n\}`)
	metaRe   = regexp.MustCompile(`(?m)^\s+(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(\d+))\s*$`)
	stringRe = regexp.MustCompile(`(?m)^\s+(\$\w*)\s*=\s*("(?:[^"\\]|\\.)*"|/(?:[^/\\\n]|\\.)*/[is]*|\{[^}]*\})\s*(.*?)\s*$`)
)

func main() {
	dir := flag.String("rules", "", "Krawl rules directory")
	out := flag.String("out", "krawl.json.gz", "output file")
	commit := flag.String("commit", "", "Krawl commit")
	flag.Parse()
	files, _ := filepath.Glob(filepath.Join(*dir, "*.yar"))
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "no .yar files in", *dir)
		os.Exit(2)
	}
	sort.Strings(files)
	f := File{Source: "https://github.com/BlessedRebuS/Krawl", Commit: *commit, License: "MIT, Copyright (c) 2025 Patrick Di Fazio",
		Converted: time.Now().UTC().Format("2006-01-02")}
	skipped := map[string][]string{}
	seen := map[string]bool{}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		cat := category(filepath.Base(path))
		for _, m := range ruleRe.FindAllStringSubmatch(string(b), -1) {
			r, why := convert(m[1], m[2], cat)
			if r == nil {
				skipped[why] = append(skipped[why], m[1])
				continue
			}
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			f.Rules = append(f.Rules, *r)
		}
	}
	w, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	gz, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
	enc := json.NewEncoder(gz)
	if err := enc.Encode(f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	gz.Close()
	w.Close()
	n := 0
	for _, v := range skipped {
		n += len(v)
	}
	fmt.Printf("%d rules converted, %d skipped\n", len(f.Rules), n)
	keys := make([]string, 0, len(skipped))
	for k := range skipped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ex := skipped[k]
		if len(ex) > 4 {
			ex = ex[:4]
		}
		fmt.Printf("  %-40s %4d  (%s)\n", k, len(skipped[k]), strings.Join(ex, ", "))
	}
}

func category(file string) string {
	switch {
	case strings.HasPrefix(file, "cve_"), file == "vulnerabilities.yar":
		return "exploit"
	case file == "recon.yar", file == "exposures.yar":
		return "probe"
	case file == "user_agents.yar":
		return "scanner"
	default: // web_attacks, exploits, webshells, deserialization …
		return "attack"
	}
}

func convert(name, body, cat string) (*Rule, string) {
	si := strings.Index(body, "strings:")
	ci := strings.Index(body, "condition:")
	if si < 0 || ci < 0 || ci < si {
		return nil, "no strings/condition"
	}
	meta := map[string]string{}
	for _, m := range metaRe.FindAllStringSubmatch(body[:si], -1) {
		v := m[2]
		if m[3] != "" {
			v = m[3]
		}
		meta[m[1]] = unescape(v)
	}
	r := &Rule{ID: name, Type: meta["attack_type"], Cat: cat, Conf: meta["confidence"], CVE: meta["cve"], Desc: meta["description"],
		MITRE: meta["mitre_attack"], Strings: map[string]Str{}}
	if r.Type == "" {
		r.Type = name
	}
	switch t := r.Type; {
	case strings.HasSuffix(t, "_ua") || strings.Contains(t, "user_agent"):
		r.Cat = "scanner"
	case strings.Contains(t, "probe") || strings.HasSuffix(t, "_enum") || strings.HasSuffix(t, "_exposure"):
		if r.Cat != "exploit" || strings.HasSuffix(t, "_probe") {
			r.Cat = "probe"
		}
	}
	r.Sev, _ = strconv.Atoi(meta["severity"])
	if r.Sev <= 0 {
		r.Sev = 5
	}
	// rules that match ordinary traffic as well: label only, never scored
	fp := strings.ToLower(meta["false_positives"])
	if strings.HasPrefix(fp, "real users") || r.Type == "login_attempt" {
		r.Benign = true
	}
	for _, m := range stringRe.FindAllStringSubmatch(body[si:ci], -1) {
		id, val, mods := m[1], m[2], " "+m[3]+" "
		ciFlag := strings.Contains(mods, " nocase ")
		if strings.Contains(mods, " base64") || strings.Contains(mods, " xor") ||
			(strings.Contains(mods, " wide ") && !strings.Contains(mods, " ascii ")) {
			continue // encodings HTTP request lines do not carry
		}
		switch val[0] {
		case '"':
			lit, ok := yaraLiteral(val[1 : len(val)-1])
			if !ok || lit == "" {
				continue
			}
			r.Strings[id] = Str{Kind: "l", V: lit, CI: ciFlag}
		case '/':
			end := strings.LastIndexByte(val, '/')
			pat, flags := val[1:end], val[end+1:]
			if strings.Contains(flags, "i") {
				ciFlag = true
			}
			pat = strings.ReplaceAll(pat, `\/`, `/`)
			if strings.Contains(flags, "s") {
				pat = "(?s)" + pat
			}
			if _, err := regexp.Compile(pat); err != nil {
				continue // RE2 cannot (backreferences, lookarounds)
			}
			r.Strings[id] = Str{Kind: "r", V: pat, CI: ciFlag}
		default:
			continue // hex strings
		}
	}
	if len(r.Strings) == 0 {
		return nil, "no usable strings"
	}
	cond := body[ci+len("condition:"):]
	cond = strings.Join(strings.Fields(cond), " ")
	toks, err := lex(cond)
	if err != nil {
		return nil, "condition: " + err.Error()
	}
	p := &parser{toks: toks}
	n, err := p.expr()
	if err != nil || p.pos != len(p.toks) {
		if err == nil {
			err = fmt.Errorf("trailing %q", p.toks[p.pos])
		}
		return nil, "condition: " + firstWord(err.Error())
	}
	n = simplify(n, r.Strings)
	if n == nil || !usable(n) {
		return nil, "only body/header targets"
	}
	r.Expr = n
	return r, ""
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, " \""); i > 0 {
		return s[:i]
	}
	return s
}

// yaraLiteral decodes the escapes YARA text strings allow.
func yaraLiteral(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		switch s[i] {
		case '\\', '"':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'x':
			if i+3 > len(s) {
				return "", false
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			b.WriteByte(byte(v))
			i += 2
		default:
			return "", false
		}
	}
	return b.String(), true
}

func unescape(s string) string {
	if v, ok := yaraLiteral(s); ok {
		return v
	}
	return s
}

// ---------------------------------------------------------------- condition

type tok struct{ k, v string } // k: id, var, str, op ( ) , ==

func lex(s string) ([]tok, error) {
	var out []tok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ':
			i++
		case c == '(' || c == ')' || c == ',':
			out = append(out, tok{string(c), string(c)})
			i++
		case c == '=' && i+1 < len(s) && s[i+1] == '=':
			out = append(out, tok{"==", "=="})
			i += 2
		case c == '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("open string")
			}
			out = append(out, tok{"str", s[i+1 : j]})
			i = j + 1
		case c == '$':
			j := i + 1
			for j < len(s) && (isWord(s[j]) || s[j] == '*') {
				j++
			}
			out = append(out, tok{"var", s[i:j]})
			i = j
		case isWord(c):
			j := i
			for j < len(s) && isWord(s[j]) {
				j++
			}
			out = append(out, tok{"id", s[i:j]})
			i = j
		default:
			return nil, fmt.Errorf("unsupported %q", string(c))
		}
	}
	return out, nil
}

func isWord(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

type parser struct {
	toks []tok
	pos  int
}

func (p *parser) peek() tok {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return tok{}
}

func (p *parser) next() tok { t := p.peek(); p.pos++; return t }

func (p *parser) expr() (*Node, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	args := []*Node{l}
	for p.peek() == (tok{"id", "or"}) {
		p.next()
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		args = append(args, r)
	}
	if len(args) == 1 {
		return l, nil
	}
	return &Node{Op: "or", Args: args}, nil
}

func (p *parser) and() (*Node, error) {
	l, err := p.atom()
	if err != nil {
		return nil, err
	}
	args := []*Node{l}
	for p.peek() == (tok{"id", "and"}) {
		p.next()
		r, err := p.atom()
		if err != nil {
			return nil, err
		}
		args = append(args, r)
	}
	if len(args) == 1 {
		return l, nil
	}
	return &Node{Op: "and", Args: args}, nil
}

func (p *parser) atom() (*Node, error) {
	t := p.next()
	switch {
	case t.k == "(":
		n, err := p.expr()
		if err != nil {
			return nil, err
		}
		if p.next().k != ")" {
			return nil, fmt.Errorf("missing )")
		}
		return n, nil
	case t.k == "var":
		if strings.Contains(t.v, "*") {
			return nil, fmt.Errorf("bare wildcard")
		}
		return &Node{Op: "str", V: t.v}, nil
	case t.k == "id" && t.v == "true":
		return &Node{Op: "true"}, nil
	case t.k == "id" && (t.v == "scan_target" || t.v == "http_method" || t.v == "header_name"):
		if p.next().k != "==" {
			return nil, fmt.Errorf("expected ==")
		}
		v := p.next()
		if v.k != "str" {
			return nil, fmt.Errorf("expected string")
		}
		op := map[string]string{"scan_target": "target", "http_method": "method", "header_name": "header"}[t.v]
		val := v.v
		if op == "method" {
			val = strings.ToUpper(val)
		} else {
			val = strings.ToLower(val)
		}
		return &Node{Op: op, V: val}, nil
	case t.k == "id" && t.v == "any":
		if p.next() != (tok{"id", "of"}) {
			return nil, fmt.Errorf("expected of")
		}
		if p.peek() == (tok{"id", "them"}) {
			p.next()
			return &Node{Op: "any", Set: []string{"*"}}, nil
		}
		if p.next().k != "(" {
			return nil, fmt.Errorf("expected (")
		}
		var set []string
		for {
			v := p.next()
			if v.k != "var" {
				return nil, fmt.Errorf("expected $var")
			}
			set = append(set, v.v)
			if n := p.next(); n.k == ")" {
				break
			} else if n.k != "," {
				return nil, fmt.Errorf("expected ,")
			}
		}
		return &Node{Op: "any", Set: set}, nil
	}
	return nil, fmt.Errorf("unsupported %s", t.v)
}

// simplify drops references to skipped strings and constant branches.
// nil means "never true".
func simplify(n *Node, strs map[string]Str) *Node {
	switch n.Op {
	case "str":
		if _, ok := strs[n.V]; !ok {
			return nil
		}
		return n
	case "any":
		var set []string
		for id := range strs {
			for _, pat := range n.Set {
				if pat == "*" || id == pat || (strings.HasSuffix(pat, "*") && strings.HasPrefix(id, strings.TrimSuffix(pat, "*"))) {
					set = append(set, id)
					break
				}
			}
		}
		if len(set) == 0 {
			return nil
		}
		sort.Strings(set)
		return &Node{Op: "any", Set: set} // resolved: exact ids
	case "and":
		var args []*Node
		for _, a := range n.Args {
			s := simplify(a, strs)
			if s == nil {
				return nil
			}
			if s.Op != "true" {
				args = append(args, s)
			}
		}
		if len(args) == 0 {
			return &Node{Op: "true"}
		}
		if len(args) == 1 {
			return args[0]
		}
		return &Node{Op: "and", Args: args}
	case "or":
		var args []*Node
		for _, a := range n.Args {
			s := simplify(a, strs)
			if s == nil {
				continue
			}
			if s.Op == "true" {
				return s
			}
			args = append(args, s)
		}
		if len(args) == 0 {
			return nil
		}
		if len(args) == 1 {
			return args[0]
		}
		return &Node{Op: "or", Args: args}
	}
	return n
}

// usable: some branch can be true for a field Sentinel sees (path, query,
// user agent).
func usable(n *Node) bool {
	return reach(n, "path") || reach(n, "query") || reach(n, "user_agent") || reachHeaderUA(n)
}

func reach(n *Node, target string) bool {
	switch n.Op {
	case "target":
		return n.V == target
	case "header":
		return false
	case "and":
		for _, a := range n.Args {
			if !reach(a, target) && !neutral(a) {
				return false
			}
		}
		return true
	case "or":
		for _, a := range n.Args {
			if reach(a, target) {
				return true
			}
		}
		return false
	}
	return neutral(n)
}

// neutral: does not constrain the target.
func neutral(n *Node) bool {
	switch n.Op {
	case "str", "any", "true", "method":
		return true
	case "and":
		for _, a := range n.Args {
			if !neutral(a) {
				return false
			}
		}
		return true
	case "or":
		for _, a := range n.Args {
			if neutral(a) {
				return true
			}
		}
	}
	return false
}

func reachHeaderUA(n *Node) bool {
	switch n.Op {
	case "and":
		hasTarget, hasName := false, false
		for _, a := range n.Args {
			if a.Op == "target" && a.V == "header" {
				hasTarget = true
			} else if a.Op == "header" && a.V == "user-agent" {
				hasName = true
			} else if a.Op == "target" || a.Op == "header" {
				return false
			}
		}
		return hasTarget && hasName
	case "or":
		for _, a := range n.Args {
			if reachHeaderUA(a) {
				return true
			}
		}
	}
	return false
}
