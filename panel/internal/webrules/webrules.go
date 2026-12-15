// Package webrules names web attacks: requests are matched against the
// web rules of Krawl (https://github.com/BlessedRebuS/Krawl, MIT licence),
// converted by tools/krawlconv. About 3,100 rules cover CVE exploits,
// webshells, path traversal, injections, exposure probes (.env, .git, cloud
// credentials) and scanner user agents.
//
// Matching uses only the request line and the user agent (Sentinel's
// telemetry has no bodies or other headers). A prefilter (Aho-Corasick over
// one literal every string must contain) keeps a request to a few
// microseconds; only rules whose literal occurs are evaluated.
package webrules

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"io"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
)

//go:embed krawl.json.gz
var krawlGz []byte

// Rule is one converted rule.
type Rule struct {
	ID      string         `json:"id"`
	Type    string         `json:"type"`
	Cat     string         `json:"cat"` // exploit | attack | probe | scanner
	Sev     int            `json:"sev"`
	Conf    string         `json:"conf,omitempty"`
	CVE     string         `json:"cve,omitempty"`
	Desc    string         `json:"desc"`
	Benign  bool           `json:"benign,omitempty"`
	MITRE   string         `json:"mitre,omitempty"`
	Strings map[string]str `json:"strings"`
	Expr    *node          `json:"expr"`

	strs map[string]int // string id -> index in Engine.strs
}

type str struct {
	Kind string `json:"k"`
	V    string `json:"v"`
	CI   bool   `json:"ci,omitempty"`
}

type node struct {
	Op   string   `json:"op"`
	V    string   `json:"v,omitempty"`
	Set  []string `json:"set,omitempty"`
	Args []*node  `json:"args,omitempty"`
}

type file struct {
	Source    string `json:"source"`
	Commit    string `json:"commit"`
	License   string `json:"license"`
	Converted string `json:"converted"`
	Rules     []Rule `json:"rules"`
}

// compiled string
type cstr struct {
	lit   string // literal (kind l), lower-cased when ci
	ci    bool
	re    *regexp.Regexp
	pre   []string // required lower-case literals, one of them occurs (nil = none)
	rules []int
}

// Engine holds the compiled rules.
type Engine struct {
	Source, Commit, License, Converted string
	rules                              []*Rule
	byID                               map[string]*Rule
	strs                               []cstr
	ac                                 *automaton
	litStr                             []int
	always                             []int // rules with a string without prefilter literal
}

var (
	once sync.Once
	def  *Engine
)

// Default returns the embedded rule set (compiled on first use).
func Default() *Engine {
	once.Do(func() {
		e, err := Load(krawlGz)
		if err != nil {
			e = &Engine{byID: map[string]*Rule{}, ac: buildAutomaton(nil)}
			defErr = err
		}
		def = e
	})
	return def
}

var defErr error

// DefaultError reports why the embedded rule set could not be loaded (nil
// if it was) – the panel warns instead of failing silently (audit M-11).
func DefaultError() error {
	Default()
	return defErr
}

// Load compiles a rule file (gzip JSON).
func Load(gz []byte) (*Engine, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	e := &Engine{Source: f.Source, Commit: f.Commit, License: f.License, Converted: f.Converted, byID: map[string]*Rule{}}
	var lits []string
	var litStr []int // literal -> string index
	alwaysSet := map[int]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.Expr == nil {
			continue
		}
		ri := len(e.rules)
		r.strs = map[string]int{}
		ok := true
		for id, s := range r.Strings {
			c := cstr{ci: s.CI}
			switch s.Kind {
			case "l":
				c.lit = s.V
				if s.CI {
					c.lit = strings.ToLower(s.V)
				}
				c.pre = []string{strings.ToLower(s.V)}
			case "r":
				pat := s.V
				if s.CI {
					pat = "(?i)" + pat
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					ok = false
					break
				}
				c.re = re
				c.pre = requiredLiterals(s.V)
			default:
				continue
			}
			if quality(c.pre) < 3 {
				c.pre = nil
				alwaysSet[ri] = true
			}
			c.rules = []int{ri}
			si := len(e.strs)
			r.strs[id] = si
			e.strs = append(e.strs, c)
			for _, l := range c.pre {
				lits = append(lits, l)
				litStr = append(litStr, si)
			}
		}
		if !ok || len(r.strs) == 0 {
			// drop the strings again
			for _, si := range r.strs {
				e.strs[si].pre = nil
				e.strs[si].rules = nil
			}
			delete(alwaysSet, ri)
			continue
		}
		e.rules = append(e.rules, r)
		e.byID[r.ID] = r
	}
	for ri := range alwaysSet {
		e.always = append(e.always, ri)
	}
	sort.Ints(e.always)
	e.ac = buildAutomaton(lits)
	e.litStr = litStr
	return e, nil
}

// Count returns the number of rules.
func (e *Engine) Count() int { return len(e.rules) }

// ByType returns the rules of an attack type.
func (e *Engine) ByType(t string) []*Rule {
	var out []*Rule
	for _, r := range e.rules {
		if r.Type == t {
			out = append(out, r)
		}
	}
	return out
}

// Rule returns a rule by id.
func (e *Engine) Rule(id string) *Rule { return e.byID[id] }

// Request is what a rule sees.
type Request struct {
	Method, Path, Query, UA string
}

type evalCtx struct {
	target, field, method string
	cand                  map[int]bool // string index -> prefilter hit in this field
}

// Match returns the rules a request matches, most severe first (at most
// max, 0 = all).
func (e *Engine) Match(q Request, max int) []*Rule {
	if e == nil || len(e.rules) == 0 {
		return nil
	}
	if len(q.Path) > 4096 {
		q.Path = q.Path[:4096]
	}
	if len(q.Query) > 4096 {
		q.Query = q.Query[:4096]
	}
	if len(q.UA) > 1024 {
		q.UA = q.UA[:1024]
	}
	q.Method = strings.ToUpper(q.Method)
	fields := [3]string{q.Path, q.Query, q.UA}
	var cands [3]map[int]bool
	ruleSet := map[int]bool{}
	for i, f := range fields {
		cands[i] = map[int]bool{}
		if f == "" {
			continue
		}
		e.ac.scan(strings.ToLower(f), func(li int) {
			si := e.litStr[li]
			cands[i][si] = true
			for _, ri := range e.strs[si].rules {
				ruleSet[ri] = true
			}
		})
	}
	for _, ri := range e.always {
		ruleSet[ri] = true
	}
	if len(ruleSet) == 0 {
		return nil
	}
	ctxs := []evalCtx{
		{target: "path", field: q.Path, method: q.Method, cand: cands[0]},
		{target: "query", field: q.Query, method: q.Method, cand: cands[1]},
		{target: "user_agent", field: q.UA, method: q.Method, cand: cands[2]},
		{target: "header", field: q.UA, method: q.Method, cand: cands[2]},
	}
	var out []*Rule
	ids := make([]int, 0, len(ruleSet))
	for ri := range ruleSet {
		ids = append(ids, ri)
	}
	sort.Ints(ids)
	for _, ri := range ids {
		r := e.rules[ri]
		for i := range ctxs {
			if ctxs[i].field == "" {
				continue
			}
			if e.eval(r, r.Expr, &ctxs[i]) {
				out = append(out, r)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Benign != out[j].Benign {
			return !out[i].Benign
		}
		if catRank(out[i].Cat) != catRank(out[j].Cat) {
			return catRank(out[i].Cat) < catRank(out[j].Cat)
		}
		return out[i].Sev > out[j].Sev
	})
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func catRank(c string) int {
	switch c {
	case "exploit":
		return 0
	case "attack":
		return 1
	case "probe":
		return 2
	}
	return 3
}

func (e *Engine) eval(r *Rule, n *node, c *evalCtx) bool {
	switch n.Op {
	case "true":
		return true
	case "target":
		return n.V == c.target
	case "method":
		return n.V == c.method
	case "header":
		return c.target == "header" && n.V == "user-agent"
	case "str":
		return e.strMatch(r, n.V, c)
	case "any":
		for _, id := range n.Set {
			if e.strMatch(r, id, c) {
				return true
			}
		}
		return false
	case "and":
		for _, a := range n.Args {
			if !e.eval(r, a, c) {
				return false
			}
		}
		return true
	case "or":
		for _, a := range n.Args {
			if e.eval(r, a, c) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) strMatch(r *Rule, id string, c *evalCtx) bool {
	si, ok := r.strs[id]
	if !ok {
		return false
	}
	s := &e.strs[si]
	if s.pre != nil && !c.cand[si] {
		return false
	}
	if s.re != nil {
		return s.re.MatchString(c.field)
	}
	if s.ci {
		return strings.Contains(strings.ToLower(c.field), s.lit)
	}
	return strings.Contains(c.field, s.lit)
}

// requiredLiterals returns lower-case literals of which every match of the
// regular expression contains at least one, or nil.
func requiredLiterals(pat string) []string {
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return nil
	}
	set := must(re.Simplify())
	for i := range set {
		set[i] = strings.ToLower(set[i])
	}
	return set
}

// requiredLiteral: the single best literal (tests).
func requiredLiteral(pat string) string {
	set := requiredLiterals(pat)
	if len(set) != 1 {
		return ""
	}
	return set[0]
}

func quality(set []string) int {
	if len(set) == 0 {
		return 0
	}
	q := 1 << 30
	for _, s := range set {
		q = min(q, len(s))
	}
	return q
}

func must(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return must(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return must(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			m := must(s)
			if len(m) == 0 {
				return nil
			}
			out = append(out, m...)
		}
		if len(out) > 16 {
			return nil
		}
		return out
	case syntax.OpConcat:
		var best []string
		cur := ""
		flush := func() {
			if cur != "" && len(cur) > quality(best) {
				best = []string{cur}
			}
			cur = ""
		}
		for _, s := range re.Sub {
			if s.Op == syntax.OpLiteral {
				cur += string(s.Rune)
				continue
			}
			flush()
			if m := must(s); quality(m) > quality(best) {
				best = m
			}
		}
		flush()
		return best
	}
	return nil
}

// ---------------------------------------------------------------- Aho-Corasick

// automaton is a sparse Aho-Corasick automaton over bytes (the literals are
// short; a dense table would need a kilobyte per state).
type automaton struct {
	edges [][]edge // sorted by byte
	fail  []int32
	out   [][]int32 // pattern indexes ending in a state (incl. via fail)
}

type edge struct {
	c byte
	n int32
}

func (a *automaton) child(s int32, c byte) int32 {
	es := a.edges[s]
	lo, hi := 0, len(es)
	for lo < hi {
		m := (lo + hi) / 2
		switch {
		case es[m].c == c:
			return es[m].n
		case es[m].c < c:
			lo = m + 1
		default:
			hi = m
		}
	}
	return -1
}

func buildAutomaton(pats []string) *automaton {
	a := &automaton{edges: [][]edge{nil}, fail: []int32{0}, out: [][]int32{nil}}
	for pi, p := range pats {
		if p == "" {
			continue
		}
		s := int32(0)
		for i := 0; i < len(p); i++ {
			n := a.child(s, p[i])
			if n < 0 {
				n = int32(len(a.edges))
				a.edges = append(a.edges, nil)
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
				es := append(a.edges[s], edge{p[i], n})
				sort.Slice(es, func(x, y int) bool { return es[x].c < es[y].c })
				a.edges[s] = es
			}
			s = n
		}
		a.out[s] = append(a.out[s], int32(pi))
	}
	queue := []int32{}
	for _, e := range a.edges[0] {
		a.fail[e.n] = 0
		queue = append(queue, e.n)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, e := range a.edges[s] {
			f := a.fail[s]
			for {
				if n := a.child(f, e.c); n >= 0 {
					a.fail[e.n] = n
					break
				}
				if f == 0 {
					a.fail[e.n] = 0
					break
				}
				f = a.fail[f]
			}
			a.out[e.n] = append(a.out[e.n], a.out[a.fail[e.n]]...)
			queue = append(queue, e.n)
		}
	}
	return a
}

func (a *automaton) scan(text string, hit func(int)) {
	s := int32(0)
	var seen map[int32]bool
	for i := 0; i < len(text); i++ {
		c := text[i]
		for {
			if n := a.child(s, c); n >= 0 {
				s = n
				break
			}
			if s == 0 {
				break
			}
			s = a.fail[s]
		}
		for _, p := range a.out[s] {
			if seen == nil {
				seen = map[int32]bool{}
			}
			if !seen[p] {
				seen[p] = true
				hit(int(p))
			}
		}
	}
}
