package caddyx

import (
	"errors"
	"fmt"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Intermediates with revocation information: the global option
//
//	{
//		sentinel_pki {
//			intermediate <ca> {
//				pki_url http://cdp.firma.lan
//				crl
//				ca_issuers
//			}
//		}
//	}
//
// lets the Caddy module renew the CA's intermediates itself, with CRL/OCSP
// of the root and AIA.

type interScan struct {
	global      *Block
	spLine      int // "sentinel_pki {" (0: none)
	spClose     int
	spInline    bool // "sentinel_pki" without a block or with something else on the line
	line, close int  // "intermediate <ca> {" and its "}"
	opts        []acmeOpt
	others      int // other entries in sentinel_pki
	badFmt      bool
}

func scanIntermediate(src, ca string) (*interScan, error) {
	blocks, err := Outline(src)
	if err != nil {
		return nil, err
	}
	sc := &interScan{}
	for i := range blocks {
		if blocks[i].Kind == "global" {
			sc.global = &blocks[i]
			break
		}
	}
	if sc.global == nil {
		return sc, nil
	}
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return nil, err
	}
	g := sc.global
	depth, prevLine := 0, -1
	inSP, inIM := false, false
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		lineStart := t.Line != prevLine
		prevLine = t.Line + t.NumLineBreaks()
		open, cl := !t.Quoted() && t.Text == "{", !t.Quoted() && t.Text == "}"
		if t.Line < g.OpenLine || t.Line > g.End {
			continue
		}
		switch {
		case open:
			depth++
			if inIM && depth == 4 {
				sc.badFmt = true
			}
			continue
		case cl:
			depth--
			switch {
			case inIM && depth == 2:
				sc.close, inIM = t.Line, false
				if !lineStart {
					sc.badFmt = true
				}
			case inSP && depth == 1:
				sc.spClose, inSP = t.Line, false
				if !lineStart {
					sc.badFmt = true
				}
			}
			continue
		}
		rest := func() []string {
			var out []string
			for j := i + 1; j < len(toks) && toks[j].Line == t.Line; j++ {
				out = append(out, toks[j].Text)
			}
			return out
		}
		switch {
		case depth == 1 && lineStart && t.Text == "sentinel_pki":
			if sc.spLine != 0 {
				return nil, errors.New("sentinel_pki steht mehrfach in den globalen Optionen – bitte im Editor zusammenfassen")
			}
			sc.spLine = t.Line
			if r := rest(); len(r) != 1 || r[0] != "{" {
				sc.spInline = true
			} else {
				inSP = true
			}
		case depth == 2 && inSP && lineStart:
			r := rest()
			if t.Text == "intermediate" && len(r) >= 1 && r[0] == ca {
				if sc.line != 0 {
					return nil, fmt.Errorf("intermediate %s steht mehrfach – bitte im Editor zusammenfassen", ca)
				}
				sc.line = t.Line
				if len(r) != 2 || r[1] != "{" {
					sc.badFmt = len(r) != 1 // "intermediate ca" without block is an (empty) entry
					if len(r) == 1 {
						sc.close = t.Line
					}
				} else {
					inIM = true
				}
			} else {
				sc.others++
			}
		case depth == 3 && inIM && lineStart:
			sc.opts = append(sc.opts, acmeOpt{line: t.Line, toks: append([]string{t.Text}, rest()...)})
		}
	}
	return sc, nil
}

// IntermediateSpec reads the revocation settings for the intermediates of
// CA ca from the Caddyfile (Mode "standard" when there are none).
func IntermediateSpec(src, ca string) (IssuerSpec, error) {
	sc, err := scanIntermediate(src, ca)
	if err != nil {
		return IssuerSpec{}, err
	}
	sp := IssuerSpec{Mode: RevModeStandard, CA: ca}
	if sc.line == 0 {
		return sp, nil
	}
	var rc revCollect
	for _, o := range sc.opts {
		if o.toks[0] == "lifetime" && len(o.toks) == 2 {
			sp.Lifetime = o.toks[1]
			continue
		}
		rc.option(o.toks)
	}
	rc.apply(&sp)
	return sp, nil
}

// SetIntermediate writes the revocation settings for the intermediates of
// CA ca into the global options. Mode "standard" removes the entry (Caddy
// renews the intermediate itself again, without revocation information).
func SetIntermediate(src, ca string, want IssuerSpec) (string, bool, error) {
	if want.Mode == RevModeNoRevAvail {
		return src, false, errors.New("RFC 9608 (noRevAvail) gilt nur für End-Zertifikate, nicht für Intermediates")
	}
	if err := normRevSpec(&want); err != nil {
		return src, false, err
	}
	if want.Lifetime != "" {
		if _, err := caddy.ParseDuration(want.Lifetime); err != nil {
			return src, false, fmt.Errorf("Laufzeit: %v", err)
		}
	}
	sc, err := scanIntermediate(src, ca)
	if err != nil {
		return src, false, err
	}
	if sc.badFmt || sc.spInline {
		return src, false, errors.New("sentinel_pki in den globalen Optionen ist ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	if sc.line != 0 {
		cur, _ := IntermediateSpec(src, ca)
		if cur.Custom {
			return src, false, errors.New("das Intermediate nutzt eigene CRL-/OCSP-Adressen – bitte im Editor anpassen")
		}
		if want.Lifetime == "" {
			want.Lifetime = cur.Lifetime
		}
	}
	body := revLines(want)
	if want.Mode != RevModeStandard && want.Lifetime != "" {
		body = append(body, "lifetime "+want.Lifetime)
	}
	lines := strings.Split(src, "\n")
	indentOf := func(n int) string {
		l := lines[n-1]
		return l[:len(l)-len(strings.TrimLeft(l, " \t"))]
	}
	entry := func(ind string) []string {
		out := []string{ind + "intermediate " + ca + " {"}
		for _, b := range body {
			out = append(out, ind+"\t"+b)
		}
		return append(out, ind+"}")
	}
	splice := func(from, to int, repl []string) string { // replaces lines from..to (1-based, inclusive)
		out := append([]string(nil), lines[:from-1]...)
		out = append(out, repl...)
		out = append(out, lines[to:]...)
		return strings.Join(out, "\n")
	}
	insert := func(before int, repl []string) string {
		out := append([]string(nil), lines[:before-1]...)
		out = append(out, repl...)
		out = append(out, lines[before-1:]...)
		return strings.Join(out, "\n")
	}

	switch {
	case want.Mode == RevModeStandard && sc.line == 0:
		return src, false, nil
	case want.Mode == RevModeStandard && sc.others == 0:
		// the whole sentinel_pki option goes
		return splice(sc.spLine, sc.spClose, nil), true, nil
	case want.Mode == RevModeStandard:
		return splice(sc.line, sc.close, nil), true, nil
	case sc.line != 0:
		out := splice(sc.line, sc.close, entry(indentOf(sc.line)))
		return out, out != src, nil
	case sc.spLine != 0:
		ind := indentOf(sc.spLine) + "\t"
		return insert(sc.spClose, entry(ind)), true, nil
	case sc.global != nil:
		if sc.global.End == sc.global.OpenLine {
			return src, false, errors.New("die globalen Optionen stehen in einer Zeile – bitte im Editor anpassen")
		}
		block := append([]string{"\tsentinel_pki {"}, entry("\t\t")...)
		block = append(block, "\t}")
		if strings.TrimSpace(lines[sc.global.End-2]) != "" && sc.global.End-1 > sc.global.OpenLine {
			block = append([]string{""}, block...)
		}
		return insert(sc.global.End, block), true, nil
	default:
		block := append([]string{"{", "\tsentinel_pki {"}, entry("\t\t")...)
		block = append(block, "\t}", "}", "")
		return strings.Join(append(block, lines...), "\n"), true, nil
	}
}
