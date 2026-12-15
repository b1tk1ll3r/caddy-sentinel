package cli

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// lineHandler is a minimal slog.Handler that renders each record as one
// line ("message key=value …") and hands it to emit. The Windows service
// uses it to write to the event log.
type lineHandler struct {
	emit   func(level slog.Level, line string) error
	level  slog.Leveler
	prefix string // rendered attributes from WithAttrs
	group  string
}

func newLineHandler(level slog.Leveler, emit func(slog.Level, string) error) *lineHandler {
	return &lineHandler{emit: emit, level: level}
}

func (h *lineHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.level.Level()
}

func (h *lineHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	b.WriteString(h.prefix)
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(&b, h.group, a)
		return true
	})
	return h.emit(r.Level, b.String())
}

func (h *lineHandler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	var b strings.Builder
	b.WriteString(h.prefix)
	for _, a := range as {
		appendAttr(&b, h.group, a)
	}
	c.prefix = b.String()
	return &c
}

func (h *lineHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	if c.group != "" {
		c.group += "."
	}
	c.group += name
	return &c
}

func appendAttr(b *strings.Builder, group string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	key := a.Key
	if group != "" {
		key = group + "." + key
	}
	if a.Value.Kind() == slog.KindGroup {
		for _, x := range a.Value.Group() {
			appendAttr(b, key, x)
		}
		return
	}
	v := fmt.Sprint(a.Value.Any())
	if v == "" || strings.ContainsAny(v, " \t\"=") {
		v = strconv.Quote(v)
	}
	b.WriteString(" ")
	b.WriteString(key)
	b.WriteString("=")
	b.WriteString(v)
}
