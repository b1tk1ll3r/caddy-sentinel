package pkirev

import (
	"errors"
	"fmt"
	"reflect"
	"unsafe"

	"github.com/caddyserver/caddy/v2/modules/caddypki/acmeserver"
	"github.com/smallstep/certificates/db"
	"go.uber.org/zap"
)

// Caddy's acme_server keeps its bbolt databases in a package-level usage
// pool, one handle per CA. bbolt locks the file exclusively, even against
// a second handle in the same process, so acme_server_extended must not
// open the file itself: as long as any acme_server for the same CA runs
// (another site, or the old config during a reload) the second open would
// time out. Opening and releasing through Caddy's own functions shares the
// handle in both directions.

//go:linkname caddyOpenDatabase github.com/caddyserver/caddy/v2/modules/caddypki/acmeserver.Handler.openDatabase
func caddyOpenDatabase(acmeserver.Handler) (*db.AuthDB, error)

// caddyHandlerFor returns the minimal acmeserver.Handler that
// openDatabase and Cleanup use: the CA id and the (unexported) logger.
func caddyHandlerFor(ca string, l *zap.Logger) (acmeserver.Handler, error) {
	h := acmeserver.Handler{CA: ca}
	f := reflect.ValueOf(&h).Elem().FieldByName("logger")
	if !f.IsValid() || f.Type() != reflect.TypeOf(l) {
		return h, errors.New("acmeserver.Handler hat kein Feld logger *zap.Logger – Caddy-Version passt nicht zu acme_server_extended")
	}
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(l))
	return h, nil
}

// openSharedDB opens (or shares) the CA database the way acme_server does.
func openSharedDB(ca string, l *zap.Logger) (d db.AuthDB, err error) {
	h, err := caddyHandlerFor(ca, l)
	if err != nil {
		return nil, err
	}
	defer func() { // openDatabase type-asserts a nil value on some errors
		if r := recover(); r != nil {
			d, err = nil, fmt.Errorf("CA-Datenbank öffnen: %v", r)
		}
	}()
	p, err := caddyOpenDatabase(h)
	if err != nil {
		return nil, err
	}
	if p == nil || *p == nil {
		return nil, errors.New("CA-Datenbank öffnen: kein Handle")
	}
	return *p, nil
}

// releaseSharedDB drops our reference; the last user closes the file.
func releaseSharedDB(ca string, l *zap.Logger) error {
	h, err := caddyHandlerFor(ca, l)
	if err != nil {
		return err
	}
	return h.Cleanup()
}
