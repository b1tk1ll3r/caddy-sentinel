package pkirev

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

// Caddy generates its intermediates without any revocation information:
// a client that checks the whole chain finds no CRL for the intermediate
// and reports "revocation status unknown". The app "sentinel_pki" takes
// over the renewal of the intermediates of the configured CAs: it issues
// them (signed by the root, same template as Caddy) with CRL distribution
// point, OCSP and AIA pointing to the root's CRL and OCSP answers that
// sentinel_pki serves. It renews a little before Caddy's own maintenance
// would, so Caddy never replaces the intermediate by one without them.
//
//	{
//		sentinel_pki {
//			intermediate <ca> {
//				pki_url  http://cdp.example.lan
//				crl
//				ocsp | ocsp_server <url> …
//				ca_issuers
//				lifetime <duration>   (default: the CA's intermediate_lifetime)
//			}
//		}
//	}

func init() {
	caddy.RegisterModule(App{})
	httpcaddyfile.RegisterGlobalOption("sentinel_pki", parseGlobalOption)
}

// IntermediatePolicy: revocation information for the intermediates of a CA.
type IntermediatePolicy struct {
	RevExt
	Lifetime caddy.Duration `json:"lifetime,omitempty"`
}

// App manages the intermediates of the configured CAs.
type App struct {
	Intermediates map[string]*IntermediatePolicy `json:"intermediates,omitempty"`

	ctx    caddy.Context
	logger *zap.Logger
	cas    map[string]*caddypki.CA
	cancel context.CancelFunc
	wg     *sync.WaitGroup
}

func (App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "sentinel_pki", New: func() caddy.Module { return new(App) }}
}

func (a *App) Provision(ctx caddy.Context) error {
	a.ctx, a.logger = ctx, ctx.Logger(a)
	a.cas = map[string]*caddypki.CA{}
	if len(a.Intermediates) == 0 {
		return nil
	}
	if err := caddyCACompatible(); err != nil {
		return err
	}
	mod, err := ctx.App("pki")
	if err != nil {
		return fmt.Errorf("pki app: %v", err)
	}
	pki := mod.(*caddypki.PKI)
	for id, pol := range a.Intermediates {
		if !ValidCAID(id) {
			return fmt.Errorf("intermediate: ungültige CA-ID %q", id)
		}
		if pol == nil {
			pol = &IntermediatePolicy{}
			a.Intermediates[id] = pol
		}
		if pol.NoRevAvail {
			return fmt.Errorf("intermediate %s: no_rev_avail (RFC 9608) gilt nur für End-Zertifikate", id)
		}
		if err := pol.validate(); err != nil {
			return fmt.Errorf("intermediate %s: %v", id, err)
		}
		if pol.Lifetime < 0 {
			return fmt.Errorf("intermediate %s: lifetime negativ", id)
		}
		ca, err := pki.GetCA(ctx, id)
		if err != nil {
			return fmt.Errorf("intermediate %s: %v", id, err)
		}
		if ca.Intermediate != nil {
			return fmt.Errorf("intermediate %s: das Intermediate kommt aus der Konfiguration (pki › ca › intermediate) – Sentinel kann es nicht erneuern", id)
		}
		a.cas[id] = ca
		s := stateFor(id, ctx.Storage(), ca)
		s.mu.Lock()
		s.interPol = pol
		s.mu.Unlock()
	}
	return nil
}

func (a *App) Start() error {
	if len(a.cas) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.cancel, a.wg = cancel, new(sync.WaitGroup)
	for id, ca := range a.cas {
		a.wg.Add(1)
		go a.maintain(ctx, id, ca, a.Intermediates[id])
	}
	return nil
}

func (a *App) Stop() error {
	if a.cancel != nil {
		a.cancel()
		a.wg.Wait()
	}
	return nil
}

// Cleanup drops the policy from the shared state unless a newer config
// has set its own already.
func (a *App) Cleanup() error {
	for id, pol := range a.Intermediates {
		if s := existingState(id); s != nil {
			s.mu.Lock()
			if s.interPol == pol {
				s.interPol = nil
			}
			s.mu.Unlock()
		}
	}
	return nil
}

// interCheckEvery: how often the maintenance looks at the intermediate.
var interCheckEvery = time.Minute

func (a *App) maintain(ctx context.Context, id string, ca *caddypki.CA, pol *IntermediatePolicy) {
	defer a.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			a.logger.Error("intermediate maintenance panicked", zap.String("ca", id), zap.Any("panic", r))
		}
	}()
	s := stateFor(id, a.ctx.Storage(), ca)
	var retryAt time.Time
	t := time.NewTicker(interCheckEvery)
	defer t.Stop()
	for {
		if time.Now().After(retryAt) {
			if why := interDue(ca, pol, time.Now()); why != "" {
				if _, err := rotateIntermediate(ctx, s, ca, pol, why, a.logger); err != nil {
					a.logger.Error("renewing intermediate", zap.String("ca", id), zap.Error(err))
					retryAt = time.Now().Add(10 * time.Minute)
					s.mu.Lock()
					s.interLastErr = err.Error()
					s.mu.Unlock()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// interMargin: how much earlier than Caddy's own maintenance Sentinel
// renews, so Caddy never gets to it.
func interMargin(ca *caddypki.CA, lifetime time.Duration) time.Duration {
	mi := time.Duration(ca.MaintenanceInterval)
	if mi <= 0 {
		mi = 10 * time.Minute
	}
	m := 2*mi + 2*interCheckEvery
	if lim := lifetime / 10; m > lim {
		m = lim
	}
	return m
}

// interRenewAt: when Sentinel renews the intermediate (and when Caddy would).
func interRenewAt(ca *caddypki.CA, cur *x509.Certificate) (sentinel, caddyAt time.Time) {
	life := cur.NotAfter.Sub(cur.NotBefore)
	ratio := ca.RenewalWindowRatio
	if ratio <= 0 || ratio > 1 {
		ratio = 0.2
	}
	caddyAt = cur.NotAfter.Add(-time.Duration(float64(life) * ratio))
	return caddyAt.Add(-interMargin(ca, life)), caddyAt
}

// interWant: the addresses an intermediate of this CA should carry.
func interWant(id string, pol *IntermediatePolicy, root *x509.Certificate) (crl, oc, ai []string) {
	if pol == nil {
		return nil, nil, nil
	}
	return pol.urls(id, skiOf(root))
}

func interMatches(id string, pol *IntermediatePolicy, cur, root *x509.Certificate) bool {
	crl, oc, ai := interWant(id, pol, root)
	return slices.Equal(cur.CRLDistributionPoints, crl) && slices.Equal(cur.OCSPServer, oc) && slices.Equal(cur.IssuingCertificateURL, ai)
}

// interDue says why the intermediate needs renewing now ("" = it does not).
func interDue(ca *caddypki.CA, pol *IntermediatePolicy, now time.Time) string {
	chain := ca.IntermediateCertificateChain()
	root := ca.RootCertificate()
	if len(chain) == 0 || root == nil {
		return ""
	}
	cur := chain[0]
	if !interMatches(ca.ID, pol, cur, root) {
		return "Sperrangaben fehlen oder weichen ab"
	}
	if at, _ := interRenewAt(ca, cur); !now.Before(at) {
		return "Erneuerung fällig"
	}
	return ""
}

// rotateIntermediate issues a new intermediate for the CA, stores it where
// Caddy loads it from, keeps the old one for its CRL and switches the
// running CA over. pol may be nil (an intermediate like Caddy's own).
func rotateIntermediate(ctx context.Context, s *caState, ca *caddypki.CA, pol *IntermediatePolicy, why string, logger *zap.Logger) (*x509.Certificate, error) {
	if err := caddyCACompatible(); err != nil {
		return nil, err
	}
	if ca.Intermediate != nil {
		return nil, errors.New("das Intermediate kommt aus der Konfiguration (pki › ca › intermediate) – Sentinel kann es nicht erneuern")
	}
	st := caStorage(ca)
	if st == nil {
		return nil, errors.New("Speicher der CA nicht gefunden")
	}
	lk := "sentinel_pki_intermediate_" + ca.ID
	lctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := st.Lock(lctx, lk); err != nil {
		return nil, fmt.Errorf("Sperre des Speichers: %v", err)
	}
	defer func() { _ = st.Unlock(context.Background(), lk) }()

	root := ca.RootCertificate()
	oldChain, oldKey := ca.IntermediateCertificateChain(), ca.IntermediateKey()
	if root == nil || len(oldChain) == 0 || oldKey == nil {
		return nil, errors.New("CA nicht bereit")
	}
	if !ValidSKI(skiOf(root)) {
		return nil, errors.New("die Root hat keine Schlüsselkennung (Subject Key Identifier) – Sperrliste und OCSP der Root brauchen sie")
	}
	certKey, keyKey := caKey(ca, "intermediate.crt"), caKey(ca, "intermediate.key")

	// another Caddy instance on the same storage may have renewed already
	if why != "manual" {
		if c, k, err := loadStored(ctx, st, certKey, keyKey); err == nil && !bytes.Equal(c.Raw, oldChain[0].Raw) &&
			c.CheckSignatureFrom(root) == nil && interMatches(ca.ID, pol, c, root) {
			if at, _ := interRenewAt(ca, c); time.Now().Before(at) {
				s.recordIntermediates(ctx, root, oldChain[0], c, k, pol, logger)
				if err := swapIntermediate(ca, []*x509.Certificate{c}, k); err != nil {
					return nil, err
				}
				s.intermediateSwitched()
				logger.Info("adopted intermediate renewed by another instance", zap.String("ca", ca.ID), zap.String("serial", serialString(c.SerialNumber)))
				return c, nil
			}
		}
	}

	rootKey, err := ca.RootKey()
	if err != nil {
		return nil, fmt.Errorf("Root-Schlüssel: %v", err)
	}
	life := time.Duration(ca.IntermediateLifetime)
	if pol != nil && pol.Lifetime > 0 {
		life = time.Duration(pol.Lifetime)
	}
	if life <= 0 {
		life = 7 * 24 * time.Hour
	}
	now := time.Now().Truncate(time.Second)
	notAfter := now.Add(life)
	if notAfter.After(root.NotAfter) {
		notAfter = root.NotAfter
	}
	if !notAfter.After(now.Add(time.Hour)) {
		return nil, errors.New("die Root läuft in weniger als einer Stunde ab")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	cn := ca.IntermediateCommonName
	if cn == "" {
		cn = "{pki.ca.name} - ECC Intermediate"
	}
	cn = strings.ReplaceAll(cn, "{pki.ca.name}", ca.Name)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	if pol != nil {
		pol.apply(tmpl, ca.ID, root)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, key.Public(), rootKey)
	if err != nil {
		return nil, fmt.Errorf("Intermediate signieren: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// keep the old one first: its certificates stay revocable
	if err := s.archive(ctx, oldChain[0], oldKey); err != nil {
		return nil, fmt.Errorf("bisheriges Intermediate aufbewahren: %v", err)
	}
	keyPEM, err := certmagic.PEMEncodePrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := st.Store(ctx, keyKey, keyPEM); err != nil {
		return nil, fmt.Errorf("Schlüssel speichern: %v", err)
	}
	if err := st.Store(ctx, certKey, certPEM(c)); err != nil {
		return nil, fmt.Errorf("Zertifikat speichern: %v", err)
	}
	// index both first: once switched, clients may ask about them at once
	s.recordIntermediates(ctx, root, oldChain[0], c, key, pol, logger)
	if err := swapIntermediate(ca, []*x509.Certificate{c}, key); err != nil {
		return nil, err
	}
	s.intermediateSwitched()
	logger.Info("renewed intermediate", zap.String("ca", ca.ID), zap.String("reason", why),
		zap.String("serial", serialString(c.SerialNumber)), zap.Time("not_after", c.NotAfter),
		zap.Strings("crl", c.CRLDistributionPoints), zap.Strings("ocsp", c.OCSPServer), zap.Strings("ca_issuers", c.IssuingCertificateURL))
	return c, nil
}

// recordIntermediates: archive the new intermediate and index both (the
// root's CRL and OCSP answers know them).
func (s *caState) recordIntermediates(ctx context.Context, root, old, cur *x509.Certificate, key crypto.Signer, pol *IntermediatePolicy, logger *zap.Logger) {
	if err := s.archive(ctx, cur, key); err != nil {
		logger.Error("archiving new intermediate", zap.Error(err))
	}
	mode := ""
	if pol != nil {
		mode = pol.Mode()
	}
	for _, x := range []struct {
		c    *x509.Certificate
		mode string
	}{{old, intermediateMode(old)}, {cur, mode}} {
		if x.c.CheckSignatureFrom(root) != nil {
			continue
		}
		is := Issued{Serial: serialString(x.c.SerialNumber), Issuer: skiOf(root), NotBefore: x.c.NotBefore.Unix(),
			NotAfter: x.c.NotAfter.Unix(), Names: []string{x.c.Subject.CommonName}, Ext: x.mode, CA: true}
		if err := s.recordIssued(ctx, is); err != nil {
			logger.Error("recording intermediate", zap.Error(err))
		}
	}
}

// intermediateSwitched forgets cached signers after the switch.
func (s *caState) intermediateSwitched() {
	s.mu.Lock()
	for k, sg := range s.signers {
		if sg.current {
			delete(s.signers, k)
		}
	}
	s.keyHashes = map[string]string{}
	s.interLast, s.interLastErr = time.Now(), ""
	s.gen++
	s.mu.Unlock()
}

func intermediateMode(c *x509.Certificate) string {
	crl, oc := len(c.CRLDistributionPoints) > 0, len(c.OCSPServer) > 0
	switch {
	case crl && oc:
		return "crl+ocsp"
	case crl:
		return "crl"
	case oc:
		return "ocsp"
	}
	return ""
}

func caKey(ca *caddypki.CA, name string) string {
	return path.Join("pki", "authorities", certmagic.StorageKeys.Safe(ca.ID), name)
}

func loadStored(ctx context.Context, st certmagic.Storage, certKey, keyKey string) (*x509.Certificate, crypto.Signer, error) {
	cb, err := st.Load(ctx, certKey)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(cb)
	if blk == nil {
		return nil, nil, errors.New("kein PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, err := st.Load(ctx, keyKey)
	if err != nil {
		return nil, nil, err
	}
	k, err := certmagic.PEMDecodePrivateKey(kb)
	if err != nil {
		return nil, nil, err
	}
	if !sameKey(k.Public(), c.PublicKey) {
		return nil, nil, errors.New("Schlüssel passt nicht")
	}
	return c, k, nil
}

// ---------------------------------------------------------------- Caddy internals
//
// caddypki.CA keeps its storage, intermediate and lock unexported. Caddy's
// own maintenance swaps the intermediate the same way (under ca.mu); the
// check below makes a Caddy update that renames them fail at start instead
// of misbehaving.

func caField(ca *caddypki.CA, name string) (reflect.Value, bool) {
	f := reflect.ValueOf(ca).Elem().FieldByName(name)
	if !f.IsValid() {
		return f, false
	}
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem(), true
}

func caddyCACompatible() error {
	t := reflect.TypeOf(caddypki.CA{})
	want := map[string]reflect.Type{
		"storage":    reflect.TypeOf((*certmagic.Storage)(nil)).Elem(),
		"interChain": reflect.TypeOf([]*x509.Certificate(nil)),
		"interKey":   reflect.TypeOf((*crypto.Signer)(nil)).Elem(),
		"mu":         reflect.TypeOf((*sync.RWMutex)(nil)),
	}
	for name, typ := range want {
		f, ok := t.FieldByName(name)
		if !ok || f.Type != typ {
			return fmt.Errorf("caddypki.CA.%s fehlt oder hat einen anderen Typ – diese Caddy-Version passt nicht zu sentinel_pki", name)
		}
	}
	return nil
}

func caStorage(ca *caddypki.CA) certmagic.Storage {
	f, ok := caField(ca, "storage")
	if !ok || f.IsNil() {
		return nil
	}
	st, _ := f.Interface().(certmagic.Storage)
	return st
}

func swapIntermediate(ca *caddypki.CA, chain []*x509.Certificate, key crypto.Signer) error {
	mu, ok1 := caField(ca, "mu")
	ch, ok2 := caField(ca, "interChain")
	k, ok3 := caField(ca, "interKey")
	if !ok1 || !ok2 || !ok3 || mu.IsNil() {
		return errors.New("caddypki.CA: interne Felder fehlen")
	}
	m := mu.Interface().(*sync.RWMutex)
	m.Lock()
	defer m.Unlock()
	ch.Set(reflect.ValueOf(chain))
	k.Set(reflect.ValueOf(&key).Elem())
	return nil
}

// ---------------------------------------------------------------- Caddyfile

func parseGlobalOption(d *caddyfile.Dispenser, existing any) (any, error) {
	app := &App{Intermediates: map[string]*IntermediatePolicy{}}
	if existing != nil {
		if a, ok := existing.(httpcaddyfile.App); ok {
			if err := json.Unmarshal(a.Value, app); err != nil {
				return nil, err
			}
			if app.Intermediates == nil {
				app.Intermediates = map[string]*IntermediatePolicy{}
			}
		}
	}
	d.Next() // sentinel_pki
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "intermediate":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			id := d.Val()
			if !ValidCAID(id) {
				return nil, d.Errf("ungültige CA-ID %q", id)
			}
			if d.NextArg() {
				return nil, d.ArgErr()
			}
			if _, dup := app.Intermediates[id]; dup {
				return nil, d.Errf("intermediate %s doppelt", id)
			}
			pol := &IntermediatePolicy{}
			for d.NextBlock(1) {
				if d.Val() == "lifetime" {
					if !d.NextArg() {
						return nil, d.ArgErr()
					}
					dur, err := caddy.ParseDuration(d.Val())
					if err != nil || dur <= 0 {
						return nil, d.Errf("lifetime: %v", d.Val())
					}
					pol.Lifetime = caddy.Duration(dur)
					if d.NextArg() {
						return nil, d.ArgErr()
					}
					continue
				}
				if d.Val() == "no_rev_avail" {
					return nil, d.Err("no_rev_avail (RFC 9608) gilt nur für End-Zertifikate")
				}
				ok, err := pol.parseOption(d)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, d.Errf("unbekannte Option %q", d.Val())
				}
			}
			if err := pol.validate(); err != nil {
				return nil, d.Errf("intermediate %s: %v", id, err)
			}
			app.Intermediates[id] = pol
		default:
			return nil, d.Errf("unbekannte sentinel_pki-Option %q", d.Val())
		}
	}
	raw, err := json.Marshal(app)
	if err != nil {
		return nil, err
	}
	return httpcaddyfile.App{Name: "sentinel_pki", Value: caddyconfig.JSON(json.RawMessage(raw), nil)}, nil
}

var (
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)
