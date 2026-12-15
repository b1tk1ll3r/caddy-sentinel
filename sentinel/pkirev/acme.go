// Parts of this file follow Caddy's acme_server handler
// (modules/caddypki/acmeserver, Copyright 2015 Matthew Holt and The Caddy
// Authors, Apache License 2.0).

package pkirev

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	weakrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/smallstep/certificates/acme"
	"github.com/smallstep/certificates/acme/api"
	acmeNoSQL "github.com/smallstep/certificates/acme/db/nosql"
	"github.com/smallstep/certificates/authority"
	"github.com/smallstep/certificates/authority/policy"
	"github.com/smallstep/certificates/authority/provisioner"
	"github.com/smallstep/certificates/db"
	"github.com/smallstep/nosql"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
	"github.com/caddyserver/caddy/v2/modules/caddypki/acmeserver"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func init() {
	caddy.RegisterModule(ACMEServer{})
	httpcaddyfile.RegisterDirective("acme_server_extended", parseACMEServer)
	httpcaddyfile.RegisterDirectiveOrder("acme_server_extended", httpcaddyfile.Before, "acme_server")
}

// ACMEServer is Caddy's ACME server (acme_server) with revocation
// information in the issued certificates:
//
//	acme_server_extended {
//	    ca        local
//	    lifetime  7d
//	    ...                                      # all options of acme_server
//	    pki_url   http://pki.example.lan         # served by sentinel_pki
//	    crl
//	    ocsp
//	    ca_issuers
//	    crl_distribution_point http://cdp.example.lan/crl/{ca}/{ski}.crl
//	    ocsp_server            http://ocsp.example.lan/ocsp/{ca}
//	    no_rev_avail                             # RFC 9608 instead
//	}
//
// It uses the same database as acme_server for the same CA (accounts and
// orders stay), so a site can switch between the two. Certificates are
// recorded for the OCSP responder, and revocations made by ACME clients
// show up in the CRL and in OCSP answers.
type ACMEServer struct {
	CA           string                    `json:"ca,omitempty"`
	Lifetime     caddy.Duration            `json:"lifetime,omitempty"`
	Host         string                    `json:"host,omitempty"`
	PathPrefix   string                    `json:"path_prefix,omitempty"`
	SignWithRoot bool                      `json:"sign_with_root,omitempty"`
	Resolvers    []string                  `json:"resolvers,omitempty"`
	Challenges   acmeserver.ACMEChallenges `json:"challenges,omitempty"`
	Policy       *acmeserver.Policy        `json:"policy,omitempty"`

	// Revocation information (RFC 9608, CRL, OCSP, AIA).
	RevExt

	logger    *zap.Logger
	ctx       caddy.Context
	ca        *caddypki.CA
	st        *caState
	resolvers []caddy.NetworkAddress

	acmeClient    acme.Client
	acmeLinker    acme.Linker
	acmeEndpoints http.Handler

	mu       *sync.Mutex
	acmeDB   acme.DB
	acmeAuth *authority.Authority
	rawDB    nosql.DB
	dbKey    string
	lastErr  error
	lastTry  time.Time
}

// CaddyModule returns the Caddy module information.
func (ACMEServer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.acme_server_extended",
		New: func() caddy.Module { return new(ACMEServer) },
	}
}

const defaultACMEPrefix = "/acme/"

var (
	keyCleaner   = regexp.MustCompile(`[^\w.-_]`)
	databasePool = caddy.NewUsagePool()
)

func validChallenge(c acmeserver.ACMEChallenge) bool {
	switch strings.ToLower(string(c)) {
	case "http-01", "dns-01", "tls-alpn-01":
		return true
	}
	return false
}

// Provision sets up the handler. The database and the signing authority
// are opened with the first ACME request: when a running acme_server for
// the same CA is replaced by this handler, Caddy releases its database
// only after the new configuration started.
func (h *ACMEServer) Provision(ctx caddy.Context) error {
	h.ctx, h.logger, h.mu = ctx, ctx.Logger(), new(sync.Mutex)
	if h.CA == "" {
		h.CA = caddypki.DefaultCAID
	}
	if !ValidCAID(h.CA) {
		return fmt.Errorf("ungültige CA-ID %q", h.CA)
	}
	if h.PathPrefix == "" {
		h.PathPrefix = defaultACMEPrefix
	}
	if h.Lifetime == 0 {
		h.Lifetime = caddy.Duration(12 * time.Hour)
	}
	for _, c := range h.Challenges {
		if !validChallenge(c) {
			return fmt.Errorf("acme challenge %q is not supported", c)
		}
	}
	if err := h.RevExt.validate(); err != nil {
		return err
	}
	if h.allowAll() {
		h.logger.Warn("acme_server_extended policy has no allow/deny rules; order identifiers are unrestricted (allow-all)", zap.String("ca", h.CA))
	}
	appModule, err := ctx.App("pki")
	if err != nil {
		return err
	}
	ca, err := appModule.(*caddypki.PKI).GetCA(ctx, h.CA)
	if err != nil {
		return err
	}
	if ca.Intermediate == nil && h.Lifetime >= ca.IntermediateLifetime {
		return fmt.Errorf("certificate lifetime (%s) should be less than intermediate certificate lifetime (%s)", time.Duration(h.Lifetime), time.Duration(ca.IntermediateLifetime))
	}
	h.ca = ca
	h.st = stateFor(ca.ID, ctx.Storage(), ca)
	if h.NoRevAvail && time.Duration(h.Lifetime) > 7*24*time.Hour {
		h.logger.Warn("no_rev_avail is meant for short-lived certificates (RFC 9608)", zap.Duration("lifetime", time.Duration(h.Lifetime)))
	}
	if h.acmeClient, err = h.makeClient(); err != nil {
		return err
	}
	h.acmeLinker = acme.NewLinker(h.Host, strings.Trim(h.PathPrefix, "/"))
	r := chi.NewRouter()
	r.Route(h.PathPrefix, func(r chi.Router) { api.Route(r) })
	h.acmeEndpoints = r
	h.dbKey = keyCleaner.ReplaceAllLiteralString(strings.TrimSpace(strings.ToLower(h.CA)), "")
	return nil
}

func (h *ACMEServer) allowAll() bool {
	p := h.Policy
	return p == nil || ((p.Allow == nil || len(p.Allow.Domains)+len(p.Allow.IPRanges) == 0) && (p.Deny == nil || len(p.Deny.Domains)+len(p.Deny.IPRanges) == 0))
}

// x509Options: name policy of the provisioner (as in acme_server).
func (h *ACMEServer) x509Options() *provisioner.X509Options {
	p := h.Policy
	if p == nil {
		return nil
	}
	norm := func(r *acmeserver.RuleSet) *policy.X509NameOptions {
		if r == nil || len(r.Domains)+len(r.IPRanges) == 0 {
			return nil
		}
		return &policy.X509NameOptions{DNSDomains: r.Domains, IPRanges: r.IPRanges}
	}
	allow, deny := norm(p.Allow), norm(p.Deny)
	if allow == nil && deny == nil && !p.AllowWildcardNames {
		return nil
	}
	return &provisioner.X509Options{AllowedNames: allow, DeniedNames: deny, AllowWildcardNames: p.AllowWildcardNames}
}

// signerCert is the certificate that signs right now.
func (h *ACMEServer) signerCert() *x509.Certificate {
	if h.SignWithRoot {
		return h.ca.RootCertificate()
	}
	return h.ca.IntermediateCertificateChain()[0]
}

// enforcer writes the revocation extensions into every certificate.
type enforcer struct{ h *ACMEServer }

func (e enforcer) Enforce(cert *x509.Certificate) error {
	e.h.RevExt.apply(cert, e.h.ca.ID, e.h.signerCert())
	return nil
}

// recordingDB notes issued certificates for OCSP and revocation by serial.
type recordingDB struct {
	acme.DB
	h *ACMEServer
}

func (d recordingDB) CreateCertificate(ctx context.Context, c *acme.Certificate) error {
	if err := d.DB.CreateCertificate(ctx, c); err != nil {
		return err
	}
	d.h.recordIssued(ctx, c.Leaf)
	return nil
}

func (h *ACMEServer) recordIssued(ctx context.Context, leaf *x509.Certificate) {
	if leaf == nil {
		return
	}
	issuer := fmt.Sprintf("%x", leaf.AuthorityKeyId)
	if !h.SignWithRoot {
		chain := h.ca.IntermediateCertificateChain()
		if len(chain) > 0 && skiOf(chain[0]) == issuer {
			if key := h.ca.IntermediateKey(); key != nil {
				if err := h.st.archive(ctx, chain[0], key); err != nil {
					h.logger.Error("archiving intermediate for revocation", zap.Error(err))
				}
			}
		}
	}
	if err := h.st.recordIssued(ctx, Issued{Serial: serialString(leaf.SerialNumber), Issuer: issuer, NotBefore: leaf.NotBefore.Unix(),
		NotAfter: leaf.NotAfter.Unix(), Names: leafNames(leaf), Ext: h.Mode()}); err != nil {
		h.logger.Error("recording issued certificate", zap.Error(err))
	}
}

type databaseCloser struct{ DB db.AuthDB }

func (c databaseCloser) Destruct() error { return c.DB.Shutdown() }

// ensure opens the database and the authority on first use.
func (h *ACMEServer) ensure() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.acmeAuth != nil {
		return nil
	}
	if h.lastErr != nil && time.Since(h.lastTry) < 2*time.Second {
		return h.lastErr
	}
	h.lastTry = time.Now()
	h.lastErr = h.open()
	return h.lastErr
}

func (h *ACMEServer) open() error {
	val, loaded, err := databasePool.LoadOrNew(h.dbKey, func() (caddy.Destructor, error) {
		dir := filepath.Join(caddy.AppDataDir(), "acme_server", h.dbKey)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("making folder for CA database: %v", err)
		}
		d, err := db.New(&db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "db")})
		if err != nil {
			return nil, fmt.Errorf("CA-Datenbank %s: %w (läuft noch ein acme_server für diese CA?)", dir, err)
		}
		return databaseCloser{d}, nil
	})
	if err != nil {
		if loaded { // our reference on somebody else's failed entry
			_, _ = databasePool.Delete(h.dbKey)
		}
		return err
	}
	authDB := val.(databaseCloser).DB
	raw, ok := authDB.(nosql.DB)
	if !ok {
		_, _ = databasePool.Delete(h.dbKey)
		return errors.New("unerwarteter Datenbanktyp")
	}
	var signer authority.Option
	if h.SignWithRoot {
		key, err := h.ca.RootKey()
		if err != nil {
			_, _ = databasePool.Delete(h.dbKey)
			return fmt.Errorf("loading signing key: %v", err)
		}
		signer = authority.WithX509Signer(h.ca.RootCertificate(), key)
	} else {
		ca := h.ca
		signer = authority.WithX509SignerFunc(func() ([]*x509.Certificate, crypto.Signer, error) {
			return ca.IntermediateCertificateChain(), ca.IntermediateKey(), nil
		})
	}
	auth, err := authority.NewEmbedded(
		authority.WithConfig(&authority.Config{AuthorityConfig: &authority.AuthConfig{
			Provisioners: provisioner.List{&provisioner.ACME{
				Name:       h.CA,
				Challenges: h.smallstepChallenges(),
				Options:    &provisioner.Options{X509: h.x509Options()},
				Type:       provisioner.TypeACME.String(),
				Claims: &provisioner.Claims{
					MinTLSDur:     &provisioner.Duration{Duration: 5 * time.Minute},
					MaxTLSDur:     &provisioner.Duration{Duration: 24 * time.Hour * 365},
					DefaultTLSDur: &provisioner.Duration{Duration: time.Duration(h.Lifetime)},
				},
			}},
		}}),
		signer,
		authority.WithX509RootCerts(h.ca.RootCertificate()),
		authority.WithDatabase(authDB),
		authority.WithX509Enforcers(enforcer{h}),
	)
	if err != nil {
		_, _ = databasePool.Delete(h.dbKey)
		return fmt.Errorf("initializing certificate authority: %v", err)
	}
	adb, err := acmeNoSQL.New(raw)
	if err != nil {
		_, _ = databasePool.Delete(h.dbKey)
		return fmt.Errorf("configuring ACME DB: %v", err)
	}
	h.acmeAuth, h.acmeDB, h.rawDB = auth, recordingDB{DB: adb, h: h}, raw
	h.st.setACMESource(raw)
	return nil
}

func (h *ACMEServer) smallstepChallenges() []provisioner.ACMEChallenge {
	if len(h.Challenges) == 0 {
		return nil
	}
	out := make([]provisioner.ACMEChallenge, len(h.Challenges))
	for i, c := range h.Challenges {
		out[i] = provisioner.ACMEChallenge(strings.ToLower(string(c)))
	}
	return out
}

func (h *ACMEServer) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if !strings.HasPrefix(r.URL.Path, h.PathPrefix) {
		return next.ServeHTTP(w, r)
	}
	if err := h.ensure(); err != nil {
		h.logger.Error("ACME server not ready", zap.Error(err))
		w.Header().Set("Retry-After", "2")
		return caddyhttp.Error(http.StatusServiceUnavailable, err)
	}
	ctx := acme.NewContext(r.Context(), h.acmeDB, h.acmeClient, h.acmeLinker, nil)
	ctx = authority.NewContext(ctx, h.acmeAuth)
	h.acmeEndpoints.ServeHTTP(w, r.WithContext(ctx))
	if strings.HasSuffix(r.URL.Path, "/revoke-cert") {
		// a client revoked a certificate: next CRL/OCSP answer reads it
		h.st.mu.Lock()
		h.st.acmeAt = time.Time{}
		h.st.revsAt = time.Time{}
		h.st.mu.Unlock()
	}
	return nil
}

// Cleanup releases the database.
func (h *ACMEServer) Cleanup() error {
	if h.mu == nil {
		return nil
	}
	h.mu.Lock()
	opened := h.acmeAuth != nil
	raw := h.rawDB
	h.mu.Unlock()
	if !opened {
		return nil
	}
	if h.st != nil {
		h.st.dropACMESource(raw)
	}
	_, err := databasePool.Delete(h.dbKey)
	return err
}

func (h *ACMEServer) makeClient() (acme.Client, error) {
	use := h.Resolvers
	if len(use) == 0 {
		if app, err := h.ctx.App("tls"); err == nil {
			if t := app.(*caddytls.TLS); len(t.Resolvers) > 0 {
				use = t.Resolvers
			}
		}
	}
	for _, v := range use {
		addr, err := caddy.ParseNetworkAddressWithDefaults(v, "udp", 53)
		if err != nil {
			return nil, err
		}
		if addr.PortRangeSize() != 1 {
			return nil, fmt.Errorf("resolver address must have exactly one address; cannot call %v", addr)
		}
		h.resolvers = append(h.resolvers, addr)
	}
	resolver := net.DefaultResolver
	if len(h.resolvers) != 0 {
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		res := h.resolvers
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			addr := res[weakrand.IntN(len(res))] //nolint:gosec
			return dialer.DialContext(ctx, addr.Network, addr.JoinHostPort(0))
		}}
	}
	return resolverClient{Client: acme.NewClient(), resolver: resolver, ctx: h.ctx}, nil
}

type resolverClient struct {
	acme.Client
	resolver *net.Resolver
	ctx      context.Context
}

func (c resolverClient) LookupTxt(name string) ([]string, error) {
	return c.resolver.LookupTXT(c.ctx, name)
}

// parseACMEServer: like acme_server, plus the revocation options.
func parseACMEServer(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
	h.Next()
	matcherSet, err := h.ExtractMatcherSet()
	if err != nil {
		return nil, err
	}
	h.Next()
	if h.NextArg() {
		return nil, h.ArgErr()
	}
	var s ACMEServer
	var ca *caddypki.CA
	ruleSet := func() (*acmeserver.RuleSet, error) {
		r := &acmeserver.RuleSet{}
		for nesting := h.Nesting(); h.NextBlock(nesting); {
			if h.CountRemainingArgs() == 0 {
				return nil, h.ArgErr()
			}
			switch h.Val() {
			case "domains":
				r.Domains = append(r.Domains, h.RemainingArgs()...)
			case "ip_ranges":
				r.IPRanges = append(r.IPRanges, h.RemainingArgs()...)
			default:
				return nil, h.Errf("unrecognized subdirective: %s", h.Val())
			}
		}
		return r, nil
	}
	pol := func() *acmeserver.Policy {
		if s.Policy == nil {
			s.Policy = &acmeserver.Policy{}
		}
		return s.Policy
	}
	for h.NextBlock(0) {
		switch h.Val() {
		case "ca":
			if !h.AllArgs(&s.CA) {
				return nil, h.ArgErr()
			}
			if ca == nil {
				ca = new(caddypki.CA)
			}
			ca.ID = s.CA
		case "lifetime":
			if !h.NextArg() {
				return nil, h.ArgErr()
			}
			dur, err := caddy.ParseDuration(h.Val())
			if err != nil {
				return nil, err
			}
			s.Lifetime = caddy.Duration(dur)
		case "resolvers":
			s.Resolvers = h.RemainingArgs()
			if len(s.Resolvers) == 0 {
				return nil, h.Errf("must specify at least one resolver address")
			}
		case "challenges":
			for _, c := range h.RemainingArgs() {
				s.Challenges = append(s.Challenges, acmeserver.ACMEChallenge(c))
			}
		case "allow_wildcard_names":
			pol().AllowWildcardNames = true
		case "allow":
			r, err := ruleSet()
			if err != nil {
				return nil, err
			}
			pol().Allow = r
		case "deny":
			r, err := ruleSet()
			if err != nil {
				return nil, err
			}
			pol().Deny = r
		case "sign_with_root":
			if h.NextArg() {
				return nil, h.ArgErr()
			}
			s.SignWithRoot = true
		default:
			handled, err := s.RevExt.parseOption(h.Dispenser)
			if !handled {
				return nil, h.Errf("unrecognized ACME server directive: %s", h.Val())
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if err := s.RevExt.validate(); err != nil {
		return nil, h.Err(err.Error())
	}
	vals := h.NewRoute(matcherSet, &s)
	if ca == nil {
		return vals, nil
	}
	return append(vals, httpcaddyfile.ConfigValue{Class: "pki.ca", Value: ca}), nil
}

// Interface guards
var (
	_ caddyhttp.MiddlewareHandler     = (*ACMEServer)(nil)
	_ caddy.Provisioner               = (*ACMEServer)(nil)
	_ caddy.CleanerUpper              = (*ACMEServer)(nil)
	_ provisioner.CertificateEnforcer = enforcer{}
)
