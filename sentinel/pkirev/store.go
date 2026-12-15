// Package pkirev extends Caddy's internal CA with revocation information:
//
//   - tls.issuance.internal_extended: like "tls internal", but certificates
//     can carry the RFC 9608 noRevAvail extension, a CRL distribution point,
//     an OCSP address and the address of the issuing certificate (AIA)
//   - http.handlers.sentinel_pki (directive sentinel_pki): serves the CRLs,
//     the OCSP responder and the CA certificates over HTTP
//   - admin.api.sentinel_pki: revoke certificates, list revocations, CRL
//     status (used by the Sentinel panel)
//
// Caddy rotates its intermediate certificates. Every CRL therefore belongs
// to exactly one issuer, addressed by the issuer's subject key identifier
// (/crl/<ca>/<ski>.crl). The issuer keeps a copy of every intermediate it
// signed with (certificate and key, in Caddy's storage next to Caddy's own
// CA files), so CRLs and OCSP answers for certificates of earlier
// intermediates stay possible until those intermediates expire.
package pkirev

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddypki"
	"github.com/caddyserver/certmagic"
	"github.com/smallstep/nosql"
)

// Revocation reasons (RFC 5280, 5.3.1).
const (
	ReasonUnspecified          = 0
	ReasonKeyCompromise        = 1
	ReasonCACompromise         = 2
	ReasonAffiliationChanged   = 3
	ReasonSuperseded           = 4
	ReasonCessationOfOperation = 5
	ReasonCertificateHold      = 6
	ReasonPrivilegeWithdrawn   = 9
)

// ValidReason: the reasons an end-entity certificate may be revoked for.
func ValidReason(r int) bool {
	switch r {
	case 0, 1, 3, 4, 5, 6, 9:
		return true
	}
	return false
}

// Revocation is one revoked certificate.
type Revocation struct {
	Serial    string   `json:"serial"` // lower-case hex without leading zeros
	Reason    int      `json:"reason"`
	RevokedAt int64    `json:"revoked_at"`
	Issuer    string   `json:"issuer"` // SKI of the issuing certificate (hex)
	NotAfter  int64    `json:"not_after,omitempty"`
	Names     []string `json:"names,omitempty"`
	By        string   `json:"by,omitempty"`
	Note      string   `json:"note,omitempty"`
	Source    string   `json:"source,omitempty"` // "acme": revoked by an ACME client
}

// Issued is one certificate issued by internal_extended.
type Issued struct {
	Serial    string   `json:"serial"`
	Issuer    string   `json:"issuer"`
	NotBefore int64    `json:"not_before"`
	NotAfter  int64    `json:"not_after"`
	Names     []string `json:"names,omitempty"`
	Ext       string   `json:"ext,omitempty"` // norevavail | crl | ocsp | crl+ocsp | ""
	CA        bool     `json:"ca,omitempty"`  // an intermediate, issued by the root
}

type revFile struct {
	Version     int          `json:"version"`
	Updated     int64        `json:"updated"`
	Revocations []Revocation `json:"revocations"`
}

type issuedFile struct {
	Version int      `json:"version"`
	Issued  []Issued `json:"issued"`
}

// signer is a certificate that signs certificates, CRLs and OCSP answers.
type signer struct {
	cert    *x509.Certificate
	key     crypto.Signer
	current bool
	root    bool
}

// caState is shared by the issuer, the HTTP handler and the admin API.
type caState struct {
	mu      sync.Mutex
	id      string
	storage certmagic.Storage
	ca      *caddypki.CA

	revs     []Revocation
	revsMod  time.Time
	revsAt   time.Time
	revsSeen bool
	gen      uint64 // changes whenever the revocations change

	issued   map[string]Issued
	issuedAt time.Time

	signers   map[string]*signer // by SKI
	archived  map[string]bool
	keyHashes map[string]string // hash alg + issuer key hash -> SKI
	listedAt  time.Time

	// revocations made by ACME clients (database of acme_server_extended)
	acmeSrc  nosql.DB
	acmeRevs []Revocation
	acmeAt   time.Time
	acmeSig  string

	crls         map[string]*crlEntry
	lastNumber   *big.Int
	crlValidity  time.Duration // as configured at the sentinel_pki handler
	ocspValidity time.Duration
	ocsps        map[string]*ocspEntry

	stats Stats

	// intermediates (app sentinel_pki)
	interPol     *IntermediatePolicy
	interLast    time.Time
	interLastErr string
}

// Stats counts requests since the start of the process.
type Stats struct {
	CRLRequests  int64 `json:"crl_requests"`
	OCSPRequests int64 `json:"ocsp_requests"`
	OCSPGood     int64 `json:"ocsp_good"`
	OCSPRevoked  int64 `json:"ocsp_revoked"`
	OCSPUnknown  int64 `json:"ocsp_unknown"`
	OCSPErrors   int64 `json:"ocsp_errors"`
	LastOCSP     int64 `json:"last_ocsp,omitempty"`
	LastCRL      int64 `json:"last_crl,omitempty"`
	IssuedHere   int64 `json:"issued"`
}

var (
	regMu sync.Mutex
	reg   = map[string]*caState{}
)

// stateFor returns the shared state of a CA and updates its references.
func stateFor(id string, storage certmagic.Storage, ca *caddypki.CA) *caState {
	regMu.Lock()
	defer regMu.Unlock()
	s := reg[id]
	if s == nil {
		s = &caState{id: id, issued: map[string]Issued{}, signers: map[string]*signer{}, archived: map[string]bool{},
			keyHashes: map[string]string{}, crls: map[string]*crlEntry{}, ocsps: map[string]*ocspEntry{}}
		reg[id] = s
	}
	s.mu.Lock()
	if storage != nil && s.storage != storage {
		// another storage is another CA as far as revocations go
		s.storage = storage
		s.revs, s.revsSeen, s.revsMod = nil, false, time.Time{}
		s.revsAt, s.issuedAt, s.listedAt = time.Time{}, time.Time{}, time.Time{}
		s.issued, s.signers, s.archived = map[string]Issued{}, map[string]*signer{}, map[string]bool{}
		s.acmeRevs, s.acmeSig, s.acmeAt = nil, "", time.Time{}
		s.crls, s.ocsps = map[string]*crlEntry{}, map[string]*ocspEntry{}
		s.gen++
	}
	if ca != nil && s.ca != ca {
		s.ca = ca
		// the current intermediate may have changed
		for k, sg := range s.signers {
			if sg.current || sg.root {
				delete(s.signers, k)
			}
		}
		s.keyHashes = map[string]string{}
	}
	s.mu.Unlock()
	return s
}

func existingState(id string) *caState {
	regMu.Lock()
	defer regMu.Unlock()
	return reg[id]
}

// ---------------------------------------------------------------- helpers

// NormSerial: lower-case hex without colons or leading zeros.
func NormSerial(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, ":", "")))
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func serialString(n *big.Int) string { return n.Text(16) }

func parseSerial(s string) (*big.Int, bool) {
	n, ok := new(big.Int).SetString(NormSerial(s), 16)
	return n, ok
}

func skiOf(c *x509.Certificate) string { return hex.EncodeToString(c.SubjectKeyId) }

// ValidSKI: hex of a key identifier (also used in URLs and storage keys).
func ValidSKI(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

// ValidCAID: Caddy CA IDs as they appear in URLs and storage keys.
func ValidCAID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return !strings.HasPrefix(s, ".")
}

func (s *caState) key(parts ...string) string {
	return path.Join(append([]string{"sentinel_pki", s.id}, parts...)...)
}

func sameKey(a crypto.PublicKey, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if x, ok := a.(eq); ok {
		return x.Equal(b)
	}
	return false
}

// ---------------------------------------------------------------- revocations

const reloadEvery = 20 * time.Second

// loadRevs refreshes the revocation list from storage (other instances may
// share the storage). Caller holds s.mu.
func (s *caState) loadRevs(ctx context.Context, force bool) error {
	if s.storage == nil {
		return errors.New("kein Speicher")
	}
	s.loadACMERevs(ctx, force)
	if !force && s.revsSeen && time.Since(s.revsAt) < reloadEvery {
		return nil
	}
	k := s.key("revocations.json")
	info, err := s.storage.Stat(ctx, k)
	if errors.Is(err, fs.ErrNotExist) {
		if len(s.revs) > 0 || !s.revsSeen {
			s.gen++
		}
		s.revs, s.revsSeen, s.revsAt, s.revsMod = nil, true, time.Now(), time.Time{}
		return nil
	}
	if err != nil {
		return err
	}
	if s.revsSeen && info.Modified.Equal(s.revsMod) {
		s.revsAt = time.Now()
		return nil
	}
	b, err := s.storage.Load(ctx, k)
	if err != nil {
		return err
	}
	var f revFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("Sperrliste %s beschädigt: %v", k, err)
	}
	s.revs, s.revsSeen, s.revsAt, s.revsMod = f.Revocations, true, time.Now(), info.Modified
	s.gen++
	return nil
}

func (s *caState) saveRevs(ctx context.Context, revs []Revocation) error {
	sort.Slice(revs, func(i, j int) bool { return revs[i].RevokedAt > revs[j].RevokedAt })
	b, err := json.MarshalIndent(revFile{Version: 1, Updated: time.Now().Unix(), Revocations: revs}, "", " ")
	if err != nil {
		return err
	}
	k := s.key("revocations.json")
	if err := s.storage.Store(ctx, k, b); err != nil {
		return err
	}
	s.revs = revs
	s.revsAt = time.Now()
	if info, err := s.storage.Stat(ctx, k); err == nil {
		s.revsMod = info.Modified
	}
	s.gen++
	s.crls = map[string]*crlEntry{}
	s.ocsps = map[string]*ocspEntry{}
	return nil
}

// withLock runs fn under the storage lock of this CA (instances may share
// the storage) and s.mu.
func (s *caState) withLock(ctx context.Context, fn func() error) error {
	s.mu.Lock()
	st := s.storage
	s.mu.Unlock()
	if st == nil {
		return errors.New("kein Speicher")
	}
	lk := "sentinel_pki_" + s.id
	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := st.Lock(lctx, lk); err != nil {
		return fmt.Errorf("Sperre des Speichers: %v", err)
	}
	defer func() { _ = st.Unlock(context.Background(), lk) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn()
}

// ErrAlreadyRevoked: the serial is already on the list.
var ErrAlreadyRevoked = errors.New("Zertifikat ist bereits gesperrt")

// Revoke adds a certificate to the revocation list.
func (s *caState) Revoke(ctx context.Context, r Revocation) (Revocation, error) {
	r.Serial = NormSerial(r.Serial)
	if _, ok := parseSerial(r.Serial); !ok || r.Serial == "0" {
		return r, errors.New("ungültige Seriennummer")
	}
	if !ValidReason(r.Reason) {
		return r, errors.New("ungültiger Sperrgrund")
	}
	r.Issuer = strings.ToLower(r.Issuer)
	if len(r.Note) > 500 {
		r.Note = r.Note[:500]
	}
	err := s.withLock(ctx, func() error {
		if err := s.loadRevs(ctx, true); err != nil {
			return err
		}
		_ = s.loadIssued(ctx, true)
		if is, ok := s.issued[r.Serial]; ok {
			if r.Issuer == "" {
				r.Issuer = is.Issuer
			}
			if r.NotAfter == 0 {
				r.NotAfter = is.NotAfter
			}
			if len(r.Names) == 0 {
				r.Names = is.Names
			}
		}
		if r.Issuer == "" || !ValidSKI(r.Issuer) {
			return errors.New("Aussteller (Schlüsselkennung des Intermediates) unbekannt – Seriennummer stammt nicht von diesem Issuer")
		}
		for _, x := range s.acmeRevs {
			if x.Serial == r.Serial && x.Issuer == r.Issuer {
				return ErrAlreadyRevoked
			}
		}
		for i, x := range s.revs {
			if x.Serial == r.Serial && x.Issuer == r.Issuer {
				if x.Reason == ReasonCertificateHold && r.Reason != ReasonCertificateHold {
					// a hold becomes a final revocation (RFC 5280 5.3.1)
					revs := append([]Revocation(nil), s.revs...)
					r.RevokedAt = x.RevokedAt
					revs[i] = r
					return s.saveRevs(ctx, revs)
				}
				return ErrAlreadyRevoked
			}
		}
		if r.RevokedAt == 0 {
			r.RevokedAt = time.Now().Unix()
		}
		if err := s.saveRevs(ctx, append(append([]Revocation(nil), s.revs...), r)); err != nil {
			return err
		}
		s.dropStaples(ctx, r.Names)
		return nil
	})
	return r, err
}

// dropStaples deletes stored OCSP staples of the names, so a Caddy that
// starts (or another instance that loads the certificate) asks the
// responder again, learns about the revocation and replaces its
// certificate. A running Caddy notices it with its next OCSP refresh.
func (s *caState) dropStaples(ctx context.Context, names []string) {
	if len(names) == 0 {
		return
	}
	keys, err := s.storage.List(ctx, "ocsp", false)
	if err != nil {
		return
	}
	for _, k := range keys {
		b := path.Base(k)
		for _, n := range names {
			if strings.HasPrefix(b, certmagic.StorageKeys.Safe(n)+"-") {
				_ = s.storage.Delete(ctx, k)
				break
			}
		}
	}
}

// Unrevoke releases a certificate on hold (only reason certificateHold can
// be taken back).
func (s *caState) Unrevoke(ctx context.Context, serial, issuer string) error {
	serial = NormSerial(serial)
	issuer = strings.ToLower(issuer)
	return s.withLock(ctx, func() error {
		if err := s.loadRevs(ctx, true); err != nil {
			return err
		}
		for i, x := range s.revs {
			if x.Serial == serial && (issuer == "" || x.Issuer == issuer) {
				if x.Reason != ReasonCertificateHold {
					return errors.New("nur vorläufige Sperren (certificateHold) lassen sich aufheben – eine endgültige Sperre gilt bis zum Ablauf des Zertifikats")
				}
				revs := append(append([]Revocation(nil), s.revs[:i]...), s.revs[i+1:]...)
				return s.saveRevs(ctx, revs)
			}
		}
		return errors.New("Zertifikat ist nicht gesperrt")
	})
}

func (s *caState) revocationFor(issuer, serial string) (Revocation, bool) {
	for _, x := range s.allRevs() {
		if x.Serial == serial && x.Issuer == issuer {
			return x, true
		}
	}
	return Revocation{}, false
}

// ---------------------------------------------------------------- issued index

func (s *caState) loadIssued(ctx context.Context, force bool) error {
	if !force && !s.issuedAt.IsZero() && time.Since(s.issuedAt) < reloadEvery {
		return nil
	}
	b, err := s.storage.Load(ctx, s.key("issued.json"))
	if errors.Is(err, fs.ErrNotExist) {
		s.issuedAt = time.Now()
		return nil
	}
	if err != nil {
		return err
	}
	var f issuedFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	m := make(map[string]Issued, len(f.Issued))
	for _, x := range f.Issued {
		m[x.Serial] = x
	}
	s.issued, s.issuedAt = m, time.Now()
	return nil
}

// recordIssued notes a freshly issued certificate (for OCSP "good" answers
// and for revocations by serial number).
func (s *caState) recordIssued(ctx context.Context, is Issued) error {
	return s.withLock(ctx, func() error {
		if err := s.loadIssued(ctx, true); err != nil {
			return err
		}
		cut := time.Now().Add(-24 * time.Hour).Unix()
		out := make([]Issued, 0, len(s.issued)+1)
		for _, x := range s.issued {
			if x.NotAfter >= cut && x.Serial != is.Serial {
				out = append(out, x)
			}
		}
		out = append(out, is)
		sort.Slice(out, func(i, j int) bool { return out[i].NotBefore > out[j].NotBefore })
		if len(out) > 50000 {
			out = out[:50000]
		}
		b, err := json.Marshal(issuedFile{Version: 1, Issued: out})
		if err != nil {
			return err
		}
		if err := s.storage.Store(ctx, s.key("issued.json"), b); err != nil {
			return err
		}
		m := make(map[string]Issued, len(out))
		for _, x := range out {
			m[x.Serial] = x
		}
		s.issued, s.issuedAt = m, time.Now()
		s.stats.IssuedHere++
		// an "unknown" OCSP answer for this serial may be cached
		for k := range s.ocsps {
			if strings.HasSuffix(k, "|"+is.Serial) {
				delete(s.ocsps, k)
			}
		}
		return nil
	})
}

// ---------------------------------------------------------------- signers

// archive keeps a copy of an intermediate and its key, so CRLs and OCSP
// answers for its certificates can still be signed after Caddy rotated it.
func (s *caState) archive(ctx context.Context, c *x509.Certificate, key crypto.Signer) error {
	ski := skiOf(c)
	s.mu.Lock()
	done := s.archived[ski]
	st := s.storage
	s.mu.Unlock()
	if done || st == nil || ski == "" {
		return nil
	}
	if !sameKey(key.Public(), c.PublicKey) {
		return errors.New("Schlüssel passt nicht zum Zertifikat")
	}
	kc, kk := s.key("issuers", ski+".crt"), s.key("issuers", ski+".key")
	if !st.Exists(ctx, kc) || !st.Exists(ctx, kk) {
		keyPEM, err := certmagic.PEMEncodePrivateKey(key)
		if err != nil {
			return err
		}
		if err := st.Store(ctx, kk, keyPEM); err != nil {
			return err
		}
		if err := st.Store(ctx, kc, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.archived[ski] = true
	s.listedAt = time.Time{}
	s.mu.Unlock()
	return nil
}

// signerFor finds the certificate and key with the given SKI: the current
// intermediate, the root, or an archived intermediate. Caller holds s.mu.
func (s *caState) signerFor(ctx context.Context, ski string) (*signer, error) {
	if sg, ok := s.signers[ski]; ok {
		return sg, nil
	}
	if s.ca != nil {
		if chain := s.ca.IntermediateCertificateChain(); len(chain) > 0 && skiOf(chain[0]) == ski {
			if k := s.ca.IntermediateKey(); k != nil && sameKey(k.Public(), chain[0].PublicKey) {
				sg := &signer{cert: chain[0], key: k, current: true}
				s.signers[ski] = sg
				return sg, nil
			}
		}
		if r := s.ca.RootCertificate(); r != nil && skiOf(r) == ski {
			k, err := s.ca.RootKey()
			if err != nil {
				return nil, fmt.Errorf("Root-Schlüssel: %v", err)
			}
			sg := &signer{cert: r, key: k, root: true}
			s.signers[ski] = sg
			return sg, nil
		}
	}
	if s.storage == nil || !ValidSKI(ski) {
		return nil, fs.ErrNotExist
	}
	cb, err := s.storage.Load(ctx, s.key("issuers", ski+".crt"))
	if err != nil {
		return nil, err
	}
	kb, err := s.storage.Load(ctx, s.key("issuers", ski+".key"))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(cb)
	if blk == nil {
		return nil, errors.New("Archiv-Zertifikat beschädigt")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := certmagic.PEMDecodePrivateKey(kb)
	if err != nil {
		return nil, err
	}
	if !sameKey(k.Public(), c.PublicKey) || skiOf(c) != ski {
		return nil, errors.New("Archiv passt nicht zusammen")
	}
	sg := &signer{cert: c, key: k}
	s.signers[ski] = sg
	return sg, nil
}

// IssuerInfo describes a certificate that signed end-entity certificates.
type IssuerInfo struct {
	SKI      string    `json:"ski"`
	Subject  string    `json:"subject"`
	NotAfter int64     `json:"not_after"`
	Current  bool      `json:"current,omitempty"`
	Root     bool      `json:"root,omitempty"`
	Archived bool      `json:"archived,omitempty"`
	CRL      *CRLState `json:"crl,omitempty"`
	CRLError string    `json:"crl_error,omitempty"`
}

// issuers lists the current intermediate, the root and every archived
// intermediate that has not expired. Caller holds s.mu.
func (s *caState) issuers(ctx context.Context) []*signer {
	var out []*signer
	seen := map[string]bool{}
	add := func(sg *signer, err error) {
		if err == nil && sg != nil && !seen[skiOf(sg.cert)] {
			seen[skiOf(sg.cert)] = true
			out = append(out, sg)
		}
	}
	if s.ca != nil {
		if chain := s.ca.IntermediateCertificateChain(); len(chain) > 0 {
			add(s.signerFor(ctx, skiOf(chain[0])))
		}
	}
	if s.storage != nil {
		keys, _ := s.storage.List(ctx, s.key("issuers"), false)
		for _, k := range keys {
			if strings.HasSuffix(k, ".crt") {
				ski := strings.TrimSuffix(path.Base(k), ".crt")
				if ValidSKI(ski) {
					add(s.signerFor(ctx, ski))
				}
			}
		}
	}
	now := time.Now()
	kept := out[:0]
	for _, sg := range out {
		if now.Before(sg.cert.NotAfter) {
			kept = append(kept, sg)
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].current != kept[j].current {
			return kept[i].current
		}
		return kept[i].cert.NotAfter.After(kept[j].cert.NotAfter)
	})
	return kept
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func equalBytes(a, b []byte) bool { return bytes.Equal(a, b) }

// ---------------------------------------------------------------- ACME revocations

// setACMESource: the database of an acme_server_extended for this CA.
func (s *caState) setACMESource(d nosql.DB) {
	s.mu.Lock()
	s.acmeSrc, s.acmeAt = d, time.Time{}
	s.mu.Unlock()
}

func (s *caState) dropACMESource(d nosql.DB) {
	s.mu.Lock()
	if s.acmeSrc == d {
		s.acmeSrc = nil
	}
	s.mu.Unlock()
}

var (
	acmeRevokedTable = []byte("revoked_x509_certs")
	acmeCertsTable   = []byte("x509_certs")
)

// acmeRevoked is db.RevokedCertificateInfo of smallstep.
type acmeRevoked struct {
	Serial     string
	ReasonCode int
	Reason     string
	RevokedAt  time.Time
	ExpiresAt  time.Time
}

// loadACMERevs reads revocations made through ACME. Caller holds s.mu.
// Errors keep the previous list (the database may be closing).
func (s *caState) loadACMERevs(ctx context.Context, force bool) {
	if s.acmeSrc == nil {
		if len(s.acmeRevs) > 0 {
			// keep them: the handler may come back with the next config
			return
		}
		return
	}
	if !force && !s.acmeAt.IsZero() && time.Since(s.acmeAt) < reloadEvery {
		return
	}
	s.acmeAt = time.Now()
	entries, err := s.acmeSrc.List(acmeRevokedTable)
	if err != nil {
		return
	}
	_ = s.loadIssued(ctx, false)
	out := make([]Revocation, 0, len(entries))
	var sig strings.Builder
	for _, e := range entries {
		var ri acmeRevoked
		if json.Unmarshal(e.Value, &ri) != nil {
			continue
		}
		n, ok := new(big.Int).SetString(ri.Serial, 10)
		if !ok {
			continue
		}
		r := Revocation{Serial: serialString(n), Reason: ri.ReasonCode, RevokedAt: ri.RevokedAt.Unix(), By: "ACME", Note: ri.Reason, Source: "acme"}
		if !ri.ExpiresAt.IsZero() {
			r.NotAfter = ri.ExpiresAt.Unix()
		}
		if is, ok := s.issued[r.Serial]; ok {
			r.Issuer, r.Names = is.Issuer, is.Names
		} else if der, err := s.acmeSrc.Get(acmeCertsTable, []byte(ri.Serial)); err == nil {
			if c, err := x509.ParseCertificate(der); err == nil {
				r.Issuer, r.Names, r.NotAfter = hex.EncodeToString(c.AuthorityKeyId), leafNamesOf(c), c.NotAfter.Unix()
			}
		}
		if r.Issuer == "" || !ValidReason(r.Reason) {
			continue
		}
		out = append(out, r)
		fmt.Fprintf(&sig, "%s/%s/%d;", r.Issuer, r.Serial, r.Reason)
	}
	if sig.String() != s.acmeSig {
		s.acmeRevs, s.acmeSig = out, sig.String()
		s.gen++
		s.crls = map[string]*crlEntry{}
		s.ocsps = map[string]*ocspEntry{}
	}
}

// allRevs: own revocations first, then those made by ACME clients.
func (s *caState) allRevs() []Revocation {
	if len(s.acmeRevs) == 0 {
		return s.revs
	}
	seen := make(map[string]bool, len(s.revs))
	out := make([]Revocation, 0, len(s.revs)+len(s.acmeRevs))
	for _, r := range s.revs {
		seen[r.Issuer+"/"+r.Serial] = true
		out = append(out, r)
	}
	for _, r := range s.acmeRevs {
		if !seen[r.Issuer+"/"+r.Serial] {
			out = append(out, r)
		}
	}
	return out
}
