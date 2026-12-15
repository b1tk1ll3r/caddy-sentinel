package pkirev

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Defaults for the validity of CRLs and OCSP answers. A client keeps using
// a CRL until its nextUpdate, so a short validity makes revocations take
// effect sooner; a long one survives a longer outage of the distribution
// point.
const (
	DefaultCRLValidity  = 4 * time.Hour
	DefaultOCSPValidity = time.Hour
)

// ErrIssuerExpired: no CRL or OCSP answers for expired issuers.
var ErrIssuerExpired = errors.New("Aussteller abgelaufen")

type crlEntry struct {
	der      []byte
	this     time.Time
	next     time.Time
	number   *big.Int
	count    int
	gen      uint64
	validity time.Duration
}

// CRLState is what the panel shows about a CRL.
type CRLState struct {
	Number     string `json:"number"`
	ThisUpdate int64  `json:"this_update"`
	NextUpdate int64  `json:"next_update"`
	Entries    int    `json:"entries"`
	Size       int    `json:"size"`
}

// crlFor returns the current CRL of the issuer with the given SKI, signing
// a new one when the revocations changed or half its validity is over.
// Caller holds s.mu.
func (s *caState) crlFor(ctx context.Context, ski string, validity time.Duration) (*crlEntry, error) {
	if validity <= 0 {
		validity = DefaultCRLValidity
	}
	if err := s.loadRevs(ctx, false); err != nil {
		return nil, err
	}
	now := time.Now()
	if e := s.crls[ski]; e != nil && e.gen == s.gen && e.validity == validity && now.Before(e.this.Add(validity/2)) {
		return e, nil
	}
	sg, err := s.signerFor(ctx, ski)
	if err != nil {
		return nil, err
	}
	if !now.Before(sg.cert.NotAfter) {
		return nil, ErrIssuerExpired
	}
	var entries []x509.RevocationListEntry
	for _, r := range s.allRevs() {
		if r.Issuer != ski {
			continue
		}
		// expired certificates may leave the list (RFC 5280 3.3)
		if r.NotAfter != 0 && r.NotAfter < now.Unix() {
			continue
		}
		n, ok := parseSerial(r.Serial)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: time.Unix(r.RevokedAt, 0).UTC(), ReasonCode: r.Reason})
	}
	// CRL numbers must grow; nanoseconds since 1970 do that across restarts
	// and across instances that share the storage
	num := big.NewInt(now.UnixNano())
	if s.lastNumber != nil && num.Cmp(s.lastNumber) <= 0 {
		num = new(big.Int).Add(s.lastNumber, big.NewInt(1))
	}
	this := now.Add(-time.Minute).UTC().Truncate(time.Second) // small clock skew
	next := now.Add(validity).UTC().Truncate(time.Second)
	if next.After(sg.cert.NotAfter) {
		next = sg.cert.NotAfter
	}
	tmpl := &x509.RevocationList{Number: num, ThisUpdate: this, NextUpdate: next, RevokedCertificateEntries: entries}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, sg.cert, sg.key)
	if err != nil {
		return nil, err
	}
	e := &crlEntry{der: der, this: this, next: next, number: num, count: len(entries), gen: s.gen, validity: validity}
	s.crls[ski] = e
	s.lastNumber = num
	return e, nil
}

func (e *crlEntry) state() *CRLState {
	return &CRLState{Number: e.number.String(), ThisUpdate: e.this.Unix(), NextUpdate: e.next.Unix(), Entries: e.count, Size: len(e.der)}
}

// ---------------------------------------------------------------- OCSP

type ocspEntry struct {
	der     []byte
	status  int
	gen     uint64
	created time.Time
	next    time.Time
}

const maxOCSPCache = 20000

// issuerKeyHash: hash of the subjectPublicKey BIT STRING (RFC 6960 4.1.1).
func issuerKeyHash(c *x509.Certificate, h crypto.Hash) ([]byte, error) {
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, err
	}
	var hh hash.Hash
	switch h {
	case crypto.SHA1:
		hh = sha1.New()
	case crypto.SHA256:
		hh = sha256.New()
	case crypto.SHA384:
		hh = sha512.New384()
	case crypto.SHA512:
		hh = sha512.New()
	default:
		return nil, errors.New("Hash-Verfahren nicht unterstützt")
	}
	hh.Write(spki.PublicKey.RightAlign())
	return hh.Sum(nil), nil
}

// ocspIssuer finds the issuer a request refers to. Caller holds s.mu.
func (s *caState) ocspIssuer(ctx context.Context, req *ocsp.Request) (*signer, error) {
	k := hex.EncodeToString([]byte{byte(req.HashAlgorithm)}) + hex.EncodeToString(req.IssuerKeyHash)
	if ski, ok := s.keyHashes[k]; ok {
		return s.signerFor(ctx, ski)
	}
	cands := s.issuers(ctx)
	if s.ca != nil {
		if r := s.ca.RootCertificate(); r != nil {
			if sg, err := s.signerFor(ctx, skiOf(r)); err == nil {
				cands = append(cands, sg)
			}
		}
	}
	for _, sg := range cands {
		h, err := issuerKeyHash(sg.cert, req.HashAlgorithm)
		if err != nil {
			return nil, err
		}
		if equalBytes(h, req.IssuerKeyHash) {
			if len(s.keyHashes) > 1000 {
				s.keyHashes = map[string]string{}
			}
			s.keyHashes[k] = skiOf(sg.cert)
			return sg, nil
		}
	}
	return nil, errors.New("unbekannter Aussteller")
}

// OCSPRespond answers a DER-encoded OCSP request. It always returns a
// response to send (error responses included); err is only for the log.
func (s *caState) OCSPRespond(ctx context.Context, der []byte, validity time.Duration) ([]byte, time.Time, error) {
	if validity <= 0 {
		validity = DefaultOCSPValidity
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.OCSPRequests++
	s.stats.LastOCSP = time.Now().Unix()
	req, err := ocsp.ParseRequest(der)
	if err != nil {
		s.stats.OCSPErrors++
		return ocsp.MalformedRequestErrorResponse, time.Time{}, err
	}
	if err := s.loadRevs(ctx, false); err != nil {
		s.stats.OCSPErrors++
		return ocsp.InternalErrorErrorResponse, time.Time{}, err
	}
	_ = s.loadIssued(ctx, false)
	sg, err := s.ocspIssuer(ctx, req)
	if err != nil {
		s.stats.OCSPErrors++
		return ocsp.UnauthorizedErrorResponse, time.Time{}, err
	}
	now := time.Now()
	if !now.Before(sg.cert.NotAfter) {
		s.stats.OCSPErrors++
		return ocsp.UnauthorizedErrorResponse, time.Time{}, ErrIssuerExpired
	}
	ski, serial := skiOf(sg.cert), serialString(req.SerialNumber)
	ck := ski + "|" + req.HashAlgorithm.String() + "|" + serial
	if e := s.ocsps[ck]; e != nil && e.gen == s.gen && now.Sub(e.created) < validity/4 && now.Before(e.next) {
		s.count(e.status)
		return e.der, e.next, nil
	}
	tmpl := ocsp.Response{
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now.Add(-time.Minute).UTC().Truncate(time.Second),
		NextUpdate:   now.Add(validity).UTC().Truncate(time.Second),
		IssuerHash:   req.HashAlgorithm,
		Status:       ocsp.Unknown,
	}
	if tmpl.NextUpdate.After(sg.cert.NotAfter) {
		tmpl.NextUpdate = sg.cert.NotAfter
	}
	if r, ok := s.revocationFor(ski, serial); ok {
		tmpl.Status, tmpl.RevokedAt, tmpl.RevocationReason = ocsp.Revoked, time.Unix(r.RevokedAt, 0).UTC(), r.Reason
	} else if is, ok := s.issued[serial]; ok && is.Issuer == ski {
		tmpl.Status = ocsp.Good
	}
	out, err := ocsp.CreateResponse(sg.cert, sg.cert, tmpl, sg.key)
	if err != nil {
		s.stats.OCSPErrors++
		return ocsp.InternalErrorErrorResponse, time.Time{}, err
	}
	if len(s.ocsps) >= maxOCSPCache {
		s.ocsps = map[string]*ocspEntry{}
	}
	s.ocsps[ck] = &ocspEntry{der: out, status: tmpl.Status, gen: s.gen, created: now, next: tmpl.NextUpdate}
	s.count(tmpl.Status)
	return out, tmpl.NextUpdate, nil
}

func (s *caState) count(status int) {
	switch status {
	case ocsp.Good:
		s.stats.OCSPGood++
	case ocsp.Revoked:
		s.stats.OCSPRevoked++
	default:
		s.stats.OCSPUnknown++
	}
}
