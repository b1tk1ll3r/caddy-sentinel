package protocol

import (
	"crypto/tls"
	"strings"
)

// TLSCount counts connections of one host with one TLS label.
type TLSCount struct {
	Host  string `json:"h"`
	TLS   string `json:"t"` // TLSLabel, "" = plain HTTP
	Count int64  `json:"c"`
	Inst  string `json:"inst,omitempty"` // set by the panel
}

// TLSLabel describes a connection as "<version>/<key exchange>", e.g.
// "1.3/X25519MLKEM768" or "1.2/X25519". Plain HTTP: "".
func TLSLabel(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	v := strings.TrimPrefix(tls.VersionName(cs.Version), "TLS ")
	kx := "?"
	if cs.CurveID != 0 {
		kx = cs.CurveID.String()
	}
	return v + "/" + kx
}

// TLSPostQuantum: the label's key exchange is (hybrid) post-quantum
// (ML-KEM).
func TLSPostQuantum(label string) bool {
	_, kx, _ := strings.Cut(label, "/")
	return strings.Contains(strings.ToUpper(kx), "MLKEM")
}
