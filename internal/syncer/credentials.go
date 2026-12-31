package syncer

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"

	"github.com/creynal/msp-probe/internal/secret"
)

// Access tells where the API is, which site this is and where the secrets
// are, never what they contain.
type Access struct {
	Host       string
	Customer   string
	Site       string
	ClientCert string // optional, with ClientKey, or else TokenFile
	ClientKey  string
	TokenFile  string
	CAFile     string // empty: authorities of the system
}

type credentials struct {
	certificate *tls.Certificate
	token       string
	roots       *x509.CertPool
	digest      [sha256.Size]byte // tells whether the files changed
}

var tokenFormat = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

// load reads the files again for each series: the RMM may renew them while
// the service runs. Errors never quote their content.
func (a Access) load() (c credentials, err error) {
	hash := sha256.New()
	read := func(path string, private bool) []byte {
		if err != nil {
			return nil
		}
		var data []byte
		if data, err = secret.ReadFile(path, private); err == nil {
			fmt.Fprintf(hash, "%d:", len(data))
			hash.Write(data)
		}
		return data
	}
	if a.ClientCert != "" {
		cert, key := read(a.ClientCert, false), read(a.ClientKey, true)
		if err != nil {
			return c, err
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return c, fmt.Errorf("unusable probe certificate or key: %w", err)
		}
		c.certificate = &pair
	} else if a.TokenFile != "" {
		if c.token = strings.TrimSpace(string(read(a.TokenFile, true))); err != nil {
			return c, err
		}
		if len(c.token) < 16 || len(c.token) > 4096 || !tokenFormat.MatchString(c.token) {
			return c, fmt.Errorf("%s: expected a token of 16 to 4096 characters without spaces", a.TokenFile)
		}
	}
	if a.CAFile != "" {
		c.roots = x509.NewCertPool()
		if text := read(a.CAFile, false); err != nil {
			return c, err
		} else if !c.roots.AppendCertsFromPEM(text) {
			return c, fmt.Errorf("%s: no readable CA certificate", a.CAFile)
		}
	}
	hash.Sum(c.digest[:0])
	return c, nil
}
