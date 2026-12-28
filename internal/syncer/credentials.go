package syncer

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Access tells where the API is and where the secrets are, never what they
// contain.
type Access struct {
	Host       string
	ClientCert string // with ClientKey, or else TokenFile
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

const maxSecretFile = 64 << 10

var tokenFormat = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

// load reads the files again for each series: the RMM may renew them while
// the service runs. Errors never quote their content.
func (a Access) load() (c credentials, err error) {
	hash := sha256.New()
	read := func(path string, secret bool) []byte {
		if err != nil {
			return nil
		}
		var data []byte
		if data, err = ReadFile(path, secret); err == nil {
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
			return c, fmt.Errorf("certificat ou clé de la sonde inutilisable : %w", err)
		}
		c.certificate = &pair
	} else {
		if c.token = strings.TrimSpace(string(read(a.TokenFile, true))); err != nil {
			return c, err
		}
		if len(c.token) < 16 || len(c.token) > 4096 || !tokenFormat.MatchString(c.token) {
			return c, fmt.Errorf("%s : jeton de 16 à 4096 caractères sans espace attendu", a.TokenFile)
		}
	}
	if a.CAFile != "" {
		c.roots = x509.NewCertPool()
		if text := read(a.CAFile, false); err != nil {
			return c, err
		} else if !c.roots.AppendCertsFromPEM(text) {
			return c, fmt.Errorf("%s : aucun certificat d'autorité lisible", a.CAFile)
		}
	}
	hash.Sum(c.digest[:0])
	return c, nil
}

// ReadFile reads a small file. A secret must not be readable by others.
func ReadFile(path string, secret bool) ([]byte, error) {
	info, err := os.Stat(path) // before opening: a FIFO would block
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSecretFile {
		return nil, fmt.Errorf("%s : fichier ordinaire de 64 Kio au plus attendu", path)
	}
	if perm := info.Mode().Perm(); secret && perm&0o077 != 0 && !managed(path) {
		return nil, fmt.Errorf("%s : accessible à d'autres comptes (mode %04o), 0600 attendu", path, perm)
	}
	return os.ReadFile(path)
}

// managed recognizes the systemd credentials: their directory is private,
// but an access list makes their mode look wider.
func managed(path string) bool {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	return dir != "" && filepath.Dir(path) == filepath.Clean(dir)
}
