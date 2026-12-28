package netutil

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

// LoadTLSIdentity reads a certificate and its private key, and a dedicated CA pool.
func LoadTLSIdentity(certFile, keyFile, caFile string) (tls.Certificate, *x509.CertPool, error) {
	var cert tls.Certificate
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return cert, nil, fmt.Errorf("read TLS certificate: %w", err)
	}
	keyPEM, err := fsutil.ReadPrivateFile(keyFile)
	if err != nil {
		return cert, nil, fmt.Errorf("read private TLS key: %w", err)
	}
	defer clear(keyPEM)
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return cert, nil, fmt.Errorf("load TLS certificate and key: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return cert, nil, fmt.Errorf("read TLS CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return cert, nil, fmt.Errorf("no valid certificates in TLS CA file %q", caFile)
	}
	return cert, pool, nil
}
