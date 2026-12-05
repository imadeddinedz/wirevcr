//go:build !js && !wasm

package platform

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caCertFilename   = "wirevcr-ca.crt"
	caKeyFilename    = "wirevcr-ca.key"
	defaultLeafLimit = 512
)

// LocalCA manages a persistent ECDSA P-256 Root CA and a concurrency-safe
// LRU cache of on-demand SAN leaf certificates for HTTPS CONNECT MITM.
type LocalCA struct {
	dir      string
	certPath string
	keyPath  string
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey

	mu        sync.Mutex
	maxCached int
	lru       *list.List
	cache     map[string]*list.Element
}

type leafCacheEntry struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// EnsureLocalCA loads an existing ECDSA P-256 Root CA from dir, or generates
// and persists a new wirevcr-ca.crt + wirevcr-ca.key pair when missing.
func EnsureLocalCA(dir string) (*LocalCA, error) {
	if strings.TrimSpace(dir) == "" {
		dir = filepath.Join(ConfigDir(), "ca")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ca dir %q: %w", dir, err)
	}

	certPath := filepath.Join(dir, caCertFilename)
	keyPath := filepath.Join(dir, caKeyFilename)

	if fileExists(certPath) && fileExists(keyPath) {
		caCert, caKey, err := loadLocalCA(certPath, keyPath)
		if err == nil {
			return newLocalCA(dir, certPath, keyPath, caCert, caKey), nil
		}
		return nil, err
	}

	caCert, caKey, err := generateAndSaveCA(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return newLocalCA(dir, certPath, keyPath, caCert, caKey), nil
}

func newLocalCA(dir, certPath, keyPath string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) *LocalCA {
	return &LocalCA{
		dir:       dir,
		certPath:  certPath,
		keyPath:   keyPath,
		caCert:    caCert,
		caKey:     caKey,
		maxCached: defaultLeafLimit,
		lru:       list.New(),
		cache:     make(map[string]*list.Element),
	}
}

// CACertPath returns the filesystem path to wirevcr-ca.crt.
func (c *LocalCA) CACertPath() string {
	if c == nil {
		return ""
	}
	return c.certPath
}

// CAKeyPath returns the filesystem path to wirevcr-ca.key.
func (c *LocalCA) CAKeyPath() string {
	if c == nil {
		return ""
	}
	return c.keyPath
}

// Cert returns the parsed X.509 Root CA certificate.
func (c *LocalCA) Cert() *x509.Certificate {
	if c == nil {
		return nil
	}
	return c.caCert
}

// LeafCertForHost returns a cached or freshly signed TLS leaf certificate
// containing an appropriate DNS or IP Subject Alternative Name for host.
func (c *LocalCA) LeafCertForHost(host string) (*tls.Certificate, error) {
	if c == nil || c.caCert == nil || c.caKey == nil {
		return nil, errors.New("local CA is not initialized")
	}

	cleanHost := normalizeCertHost(host)
	if cleanHost == "" {
		return nil, errors.New("host must not be empty")
	}

	now := time.Now()

	c.mu.Lock()
	if elem, ok := c.cache[cleanHost]; ok {
		entry := elem.Value.(*leafCacheEntry)
		if entry.expiresAt.After(now.Add(1 * time.Hour)) {
			c.lru.MoveToFront(elem)
			cert := entry.cert
			c.mu.Unlock()
			return cert, nil
		}
		c.lru.Remove(elem)
		delete(c.cache, cleanHost)
	}
	c.mu.Unlock()

	cert, expiresAt, err := c.signLeaf(cleanHost, now)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.cache[cleanHost]; ok {
		entry := elem.Value.(*leafCacheEntry)
		if entry.expiresAt.After(now.Add(1 * time.Hour)) {
			c.lru.MoveToFront(elem)
			return entry.cert, nil
		}
		c.lru.Remove(elem)
		delete(c.cache, cleanHost)
	}

	elem := c.lru.PushFront(&leafCacheEntry{
		host:      cleanHost,
		cert:      cert,
		expiresAt: expiresAt,
	})
	c.cache[cleanHost] = elem
	for c.lru.Len() > c.maxCached {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		c.lru.Remove(oldest)
		delete(c.cache, oldest.Value.(*leafCacheEntry).host)
	}

	return cert, nil
}

func (c *LocalCA) signLeaf(cleanHost string, now time.Time) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf serial: %w", err)
	}

	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.AddDate(1, 0, 0)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cleanHost,
			Organization: []string{"WireVCR MITM Leaf"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	if ip := net.ParseIP(cleanHost); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{cleanHost}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, &leafKey.PublicKey, c.caKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %q: %w", cleanHost, err)
	}

	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse signed leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	return tlsCert, notAfter, nil
}

func generateAndSaveCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "WireVCR Local Root CA",
			Organization: []string{"WireVCR"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, nil, fmt.Errorf("write CA cert: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write CA key: %w", err)
	}

	return cert, priv, nil
}

func loadLocalCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, nil, errors.New("CA certificate file is empty")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, errors.New("loaded certificate is not a CA")
	}
	ecKey, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("loaded CA private key is not ECDSA")
	}
	return cert, ecKey, nil
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return serial, nil
}

func normalizeCertHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(strings.TrimSpace(h))
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".wirevcr-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
