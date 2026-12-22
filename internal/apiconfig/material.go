// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	maxCertificateSize = 256 << 10
	maxPrivateKeySize  = 64 << 10
	maxDSNSize         = 16 << 10
	maxRingKeySize     = 4 << 10
)

var projectedGeneration = regexp.MustCompile(`^\.\.[0-9]{4}(_[0-9]{2}){5}\.[0-9]+$`)

func validMaterialPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator) &&
		len(path) <= 4096 && !strings.ContainsAny(path, "\x00\r\n")
}

func readMaterial(path string, limit int, secret bool) ([]byte, error) {
	if !validMaterialPath(path) {
		return nil, trustedfile.ErrUnsafe
	}
	raw, err := trustedfile.Read(path, limit, secret)
	if err == nil {
		return raw, nil
	}
	return readProjected(path, limit, secret)
}

// LoadServer reads the public and private listener identities and the private
// controller client roots. The operations listener only serves internal HTTP.
func (c Config) LoadServer() (apiserver.Config, error) {
	public, err := loadKeyPair(c.Public.CertificateFile, c.Public.KeyFile)
	if err != nil {
		return apiserver.Config{}, fmt.Errorf("load public TLS identity: %w", err)
	}
	private, err := loadKeyPair(c.Private.CertificateFile, c.Private.KeyFile)
	if err != nil {
		return apiserver.Config{}, fmt.Errorf("load private TLS identity: %w", err)
	}
	roots, err := LoadRoots(c.Private.ClientCAFile)
	if err != nil {
		return apiserver.Config{}, fmt.Errorf("load controller client trust: %w", err)
	}
	server := apiserver.Config{
		PublicAddress:      c.Public.Address,
		PrivateAddress:     c.Private.Address,
		OpsAddress:         c.Ops.Address,
		PublicCertificate:  public,
		PrivateCertificate: private,
		ControllerRoots:    roots,
		ShutdownTimeout:    c.ShutdownTimeout.Value(),
	}
	if v := c.Runtime.Victoria; v != nil && v.MetricsProxy != nil {
		if err := v.MetricsProxy.gateway(&server, c.Public); err != nil {
			return apiserver.Config{}, err
		}
	}
	return server, nil
}

// LoadDatabase parses the file-backed runtime DSN and requires every configured
// database endpoint to verify its TLS identity with the explicit CA bundle.
// The store checks server-side runtime role privileges after connecting.
func (c Config) LoadDatabase() (*pgxpool.Config, error) {
	return c.Database.Load()
}

// Load reads an installed database profile from protected DSN and CA files.
func (d Database) Load() (*pgxpool.Config, error) {
	raw, err := readMaterial(d.DSNFile, maxDSNSize, true)
	if err != nil {
		return nil, errors.New("could not read trusted database DSN")
	}
	defer clear(raw)
	dsn := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(bytes.TrimSpace(dsn)) == 0 || !utf8.Valid(dsn) || bytes.ContainsAny(dsn, "\x00\r\n") {
		return nil, errors.New("database DSN file must contain one nonempty UTF-8 DSN")
	}
	cfg, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("database DSN is invalid")
	}
	roots, err := LoadRoots(d.CAFile)
	if err != nil {
		return nil, fmt.Errorf("load database server trust: %w", err)
	}
	if !useDatabaseTrust(cfg.ConnConfig.Host, cfg.ConnConfig.TLSConfig, roots) {
		return nil, errors.New("database endpoints require hostname-verified TLS (sslmode=verify-full)")
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if !useDatabaseTrust(fallback.Host, fallback.TLSConfig, roots) {
			return nil, errors.New("database endpoints require hostname-verified TLS (sslmode=verify-full)")
		}
	}
	return cfg, nil
}

func useDatabaseTrust(host string, config *tls.Config, roots *x509.CertPool) bool {
	if host == "" || config == nil || config.InsecureSkipVerify || config.ServerName != host {
		return false
	}
	config.RootCAs = roots
	config.MinVersion = max(config.MinVersion, tls.VersionTLS12)
	return true
}

// Load reads the raw key bytes for every configured version. The consumer
// validates its version syntax and purpose-specific key length.
func (r KeyRing) Load() (map[string][]byte, error) {
	keys := make(map[string][]byte, len(r.Files))
	for _, version := range slices.Sorted(maps.Keys(r.Files)) {
		raw, err := readMaterial(r.Files[version], maxRingKeySize, true)
		if err != nil || len(raw) < sha256.Size {
			clear(raw)
			for _, key := range keys {
				clear(key)
			}
			return nil, errors.New("each version requires a trusted file with at least 32 raw key bytes")
		}
		keys[version] = raw
	}
	return keys, nil
}

// MTLS names the client identity and explicit server trust roots for an
// outbound authority. The transport supplies the endpoint hostname.
type MTLS struct {
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	CAFile          string `json:"caFile"`
}

func (m MTLS) Load() (*tls.Config, error) {
	cert, err := loadKeyPair(m.CertificateFile, m.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load mTLS client identity: %w", err)
	}
	roots, err := LoadRoots(m.CAFile)
	if err != nil {
		return nil, fmt.Errorf("load mTLS server trust: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// LoadRoots reads an explicit PEM certificate bundle.
func LoadRoots(path string) (*x509.CertPool, error) {
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted CA file")
	}
	defer clear(raw)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("CA file requires PEM certificates")
	}
	return pool, nil
}

func loadKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	return loadKeyPairFrom(certPath, keyPath, readMaterial)
}

func loadAdmissionKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	if !validMaterialPath(certPath) || !validMaterialPath(keyPath) {
		return tls.Certificate{}, trustedfile.ErrUnsafe
	}
	cert, key, err := readProjectedKeyPair(certPath, keyPath)
	if err != nil {
		return loadKeyPairFrom(certPath, keyPath, trustedfile.Read)
	}
	defer clear(cert)
	defer clear(key)
	return parseKeyPair(cert, key)
}

func loadKeyPairFrom(certPath, keyPath string, read func(string, int, bool) ([]byte, error)) (tls.Certificate, error) {
	cert, err := read(certPath, maxCertificateSize, false)
	if err != nil {
		return tls.Certificate{}, errors.New("could not read trusted certificate file")
	}
	defer clear(cert)
	key, err := read(keyPath, maxPrivateKeySize, true)
	if err != nil {
		return tls.Certificate{}, errors.New("could not read trusted private key file")
	}
	defer clear(key)
	return parseKeyPair(cert, key)
}

func parseKeyPair(cert, key []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("certificate and private key must form a valid PEM key pair")
	}
	return pair, nil
}
