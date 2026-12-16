// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kindbaotls hands off the ordinary Kind OpenBao listener to its PKI.
package kindbaotls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	bootstrapDirectory = "/etc/iory-tls"
	issuedDirectory    = "/var/run/iori/openbao-issued"
	trustDirectory     = "/var/run/iori/openbao-pki"
	activeBundle       = "/var/run/iori/openbao-listener/tls.pem"
	proofDirectory     = "/var/run/iori/bao-certificates"
	servingAddress     = "https://" + kindidentity.OpenBaoServerName + ":8200"
	rootFile           = "root.crt"
	issuerFile         = "openbao-server.issuer.crt"
	healthPath         = "/v1/sys/health"
)

// Prepare selects a working pair before the official OpenBao container starts.
// On a fresh install or an expired leaf, the separately issued bootstrap pair
// allows OpenBao to start so cert-manager can obtain a working pair.
func Prepare() error {
	return prepare(bootstrapDirectory, issuedDirectory, trustDirectory, activeBundle, time.Now())
}

func prepare(bootstrap, issued, trust, active string, now time.Time) error {
	if err := refreshServing(issued, trust, active, now); err == nil {
		return nil
	}
	cert, key, err := readPair(bootstrap)
	defer clear(key)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(bootstrap, "ca.crt"))
	if err != nil {
		return errors.New("OpenBao bootstrap CA is unavailable")
	}
	pool, err := certificatePool(ca)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return errors.New("OpenBao bootstrap certificate and key do not match")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("OpenBao bootstrap certificate is invalid")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: kindidentity.OpenBaoServerName, Roots: pool, CurrentTime: now}); err != nil {
		return errors.New("OpenBao bootstrap certificate failed verification")
	}
	return stageBundle(active, cert, key)
}

func refreshServing(issued, trust, active string, now time.Time) error {
	chain, key, err := readPair(issued)
	defer clear(key)
	if err != nil {
		return err
	}
	root, issuer, err := readTrust(trust)
	if err != nil {
		return err
	}
	leaf, err := kindidentity.OpenBaoServingCertificate(chain, issuer, root, now)
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair(chain, key); err != nil {
		return errors.New("OpenBao serving certificate and key do not match")
	}
	// Present the exact intermediate with the leaf for clients verifying the
	// entire chain to the OpenBao platform root.
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	return stageBundle(active, append(leafPEM, issuer...), key)
}

func readPair(directory string) ([]byte, []byte, error) {
	chain, err := os.ReadFile(filepath.Join(directory, "tls.crt"))
	if err != nil {
		return nil, nil, errors.New("OpenBao TLS certificate is unavailable")
	}
	key, err := os.ReadFile(filepath.Join(directory, "tls.key"))
	if err != nil {
		return nil, nil, errors.New("OpenBao TLS key is unavailable")
	}
	return chain, key, nil
}

func readTrust(directory string) ([]byte, []byte, error) {
	root, rootErr := os.ReadFile(filepath.Join(directory, rootFile))
	issuer, issuerErr := os.ReadFile(filepath.Join(directory, issuerFile))
	if rootErr != nil || issuerErr != nil {
		return nil, nil, errors.New("OpenBao serving trust is unavailable")
	}
	return root, issuer, nil
}

func certificatePool(pemData []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.New("OpenBao TLS trust is invalid")
	}
	return pool, nil
}

// Both OpenBao TLS paths refer to one atomically replaced file. A concurrent
// reload may retry, while the previous in-memory pair stays available.
func stageBundle(active string, chain, key []byte) error {
	bundle := bytes.Join([][]byte{bytes.TrimSpace(chain), bytes.TrimSpace(key), nil}, []byte{'\n'})
	defer clear(bundle)
	previous, err := os.ReadFile(active)
	defer clear(previous)
	if err == nil && bytes.Equal(previous, bundle) {
		return nil
	}
	temporary := active + ".next"
	defer os.Remove(temporary)
	if err := os.WriteFile(temporary, bundle, 0o600); err != nil {
		return errors.New("could not stage the OpenBao listener pair")
	}
	if err := os.Rename(temporary, active); err != nil {
		return errors.New("could not replace the OpenBao listener pair")
	}
	return nil
}

// Verify waits for the Service to present the exact mounted cert-manager leaf
// under the platform root and to respond successfully to OpenBao health.
func Verify(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		err := verifyServing(ctx, servingAddress, proofDirectory)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("OpenBao live TLS was not confirmed"), err)
		case <-ticker.C:
		}
	}
}

func verifyServing(ctx context.Context, address, trust string) error {
	chain, err := os.ReadFile(filepath.Join(trust, "openbao-server.crt"))
	if err != nil {
		return errors.New("OpenBao serving certificate is unavailable")
	}
	root, issuer, err := readTrust(trust)
	if err != nil {
		return err
	}
	expected, err := kindidentity.OpenBaoServingCertificate(chain, issuer, root, time.Now())
	if err != nil {
		return err
	}
	pool, err := certificatePool(root)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: kindidentity.OpenBaoServerName},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address+healthPath, nil)
	if err != nil {
		return errors.New("invalid OpenBao Service health request")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("OpenBao health is unavailable under the platform TLS root")
	}
	defer response.Body.Close()
	if response.TLS == nil || len(response.TLS.PeerCertificates) == 0 || !expected.Equal(response.TLS.PeerCertificates[0]) {
		return errors.New("OpenBao Service presents a different serving certificate")
	}
	if response.StatusCode != http.StatusOK {
		return errors.New("OpenBao is not yet unsealed and healthy")
	}
	return nil
}
