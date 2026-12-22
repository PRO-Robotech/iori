// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kindbaotls hands off the ordinary Kind OpenBao listener to its PKI.
package kindbaotls

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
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
	rootFile           = "root.crt"
	issuerFile         = "openbao-server.issuer.crt"
	healthPath         = "/v1/sys/health"
)

// Prepare selects a working pair before the official OpenBao container starts.
// On a fresh install or an expired leaf, the self-signed bootstrap pair
// allows OpenBao to start so cert-manager can obtain a working pair.
func Prepare() error {
	return prepare(bootstrapDirectory, issuedDirectory, trustDirectory, activeBundle, time.Now())
}

func prepare(bootstrap, issued, trust, active string, now time.Time) error {
	if err := refreshServing(issued, trust, active, now); err == nil {
		return nil
	}
	return stageBootstrap(bootstrap, active, now)
}

// Refresh the bootstrap pair if cert-manager rotates it before OpenBao has
// issued the working certificate. Once serving has switched, a stale or
// incomplete working projection must never roll the listener back.
func refreshActive(bootstrap, issued, trust, active string, now time.Time) error {
	err := refreshServing(issued, trust, active, now)
	if err == nil {
		return nil
	}
	current, readErr := os.ReadFile(active)
	defer clear(current)
	if readErr != nil {
		return err
	}
	// Classify only the previously staged pair, even if its leaf just
	// expired. The replacement always undergoes the full current-time check.
	pair, pairErr := tls.X509KeyPair(current, current)
	if pairErr != nil || len(pair.Certificate) != 1 || pair.Leaf == nil {
		return err
	}
	leaf := pair.Leaf
	if !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) ||
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return err
	}
	return stageBootstrap(bootstrap, active, now)
}

func stageBootstrap(bootstrap, active string, now time.Time) error {
	cert, key, err := readPair(bootstrap)
	defer clear(key)
	if err != nil {
		return err
	}
	if _, err := bootstrapPair(cert, key, now); err != nil {
		return err
	}
	return stageBundle(active, cert, key)
}

func bootstrapPair(cert, key []byte, now time.Time) (*tls.Certificate, error) {
	leaf, err := kindidentity.OpenBaoBootstrapCertificate(cert, now)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("OpenBao bootstrap certificate and key do not match")
	}
	pair.Leaf = leaf
	return &pair, nil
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
