// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/url"
	"path/filepath"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type databaseServerEnrollment struct {
	origin, uri, pinFile string
	pin                  [sha256.Size]byte
	roots                *x509.CertPool
}

func databaseProjectedPin(path string) ([sha256.Size]byte, error) {
	raw, err := readMaterial(path, 2*sha256.Size, false)
	pin, ok := canonicalPublicPin(string(raw), false)
	if err != nil || !ok {
		return [sha256.Size]byte{}, errors.New("invalid database peer public key pin")
	}
	return pin, nil
}

func loadDatabaseServerEnrollment(directory, role, origin, uri string) (*databaseServerEnrollment, error) {
	invalid := errors.New("database workload requires the installed issuer and server pin")
	canonical, err := ioriclient.NormalizeOrigin(origin)
	endpoint, parseErr := url.Parse(origin)
	if err != nil || canonical != origin || parseErr != nil || !validMaterialPath(directory) || !ownerhttp.ValidPeerURI(uri) {
		return nil, invalid
	}
	path := filepath.Join(directory, role+".spki.sha256")
	pin, err := databaseProjectedPin(path)
	if err != nil {
		return nil, invalid
	}
	issuer, err := readMaterial(filepath.Join(directory, "backend-ca.crt"), maxCertificateSize, false)
	if err != nil {
		return nil, invalid
	}
	root, err := readMaterial(filepath.Join(directory, "openbao-root.crt"), maxCertificateSize, false)
	if err != nil {
		return nil, invalid
	}
	roots, err := kindidentity.DatabaseWorkloadServerTrust(role, endpoint.Hostname(), uri, pin, string(issuer), string(root))
	if err != nil {
		return nil, invalid
	}
	return &databaseServerEnrollment{origin: origin, uri: uri, pinFile: path, pin: pin, roots: roots}, nil
}

// Both independent lease clients must use the same enrolled owner. The
// dedicated leaf mode remains available for non-Kind installations.
func (e *databaseServerEnrollment) leaseRoots(path, origin, uri string, pin [sha256.Size]byte) (*x509.CertPool, error) {
	if e != nil {
		if path != "" || origin != e.origin || uri != e.uri || pin != e.pin || e.roots == nil {
			return nil, ownerhttp.ErrUnavailable
		}
		return e.roots.Clone(), nil
	}
	leaf, err := databaseReferencePinnedLeaf(path, pin)
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, uri) {
		return nil, ownerhttp.ErrUnavailable
	}
	roots := x509.NewCertPool()
	roots.AddCertWithConstraint(leaf, func(chain []*x509.Certificate) error {
		if len(chain) == 0 || sha256.Sum256(chain[0].RawSubjectPublicKeyInfo) != pin {
			return ownerhttp.ErrUnavailable
		}
		return nil
	})
	return roots, nil
}
