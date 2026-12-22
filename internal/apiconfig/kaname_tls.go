// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var errKanameTLS = errors.New("invalid projected system TLS for Kaname")

func (c Config) protectedMetricsKaname() bool {
	return c.Runtime.Victoria != nil && c.Runtime.Victoria.MetricsProxy != nil
}

func (c Config) loadKanameAdmission(profile KanameAdmission) (access.KanameConfig, error) {
	return profile.loadRuntime(c.Runtime.KanameIssuer, c.protectedMetricsKaname(), c.Runtime.KanameAuthorities)
}

func (c KanameAdmission) loadRuntime(issuer string, protected bool, authorities *KanameAuthorities) (access.KanameConfig, error) {
	profile, err := c.load(issuer)
	if err != nil || !protected {
		return profile, err
	}
	var revocationURI string
	if profile.RevocationTLSConfig != nil {
		leaf := profile.RevocationTLSConfig.Certificates[0].Leaf
		if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) {
			return access.KanameConfig{}, errKanameTLS
		}
		revocationURI = leaf.URIs[0].String()
	}
	profile.ReadTLS = func() (access.KanameTLSMaterial, error) {
		now := time.Now()
		primary, deadline, err := loadSystemKanameTLS(c.TLS, kindKanameAPIEdgeURI, now)
		if err != nil {
			return access.KanameTLSMaterial{}, err
		}
		primary.VerifyConnection = checkKanamePeer
		current := access.KanameTLSMaterial{Primary: primary, Deadline: deadline}
		if c.SessionRevocation != nil {
			revocation, deadline, err := loadSystemKanameTLS(c.SessionRevocation.TLS, revocationURI, now)
			if err != nil || !primary.RootCAs.Equal(revocation.RootCAs) {
				return access.KanameTLSMaterial{}, errKanameTLS
			}
			revocation.VerifyConnection = checkKanamePeer
			current.Revocation = revocation
			if deadline.Before(current.Deadline) {
				current.Deadline = deadline
			}
		}
		if authorities != nil {
			registration, _, err := loadSystemKanameTLS(authorities.Registration.TLS, kindKanameRegistrationURI, now)
			if err != nil || !registration.RootCAs.Equal(primary.RootCAs) {
				return access.KanameTLSMaterial{}, errKanameTLS
			}
			for _, admission := range []*tls.Config{current.Primary, current.Revocation} {
				if admission != nil && reusesKanameIdentity(admission.Certificates, registration.Certificates[0].Leaf, kindKanameRegistrationURI) {
					return access.KanameTLSMaterial{}, errKanameTLS
				}
			}
		}
		return current, nil
	}
	current, err := profile.ReadTLS()
	if err != nil {
		return access.KanameConfig{}, err
	}
	profile.TLSConfig, profile.RevocationTLSConfig = current.Primary, current.Revocation
	return profile, nil
}

func checkKanamePeer(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], kindKanameServerURI) {
		return errKanameTLS
	}
	return nil
}

func loadKanameRESTTLS(file string) (ioriclient.WorkloadEnrollmentTLS, error) {
	roots, err := metricsSystemRoots(file)
	if err != nil {
		return ioriclient.WorkloadEnrollmentTLS{}, err
	}
	config := &tls.Config{RootCAs: roots, VerifyConnection: func(state tls.ConnectionState) error {
		if err := checkKanamePeer(state); err != nil {
			return err
		}
		if !ownerhttp.SystemChainAt(state, time.Now()) {
			return errKanameTLS
		}
		return nil
	}}
	return ioriclient.WorkloadEnrollmentTLS{Config: config, PeerDeadline: ownerhttp.SystemChainDeadline}, nil
}

type kanameTLSFile struct {
	path   string
	limit  int
	secret bool
}

func loadSystemKanameTLS(files MTLS, clientURI string, now time.Time) (*tls.Config, time.Time, error) {
	paths := [3]kanameTLSFile{{files.CAFile, maxCertificateSize, false}, {files.CertificateFile, maxCertificateSize, false}, {files.KeyFile, maxPrivateKeySize, true}}
	for _, file := range paths {
		if !validMaterialPath(file.path) {
			return nil, time.Time{}, errKanameTLS
		}
	}
	raw, err := readSystemKanameTLS(paths)
	defer clear(raw[2])
	if err != nil {
		return nil, time.Time{}, errKanameTLS
	}
	roots, err := ownerhttp.SystemRoots(raw[0], now)
	if err != nil {
		return nil, time.Time{}, errKanameTLS
	}
	pair, err := parseKeyPair(raw[1], raw[2])
	if err != nil {
		return nil, time.Time{}, errKanameTLS
	}
	chain := systemIdentityChain(&pair, roots, clientURI, x509.ExtKeyUsageClientAuth, now)
	deadline := ownerhttp.SystemIdentityDeadline(pair.Leaf, [][]*x509.Certificate{chain}, now)
	if deadline.IsZero() {
		return nil, time.Time{}, errKanameTLS
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair}}, deadline, nil
}

func readSystemKanameTLS(paths [3]kanameTLSFile) ([3][]byte, error) {
	var raw [3][]byte
	for i, file := range paths {
		contents, err := trustedfile.Read(file.path, file.limit, file.secret)
		if err != nil {
			clear(raw[2])
			return readProjectedKanameTLS(paths)
		}
		raw[i] = contents
	}
	return raw, nil
}
