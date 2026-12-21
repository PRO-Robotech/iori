// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"crypto/sha256"
	"crypto/x509"
	"sync"
)

// OpenBaoCertificateSessions holds at most two short-lived login tokens for
// one installed pair of roles. Every reader gets its own policy scope, TLS
// transports and current client certificates. No ACL or verdict is cached.
type OpenBaoCertificateSessions struct {
	mu      sync.Mutex
	binding certificateSessionBinding
	roots   *x509.CertPool
	current *openBaoLeases
}

type certificateSessionBinding struct {
	installation, profile, namespace, loginURL string
	server                                     [sha256.Size]byte
	roles                                      [2]struct {
		role, policy, entity string
		cert                 [sha256.Size]byte
	}
}

// The constructor has validated both certificate/key pairs and the current
// trust roots. Rotation of either peer abandons the pair of leases atomically.
// In-flight clients retain their own state, including invalidation on 403.
func (s *OpenBaoCertificateSessions) attach(cfg VaultMetadataConfig, c *openBaoMetadataCredentials) {
	binding := certificateSessionBinding{
		installation: cfg.InstallationID, profile: cfg.ProfileDigest, namespace: c.namespace,
		loginURL: c.loginURL, server: cfg.CertificateAuth.ServerSPKISHA256,
	}
	for i, role := range [2]OpenBaoCertificateRole{cfg.CertificateAuth.Metadata, cfg.CertificateAuth.ProfileRead} {
		b := &binding.roles[i]
		b.role, b.policy, b.entity = role.Role, role.Policy, role.EntityID
		b.cert = sha256.Sum256(role.Certificate.Certificate[0])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.binding != binding || !s.roots.Equal(cfg.RootCAs) {
		s.binding, s.roots, s.current = binding, cfg.RootCAs.Clone(), c.openBaoLeases
	}
	c.openBaoLeases = s.current
}
