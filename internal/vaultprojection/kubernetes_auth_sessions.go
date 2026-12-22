// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"crypto/sha256"
	"crypto/x509"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

// OpenBaoKubernetesSessions optionally shares short-lived login tokens across
// clients with the same installation, peer and role pair. Each operation reads
// its current JWT projection, including operations using a cached token.
// The zero value is ready to use.
type OpenBaoKubernetesSessions struct {
	mu      sync.Mutex
	binding openBaoKubernetesBinding
	roots   *x509.CertPool
	current *openBaoKubernetesState
}

type openBaoKubernetesBinding struct {
	installation, profile, namespace, loginURL string
	server                                     [sha256.Size]byte
	roles                                      [2]OpenBaoKubernetesRole
}

type openBaoKubernetesState struct {
	mu     sync.Mutex
	login  [2]*semaphore.Weighted
	leases [2]openBaoKubernetesLease
}

func newOpenBaoKubernetesState() *openBaoKubernetesState {
	return &openBaoKubernetesState{login: [2]*semaphore.Weighted{semaphore.NewWeighted(1), semaphore.NewWeighted(1)}}
}

func (s *OpenBaoKubernetesSessions) attach(cfg VaultMetadataConfig, credentials *openBaoKubernetesCredentials) {
	binding := openBaoKubernetesBinding{
		installation: cfg.InstallationID, profile: cfg.ProfileDigest, namespace: credentials.namespace, loginURL: credentials.loginURL,
		server: cfg.KubernetesAuth.ServerSPKISHA256, roles: credentials.roles,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.binding != binding || !s.roots.Equal(cfg.RootCAs) {
		s.binding, s.roots, s.current = binding, cfg.RootCAs.Clone(), credentials.sessions
	}
	credentials.sessions = s.current
}

func (s *openBaoKubernetesState) store(purpose vaultMetadataPurpose, lease openBaoKubernetesLease) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	other := s.leases[1-purpose]
	if !now.Before(lease.expiresAt) || (now.Before(other.expiresAt) && (lease.pod != other.pod || lease.token == other.token)) {
		return "", errVaultMetadataIO
	}
	s.leases[purpose] = lease
	return lease.token, nil
}

func (s *openBaoKubernetesState) invalidate(purpose vaultMetadataPurpose, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" || token == s.leases[purpose].token {
		s.leases[purpose] = openBaoKubernetesLease{}
	}
}
