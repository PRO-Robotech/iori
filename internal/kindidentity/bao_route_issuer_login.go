// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const managedHTTPSLogin = kubeobserve.ManagedHTTPSVaultNamespace + "/auth/k8s-managed-https/login"

// Each session has one role. An existing route needs only the reader. A
// writer login is deferred until a confirmed create or withdrawal needs it.
// No OpenBao credential is written to the journal, a Secret, or a local file.
type routeIssuerSession struct {
	bao   baoClient
	login func(context.Context) (string, time.Time, error)

	mu    sync.Mutex
	token string
	until time.Time
}

func newRouteIssuerSession(bao baoClient, kube kubeobserve.CredentialProvider, name, path string) *routeIssuerSession {
	role := managedHTTPSIssuerIdentity(name)
	return &routeIssuerSession{bao: bao, login: func(ctx context.Context) (string, time.Time, error) {
		base, err := kube(ctx)
		if err != nil {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		pod, err := kubeobserve.ManagedHTTPSProjectedWriter(base)
		if err != nil || pod.Namespace != role.Namespace || pod.ServiceAccount != role.ServiceAccount {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		api, err := checkPodCredential(base, kubernetesIssuer, kubernetesIssuer, pod.PodName, pod.PodUID, role, time.Now())
		if err != nil {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		jwt, projected, err := readPodCredential(path, role.Audience(), role, pod.PodName, pod.PodUID)
		if err != nil || projected.accountUID != api.accountUID ||
			projected.expiresAt-projected.issuedAt > databaseKubernetesTokenLifetime {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		deadline := time.Unix(min(api.expiresAt, projected.expiresAt), 0)
		login, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		token, until, err := bao.loginKubernetesBatch(login, managedHTTPSLogin, jwt, api.accountUID, role, FoundationTokenTTLSeconds*time.Second)
		if err != nil {
			return "", time.Time{}, errors.Join(errors.New("managed HTTPS Kubernetes login failed"), ctx.Err())
		}
		if deadline.Before(until) {
			until = deadline
		}
		return token, until, nil
	}}
}

func (s *routeIssuerSession) authorize(ctx context.Context) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, err
	}
	if s.token != "" && time.Now().Add(time.Second).Before(s.until) {
		return s.token, s.until, nil
	}
	s.token, s.until = "", time.Time{}
	token, until, err := s.login(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if token == "" || !time.Now().Before(until) || ctx.Err() != nil {
		return "", time.Time{}, errors.New("managed HTTPS authentication expired")
	}
	s.token, s.until = token, until
	return token, until, nil
}

// A failed in-flight request may refer to a previous token. Never evict a
// newer session or replay a mutation automatically.
func (s *routeIssuerSession) forget(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" || token == s.token {
		s.token, s.until = "", time.Time{}
	}
}
