// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// MetricsAdmission is configured from read-only projections. The resolver
// receives only the environment ID checked by Kaname and the requested range.
type MetricsAdmission struct {
	Trust      metricsgrant.Trust
	Target     func(context.Context, string, contract.Query) (metricsgrant.Target, time.Time, error)
	SigningKey func() (ed25519.PrivateKey, error)
}

// NewWithMetricsProof enables the protected metrics route. Do not allow a
// delegated authorizer or an unauthenticated API listener on this path.
func NewWithMetricsProof(hosts Hosts, upstreams map[Backend]Upstream, policy *Policy, admission MetricsAdmission) (*Gateway, error) {
	api := upstreams[Iori].TLS
	if policy == nil || policy.primary == nil || !admission.Trust.Valid() || admission.Trust.Origin != "https://"+hosts.Primary ||
		admission.Target == nil || admission.SigningKey == nil || api == nil || api.MinVersion != tls.VersionTLS13 ||
		(len(api.Certificates) == 0 && api.GetClientCertificate == nil) {
		return nil, errors.New("metrics proof requires an installed signer, projection, Kaname and a mutual TLS API")
	}
	g, err := New(hosts, upstreams, policy)
	if err != nil {
		return nil, err
	}
	// Pin the actual server on both HTTP transports. DNS and the common CA
	// alone cannot distinguish the intended service from another component.
	upstream := g.upstreams[Iori].transport
	for _, transport := range []*http.Transport{upstream.reads, upstream.writes} {
		// A fresh handshake picks up renewed identities and rejects expired ones.
		transport.DisableKeepAlives = true
		transport.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
			// Go verifies the chain and DNS name before this callback, but
			// sets HandshakeComplete only after the callback returns.
			if !ownerhttp.SystemChainAt(s, time.Now()) || !ownerhttp.MatchesPeerURI(s.PeerCertificates[0], metricsgrant.APIIdentity) {
				return ErrUnavailable
			}
			return nil
		}
	}
	g.metrics = &admission
	return g, nil
}

// The public and browser paths both invoke this after authorizeRequest.
// The browser never asks for a visibility-only lookup.
func (g *Gateway) attachMetricsProof(ctx context.Context, route Route, admission Authorization, forward *http.Request) error {
	if route.Name != applicationMetricsRoute {
		return nil
	}
	if forward.Body != http.NoBody || forward.GetBody != nil || !emptyRequestBody(forward, forward.Header) {
		return ErrForbidden
	}
	forward.Header.Del(metricsgrant.Header)
	if g.metrics == nil || admission.outcome == visibilityOnly {
		return nil
	}
	exact, ok := admission.confirmed()
	if !ok {
		return ErrForbidden
	}
	proof, err := g.metrics.issue(ctx, exact)
	if err != nil {
		return err
	}
	forward.Header.Set(metricsgrant.Header, proof)
	return nil
}

// Neither a browser nor Iori can submit claims or a signing task.
func (m *MetricsAdmission) issue(ctx context.Context, a confirmedAuthorization) (string, error) {
	t, grant := a.target, a.grant
	if t.route != applicationMetricsRoute || t.backend != Iori || grant.action != metricsgrant.Action ||
		grant.directAudience != m.Trust.Origin || "https://"+t.host != m.Trust.Origin {
		return "", ErrForbidden
	}
	env, ok := strings.CutPrefix(grant.resource, "iori_environment:")
	if !ok || !jwsv1.ValidEnvironmentID(env) {
		return "", ErrForbidden
	}
	target, validUntil, err := m.Target(ctx, env, t.metrics)
	if err != nil || ctx.Err() != nil || target.EnvironmentID != env || !target.Valid() {
		return "", ErrUnavailable
	}
	key, err := m.SigningKey()
	if err != nil || len(key) != ed25519.PrivateKeySize || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	now := time.Now()
	claims := metricsgrant.Claims{
		Origin: m.Trust.Origin, Audience: metricsgrant.Audience, RequestID: t.requestID,
		InstallationID: m.Trust.InstallationID, ClusterID: m.Trust.ClusterID,
		Subject: grant.subjectID, ClientID: grant.clientID, ActorAccount: grant.accountID, Level: grant.level,
		Method: t.method, Path: t.path, Action: grant.action, Target: target, Query: t.metrics,
		QueryDigest: hex.EncodeToString(t.queryDigest[:]), IssuedMS: now.UnixMilli(),
		ExpiresMS: min(now.Add(metricsgrant.Lifetime).UnixMilli(), validUntil.UnixMilli(), grant.expiresAt.UnixMilli()),
	}
	if !claims.Valid(m.Trust, now) {
		return "", ErrUnavailable
	}
	proof, err := jwsv1.Sign(key, metricsgrant.Type, metricsgrant.KeyID(key.Public().(ed25519.PublicKey)), claims)
	if err != nil {
		return "", ErrUnavailable
	}
	return proof, nil
}
