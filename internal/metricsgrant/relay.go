// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type relayKey struct{}
type visibilityKey struct{}

// VisibilityOnly identifies a lookup sent by the authenticated Gateway without
// a read proof. The API may resolve the canonical denial but cannot read data.
func VisibilityOnly(ctx context.Context) bool {
	return ctx != nil && ctx.Value(visibilityKey{}) == true
}

type relay struct {
	raw      string
	claims   Claims
	deadline time.Time
}

// ClientPeer requires a completed mTLS exchange, including a single expected
// URI and the client-only purpose. A shared CA by itself does not identify a service.
func ClientPeer(state *tls.ConnectionState, expected string, now time.Time) bool {
	return !ClientDeadline(state, expected, now).IsZero()
}

// ClientDeadline returns the authenticated channel's trust cutoff. A zero
// result forbids the operation, including reuse of an old TLS connection.
func ClientDeadline(state *tls.ConnectionState, expected string, now time.Time) time.Time {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 {
		return time.Time{}
	}
	expiry := ownerhttp.SystemChainDeadline(*state, now)
	if expiry.IsZero() || !clientPurpose(state.PeerCertificates[0], expected) {
		return time.Time{}
	}
	return expiry
}

// VerifiedClient also works inside VerifyConnection, before the handshake
// completes. It always requires a verified chain from the TLS implementation.
func VerifiedClient(state tls.ConnectionState, expected string) bool {
	return state.Version == tls.VersionTLS13 && ownerhttp.SystemChainAt(state, time.Now()) &&
		clientPurpose(state.PeerCertificates[0], expected)
}

func clientPurpose(leaf *x509.Certificate, expected string) bool {
	return len(leaf.ExtKeyUsage) == 1 && leaf.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth &&
		len(leaf.UnknownExtKeyUsage) == 0 && leaf.KeyUsage == x509.KeyUsageDigitalSignature &&
		ownerhttp.MatchesOnlyURI(leaf, expected)
}

// Relay attaches an opaque proof to the API's authenticated request. The API
// never uses these unverified claims for authorization or tenant selection.
func Relay(ctx context.Context, r *http.Request, actor access.Actor, query contract.Query) (context.Context, bool) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.URL == nil {
		return ctx, false
	}
	values := r.Header.Values(Header)
	if len(values) == 0 {
		// A visibility-only lookup still has to reach the canonical 403/404
		// check. The private reader cannot dispatch without a proof.
		if ClientPeer(r.TLS, GatewayCaller, time.Now()) {
			ctx = context.WithValue(ctx, visibilityKey{}, true)
		}
		return ctx, true
	}
	now := time.Now()
	deadline := ClientDeadline(r.TLS, GatewayCaller, now)
	if len(values) != 1 || deadline.IsZero() || actor.InstallationController ||
		actor.DirectAudience == "" || actor.DirectAudience != "https://"+r.Host {
		return ctx, false
	}
	var c Claims
	_, ok := jwsv1.Decode(values[0], Type, &c)
	sum := sha256.Sum256([]byte(r.URL.RawQuery))
	if !ok || c.Subject != actor.SubjectID || c.ClientID != actor.ClientID || c.ActorAccount != actor.AccountID ||
		c.Level != actor.Level || c.Origin != actor.DirectAudience || c.ExpiresAt().After(actor.ExpiresAt) ||
		!now.Before(c.ExpiresAt()) || c.Query != query || c.QueryDigest != hex.EncodeToString(sum[:]) ||
		c.Method != r.Method || c.Path != r.URL.Path {
		return ctx, false
	}
	if c.ExpiresAt().Before(deadline) {
		deadline = c.ExpiresAt()
	}
	return context.WithValue(ctx, relayKey{}, relay{raw: values[0], claims: c, deadline: deadline}), true
}

// RelayDeadline only shortens the request budget. It grants no authority.
func RelayDeadline(ctx context.Context) time.Time {
	if ctx == nil {
		return time.Time{}
	}
	p, _ := ctx.Value(relayKey{}).(relay)
	return p.deadline
}

// Forward selects only an already matched call, with the API's own installation
// and registration. The Proxy must still verify the signature and projection.
func Forward(ctx context.Context, t Trust, query contract.Query, now time.Time) (string, Claims, bool) {
	if ctx == nil || ctx.Err() != nil {
		return "", Claims{}, false
	}
	p, ok := ctx.Value(relayKey{}).(relay)
	if !ok || !now.Before(p.deadline) || p.claims.Query != query || !p.claims.Valid(t, now) {
		return "", Claims{}, false
	}
	return p.raw, p.claims, true
}

// RelayedQueryTime uses the issuing Gateway's time for range validation only.
// Relay has already bound the proof to the authenticated Gateway and request.
func RelayedQueryTime(ctx context.Context, env string, query contract.Query, now time.Time) time.Time {
	if ctx == nil || ctx.Err() != nil {
		return now
	}
	p, ok := ctx.Value(relayKey{}).(relay)
	if ok && p.claims.Path == "/iori/v1/environments/"+env+"/metrics" &&
		p.claims.Target.EnvironmentID == env && p.claims.Query == query && p.claims.validLifetime(now) {
		return time.UnixMilli(p.claims.IssuedMS)
	}
	return now
}
