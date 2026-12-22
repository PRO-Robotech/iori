// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

func actorForGrant(f grantFixture) access.Actor {
	return access.Actor{SubjectID: f.claims.Subject, ClientID: f.claims.ClientID, AccountID: f.claims.ActorAccount,
		Level: f.claims.Level, ExpiresAt: f.claims.ExpiresAt(), DirectAudience: f.trust.Origin}
}

func relayRequest(t *testing.T, f grantFixture, proof string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, f.trust.Origin+f.claims.Path+"?"+f.rawQuery, nil)
	r.TLS = grantClientState(t, f.now, clientTemplate(t, metricsgrant.GatewayCaller, f.now))
	if proof != "" {
		r.Header.Set(metricsgrant.Header, proof)
	}
	return r
}

func TestRelayBindsTheOriginalAuthenticatedRequest(t *testing.T) {
	f := newGrantFixture(t, time.Now())
	proof := signGrant(t, f, f.claims)
	type request struct {
		http  *http.Request
		actor access.Actor
		query contract.Query
	}
	for name, change := range map[string]func(*request){
		"missing mTLS": func(r *request) { r.http.TLS = nil },
		"wrong mTLS caller": func(r *request) {
			r.http.TLS = grantClientState(t, f.now, clientTemplate(t, metricsgrant.APICaller, f.now))
		},
		"ambiguous proof":  func(r *request) { r.http.Header.Add(metricsgrant.Header, proof) },
		"invalid proof":    func(r *request) { r.http.Header.Set(metricsgrant.Header, "invalid-proof") },
		"controller actor": func(r *request) { r.actor.InstallationController = true },
		"missing audience": func(r *request) { r.actor.DirectAudience = "" },
		"wrong audience":   func(r *request) { r.actor.DirectAudience = "https://other.example.test" },
		"wrong request host": func(r *request) {
			r.http.Host = "other.example.test"
			r.actor.DirectAudience = "https://" + r.http.Host
		},
		"wrong subject":        func(r *request) { r.actor.SubjectID = "user:another" },
		"wrong OAuth client":   func(r *request) { r.actor.ClientID = "another-client" },
		"wrong active account": func(r *request) { r.actor.AccountID = f.claims.Target.AccountID },
		"wrong MFA level":      func(r *request) { r.actor.Level++ },
		"longer than OAuth":    func(r *request) { r.actor.ExpiresAt = f.claims.ExpiresAt().Add(-time.Millisecond) },
		"wrong method":         func(r *request) { r.http.Method = http.MethodPost },
		"wrong path":           func(r *request) { r.http.URL.Path += "/" },
		"wrong typed query":    func(r *request) { r.query.Step += 15 },
		"extra raw parameter":  func(r *request) { r.http.URL.RawQuery += "&tenant=1" },
		"same query different raw bytes": func(r *request) {
			fields := strings.Split(f.rawQuery, "&")
			slices.Reverse(fields)
			r.http.URL.RawQuery = strings.Join(fields, "&")
		},
		"expired proof": func(r *request) {
			ended := f.claims
			ended.IssuedMS, ended.ExpiresMS = f.now.Add(-2*time.Second).UnixMilli(), f.now.Add(-time.Second).UnixMilli()
			r.http.Header.Set(metricsgrant.Header, signGrant(t, f, ended))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := request{http: relayRequest(t, f, proof), actor: actorForGrant(f), query: f.claims.Query}
			change(&r)
			ctx, ok := metricsgrant.Relay(t.Context(), r.http, r.actor, r.query)
			forwarded, claims, canForward := metricsgrant.Forward(ctx, f.trust, f.claims.Query, time.Now())
			if ok || canForward || forwarded != "" || claims != (metricsgrant.Claims{}) {
				t.Fatalf("request mismatch retained an authorization, Relay=%v Forward=%v", ok, canForward)
			}
		})
	}
}

func TestRelayStopsAtScheduledGatewayCutoffBeforeProofExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGrantFixture(t, time.Now())
		r := relayRequest(t, f, signGrant(t, f, f.claims))
		root := r.TLS.VerifiedChains[0][1]
		until := f.now.Add(time.Second).UTC()
		policy := fmt.Sprintf(`{"from":"%s","next":"%x","previous":"%x","until":"%s"}`,
			f.now.Add(-time.Minute).UTC().Format(time.RFC3339Nano), sha256.Sum256([]byte("next version")),
			sha256.Sum256(root.Raw), until.Format(time.RFC3339Nano))
		t.Setenv("IORI_SYSTEM_CA_ROTATION", policy)
		ctx, ok := metricsgrant.Relay(t.Context(), r, actorForGrant(f), f.claims.Query)
		if !ok || !metricsgrant.RelayDeadline(ctx).Equal(until) || !until.Before(f.claims.ExpiresAt()) {
			t.Fatal("the Gateway trust cutoff did not bound the relay")
		}
		if _, _, ok := metricsgrant.Forward(ctx, f.trust, f.claims.Query, until.Add(-time.Nanosecond)); !ok {
			t.Fatal("authorization ended before the cutoff")
		}
		if _, _, ok := metricsgrant.Forward(ctx, f.trust, f.claims.Query, until); ok {
			t.Fatal("forwarded a live proof after the Gateway cutoff")
		}
	})
}

func TestForwardIsLimitedToTheRelayedContextTrustQueryAndLifetime(t *testing.T) {
	f := newGrantFixture(t, time.Now())
	proof := signGrant(t, f, f.claims)
	request := relayRequest(t, f, proof)
	actor := actorForGrant(f)
	type requestContextTag struct{}
	parent, cancel := context.WithTimeout(context.WithValue(t.Context(), requestContextTag{}, "request"), time.Minute)
	defer cancel()
	ctx, ok := metricsgrant.Relay(parent, request, actor, f.claims.Query)
	if !ok || ctx.Value(requestContextTag{}) != "request" {
		t.Fatal("valid request did not preserve the original request context")
	}
	deadline, ok := ctx.Deadline()
	parentDeadline, _ := parent.Deadline()
	if !ok || !deadline.Equal(parentDeadline) {
		t.Fatal("relay changed the caller context deadline")
	}
	if raw, claims, ok := metricsgrant.Forward(ctx, f.trust, f.claims.Query, f.now); !ok || raw != proof || claims != f.claims {
		t.Fatalf("relayed operation changed: %+v ok=%v", claims, ok)
	}
	otherTrust := f.trust
	otherTrust.InstallationID = "other-installation"
	otherQuery := f.claims.Query
	otherQuery.Metric = contract.HTTP5xxRate
	for name, tc := range map[string]struct {
		ctx   context.Context
		trust metricsgrant.Trust
		query contract.Query
		now   time.Time
	}{
		"nil context":  {nil, f.trust, f.claims.Query, f.now},
		"unrelayed":    {parent, f.trust, f.claims.Query, f.now},
		"other trust":  {ctx, otherTrust, f.claims.Query, f.now},
		"other query":  {ctx, f.trust, otherQuery, f.now},
		"before issue": {ctx, f.trust, f.claims.Query, f.now.Add(-2*metricsgrant.ClockSkew - time.Millisecond)},
		"expiry":       {ctx, f.trust, f.claims.Query, f.claims.ExpiresAt()},
	} {
		t.Run(name, func(t *testing.T) {
			if raw, claims, ok := metricsgrant.Forward(tc.ctx, tc.trust, tc.query, tc.now); ok || raw != "" || claims != (metricsgrant.Claims{}) {
				t.Fatalf("authorization escaped request binding: %+v ok=%v", claims, ok)
			}
		})
	}
	withoutProof := relayRequest(t, f, "")
	withoutProof.TLS = nil
	visible, ok := metricsgrant.Relay(parent, withoutProof, actor, f.claims.Query)
	if !ok || visible != parent {
		t.Fatal("proof-free visibility lookup did not preserve original context")
	}
	if raw, claims, ok := metricsgrant.Forward(visible, f.trust, f.claims.Query, f.now); ok || raw != "" || claims != (metricsgrant.Claims{}) {
		t.Fatalf("proof-free lookup acquired authorization: %+v ok=%v", claims, ok)
	}
	cancel()
	if raw, claims, ok := metricsgrant.Forward(ctx, f.trust, f.claims.Query, f.now); ok || raw != "" || claims != (metricsgrant.Claims{}) {
		t.Fatalf("canceled request retained authorization: %+v ok=%v", claims, ok)
	}
	for _, invalid := range []context.Context{nil, parent} {
		if _, ok := metricsgrant.Relay(invalid, request, actor, f.claims.Query); ok {
			t.Fatal("accepted a missing or canceled request context")
		}
	}
}

func TestForwardRechecksGatewayClaimsTheAPIOnlyRelays(t *testing.T) {
	f := newGrantFixture(t, time.Now())
	for name, change := range map[string]func(*metricsgrant.Claims){
		"audience":          func(c *metricsgrant.Claims) { c.Audience = "iori-api" },
		"cluster":           func(c *metricsgrant.Claims) { c.ClusterID = "other-cluster" },
		"installation":      func(c *metricsgrant.Claims) { c.InstallationID = "other-installation" },
		"future issuance":   func(c *metricsgrant.Claims) { c.IssuedMS += (2 * metricsgrant.ClockSkew).Milliseconds() + 500 },
		"overlong lifetime": func(c *metricsgrant.Claims) { c.IssuedMS-- },
	} {
		t.Run(name, func(t *testing.T) {
			claims := f.claims
			change(&claims)
			proof := signGrant(t, f, claims)
			ctx, ok := metricsgrant.Relay(t.Context(), relayRequest(t, f, proof), actorForGrant(f), f.claims.Query)
			if !ok {
				t.Fatal("matching request did not reach the forwarded claim checks")
			}
			if raw, claims, ok := metricsgrant.Forward(ctx, f.trust, f.claims.Query, f.now); ok || raw != "" || claims != (metricsgrant.Claims{}) {
				t.Fatalf("invalid Gateway claim forwarded: %+v ok=%v", claims, ok)
			}
		})
	}
}
