// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

type grantFixture struct {
	trust    metricsgrant.Trust
	claims   metricsgrant.Claims
	rawQuery string
	public   ed25519.PublicKey
	private  ed25519.PrivateKey
	now      time.Time
}

func newGrantFixture(t *testing.T, now time.Time) grantFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Truncate(time.Millisecond)
	trust := metricsgrant.Trust{InstallationID: "fixture-installation", ClusterID: "fixture-cluster", Origin: "https://iori.example.test"}
	target := metricsgrant.Target{AccountID: "owner-account", ProjectID: "owner-project", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000002", Version: strings.Repeat("a", 64)}
	query := contract.Query{Metric: contract.RequestRate, Start: now.Unix() - 124, End: now.Unix() - 4, Step: 30}
	rawQuery := url.Values{"metric": {query.Metric}, "start": {strconv.FormatInt(query.Start, 10)},
		"end": {strconv.FormatInt(query.End, 10)}, "step": {strconv.FormatInt(query.Step, 10)}}.Encode()
	digest := sha256.Sum256([]byte(rawQuery))
	claims := metricsgrant.Claims{
		Origin: trust.Origin, Audience: metricsgrant.Audience, RequestID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", InstallationID: trust.InstallationID,
		ClusterID: trust.ClusterID, Subject: "user:fixture", ClientID: "client-fixture", ActorAccount: "actor-account", Level: 1,
		Method: http.MethodGet, Path: "/iori/v1/environments/" + target.EnvironmentID + "/metrics", Action: metricsgrant.Action,
		Target: target, Query: query, QueryDigest: hex.EncodeToString(digest[:]), IssuedMS: now.UnixMilli(),
		ExpiresMS: now.Add(metricsgrant.Lifetime).UnixMilli(),
	}
	return grantFixture{trust: trust, claims: claims, rawQuery: rawQuery, public: public, private: private, now: now}
}

func signGrant(t *testing.T, f grantFixture, claims any) string {
	t.Helper()
	return signGrantWith(t, f.private, metricsgrant.Type, metricsgrant.KeyID(f.public), claims)
}

func signGrantWith(t *testing.T, key ed25519.PrivateKey, kind, keyID string, claims any) string {
	t.Helper()
	proof, err := jwsv1.Sign(key, kind, keyID, claims)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestClaimsAndVerifyBindTheOperationToTheInstalledTrust(t *testing.T) {
	f := newGrantFixture(t, time.Unix(1_800_000_000, 500_000_000))
	if !f.claims.Valid(f.trust, f.now) {
		t.Fatal("valid operation rejected at issuance")
	}
	proof := signGrant(t, f, f.claims)
	for _, delta := range []time.Duration{200 * time.Millisecond, 2 * metricsgrant.ClockSkew} {
		if got, ok := metricsgrant.Verify(proof, f.trust, f.public, f.now.Add(-delta)); !ok || got != f.claims {
			t.Fatalf("valid Gateway clock lead %v rejected", delta)
		}
	}
	for _, at := range []time.Time{f.now.Add(-2*metricsgrant.ClockSkew - time.Millisecond), f.claims.ExpiresAt()} {
		if _, ok := metricsgrant.Verify(proof, f.trust, f.public, at); ok {
			t.Fatal("incorrect clock lead or extended expiry accepted")
		}
	}
	if got, ok := metricsgrant.Verify(proof, f.trust, f.public, f.claims.ExpiresAt().Add(-time.Millisecond)); !ok || got != f.claims {
		t.Fatalf("verified claims=%+v ok=%v", got, ok)
	}
	for name, change := range map[string]func(*metricsgrant.Claims){
		"origin":             func(c *metricsgrant.Claims) { c.Origin = "https://neighbor.example.test" },
		"audience":           func(c *metricsgrant.Claims) { c.Audience = "iori-api" },
		"installation":       func(c *metricsgrant.Claims) { c.InstallationID = "neighbor" },
		"cluster":            func(c *metricsgrant.Claims) { c.ClusterID = "neighbor" },
		"request ID":         func(c *metricsgrant.Claims) { c.RequestID = strings.ToLower(c.RequestID) },
		"subject type":       func(c *metricsgrant.Claims) { c.Subject = "service:fixture" },
		"subject identifier": func(c *metricsgrant.Claims) { c.Subject = "user:fixture/a" },
		"client identifier":  func(c *metricsgrant.Claims) { c.ClientID = "" },
		"active account":     func(c *metricsgrant.Claims) { c.ActorAccount = "actor/account" },
		"level":              func(c *metricsgrant.Claims) { c.Level = 0 },
		"method":             func(c *metricsgrant.Claims) { c.Method = http.MethodPost },
		"action":             func(c *metricsgrant.Claims) { c.Action = "v_writerevisionstatus" },
		"target account":     func(c *metricsgrant.Claims) { c.Target.AccountID = "owner/account" },
		"target project":     func(c *metricsgrant.Claims) { c.Target.ProjectID = "" },
		"target application": func(c *metricsgrant.Claims) { c.Target.ApplicationID = "owner-application" },
		"target environment": func(c *metricsgrant.Claims) { c.Target.EnvironmentID = "ien-00000000000000003" },
		"target version":     func(c *metricsgrant.Claims) { c.Target.Version = "sha256:" + c.Target.Version },
		"path suffix":        func(c *metricsgrant.Claims) { c.Path += "/" },
		"unknown metric":     func(c *metricsgrant.Claims) { c.Query.Metric = "private-metric" },
		"invalid step":       func(c *metricsgrant.Claims) { c.Query.Step = 0 },
		"unsigned future":    func(c *metricsgrant.Claims) { c.Query.End = f.now.Unix() + 1 },
		"query digest":       func(c *metricsgrant.Claims) { c.QueryDigest = strings.ToUpper(c.QueryDigest) },
		"future issued":      func(c *metricsgrant.Claims) { c.IssuedMS += (2 * metricsgrant.ClockSkew).Milliseconds() + 1 },
		"non-positive life":  func(c *metricsgrant.Claims) { c.IssuedMS++; c.ExpiresMS = c.IssuedMS },
		"already expired":    func(c *metricsgrant.Claims) { c.ExpiresMS = f.now.UnixMilli() },
		"lifetime exceeded":  func(c *metricsgrant.Claims) { c.ExpiresMS++ },
	} {
		t.Run(name, func(t *testing.T) {
			claims := f.claims
			change(&claims)
			proof := signGrant(t, f, claims)
			if got, ok := metricsgrant.Verify(proof, f.trust, f.public, f.now); claims.Valid(f.trust, f.now) || ok || got != (metricsgrant.Claims{}) {
				t.Fatalf("invalid claims accepted: %+v ok=%v", got, ok)
			}
		})
	}
	for _, now := range []time.Time{f.now.Add(-2*metricsgrant.ClockSkew - time.Millisecond), f.claims.ExpiresAt(), f.claims.ExpiresAt().Add(time.Millisecond)} {
		if got, ok := metricsgrant.Verify(proof, f.trust, f.public, now); f.claims.Valid(f.trust, now) || ok || got != (metricsgrant.Claims{}) {
			t.Fatalf("accepted outside proof lifetime at %s: %+v ok=%v", now, got, ok)
		}
	}
	withoutActiveAccount := f.claims
	withoutActiveAccount.ActorAccount = ""
	if !withoutActiveAccount.Valid(f.trust, f.now) || f.claims.ActorAccount == f.claims.Target.AccountID {
		t.Fatal("the resource owner must remain independent of the actor's active account")
	}
}

func TestVerifyRequiresTheInstalledSigningKeyAndClosedPayload(t *testing.T) {
	f := newGrantFixture(t, time.Unix(1_800_000_000, 0))
	foreignPublic, foreignKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first := signGrant(t, f, f.claims)
	substituted := f.claims
	substituted.Target.AccountID = "neighbor-account"
	parts := strings.Split(signGrant(t, f, substituted), ".")
	parts[2] = strings.Split(first, ".")[2]
	extra := struct {
		metricsgrant.Claims
		Tenant string `json:"tenant"`
	}{f.claims, "untrusted-tenant"}
	for name, proof := range map[string]string{
		"truncated":                       strings.Split(first, ".")[0],
		"extra compact segment":           first + ".unexpected",
		"type":                            signGrantWith(t, f.private, "other-purpose+jws", metricsgrant.KeyID(f.public), f.claims),
		"different key ID":                signGrantWith(t, f.private, metricsgrant.Type, metricsgrant.KeyID(foreignPublic), f.claims),
		"different key with known key ID": signGrantWith(t, foreignKey, metricsgrant.Type, metricsgrant.KeyID(f.public), f.claims),
		"substituted owner":               strings.Join(parts, "."),
		"extra payload field":             signGrant(t, f, extra),
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := metricsgrant.Verify(proof, f.trust, f.public, f.now); ok || got != (metricsgrant.Claims{}) {
				t.Fatalf("accepted proof outside the signing contract: %+v", got)
			}
		})
	}
	for _, public := range []ed25519.PublicKey{nil, f.public[1:], foreignPublic} {
		if got, ok := metricsgrant.Verify(first, f.trust, public, f.now); ok || got != (metricsgrant.Claims{}) {
			t.Fatalf("accepted an uninstalled public key: %+v", got)
		}
	}
}
