// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package metricsgrant defines the closed Gateway-to-Proxy authorization for one
// application metrics GET. Only the Gateway holds the signing credential.
package metricsgrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	Header   = "X-Iori-Gateway-Proof"
	Type     = "iori-application-metrics-read-v1+jws"
	Audience = "iori-proxy"
	Action   = "v_readrevisionstatus"
	Lifetime = 10 * time.Second
	// ClockSkew bounds one process's offset from the common time source.
	// The relative offset of two such processes is at most twice this.
	ClockSkew     = time.Second
	APIIdentity   = "spiffe://iori-kind.local/owners/iori-api"
	ProxyIdentity = "spiffe://iori-kind.local/owners/iori-proxy"
	APICaller     = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api"
	GatewayCaller = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-gateway"
)

var (
	traceID = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	digest  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Trust is supplied by the installation, never by a request or key ID.
type Trust struct {
	InstallationID string
	ClusterID      string
	Origin         string
}

func (t Trust) Valid() bool {
	origin, err := ioriclient.NormalizeOrigin(t.Origin)
	return err == nil && origin == t.Origin && jwsv1.ValidID(t.InstallationID) && jwsv1.ValidID(t.ClusterID)
}

// Target identifies the resource as observed independently of the API. Version
// commits to the tenant, identities, assignments and time-bounded route set.
type Target struct {
	AccountID     string `json:"account_id"`
	ProjectID     string `json:"project_id"`
	ApplicationID string `json:"application_id"`
	EnvironmentID string `json:"environment_id"`
	Version       string `json:"version"`
}

func (target Target) Valid() bool {
	return jwsv1.ValidID(target.AccountID) && jwsv1.ValidID(target.ProjectID) &&
		jwsv1.ValidApplicationID(target.ApplicationID) && jwsv1.ValidEnvironmentID(target.EnvironmentID) &&
		digest.MatchString(target.Version)
}

// Claims carries only typed non-secret arguments. ActorAccount is the user's
// active account, which must never be used to derive the resource's owner.
type Claims struct {
	Origin         string         `json:"iss"`
	Audience       string         `json:"aud"`
	RequestID      string         `json:"request_id"`
	InstallationID string         `json:"installation_id"`
	ClusterID      string         `json:"cluster_id"`
	Subject        string         `json:"sub"`
	ClientID       string         `json:"client_id"`
	ActorAccount   string         `json:"active_account"`
	Level          int            `json:"level"`
	Method         string         `json:"method"`
	Path           string         `json:"path"`
	Action         string         `json:"action"`
	Target         Target         `json:"target"`
	Query          contract.Query `json:"query"`
	QueryDigest    string         `json:"query_sha256"`
	IssuedMS       int64          `json:"issued_ms"`
	ExpiresMS      int64          `json:"expires_ms"`
}

func (c Claims) ExpiresAt() time.Time { return time.UnixMilli(c.ExpiresMS) }

func (c Claims) validLifetime(now time.Time) bool {
	return c.IssuedMS > 0 && c.IssuedMS <= now.Add(2*ClockSkew).UnixMilli() &&
		c.IssuedMS < c.ExpiresMS && now.UnixMilli() < c.ExpiresMS &&
		c.ExpiresMS <= jwsv1.MaxSafeEpoch && c.ExpiresMS-c.IssuedMS <= Lifetime.Milliseconds()
}

// Valid checks the exact operation and trusted installation. A valid signature
// and a fresh independent target lookup are separate mandatory Proxy checks.
func (c Claims) Valid(t Trust, now time.Time) bool {
	user, ok := strings.CutPrefix(c.Subject, "user:")
	return t.Valid() && c.Origin == t.Origin && c.Audience == Audience && c.InstallationID == t.InstallationID &&
		c.ClusterID == t.ClusterID && traceID.MatchString(c.RequestID) && ok && jwsv1.ValidID(user) &&
		jwsv1.ValidID(c.ClientID) && (c.ActorAccount == "" || jwsv1.ValidID(c.ActorAccount)) && c.Level > 0 &&
		c.Method == http.MethodGet && c.Action == Action && c.Target.Valid() &&
		c.Path == "/iori/v1/environments/"+c.Target.EnvironmentID+"/metrics" &&
		c.validLifetime(now) &&
		c.Query.Valid(time.UnixMilli(c.IssuedMS)) && digest.MatchString(c.QueryDigest)
}

func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}

// Verify accepts only a locally selected, trusted public key. The unverified
// JOSE header cannot select a key source or change the signature algorithm.
func Verify(raw string, trust Trust, public ed25519.PublicKey, now time.Time) (Claims, bool) {
	var c Claims
	proof, ok := jwsv1.Decode(raw, Type, &c)
	if !ok || len(public) != ed25519.PublicKeySize || KeyID(public) != proof.KeyID ||
		!ed25519.Verify(public, proof.SigningInput, proof.Signature) || !c.Valid(trust, now) {
		return Claims{}, false
	}
	return c, true
}
