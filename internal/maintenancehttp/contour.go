// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package maintenancehttp exposes Vault intent closure on its dedicated HTTPS ingress.
package maintenancehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
)

// Binding associates one pinned maintenance SPIFFE URI with the exact Kaname
// subject and client that may use it. Kaname still authorizes each Environment.
type Binding struct {
	CallerURI string `json:"callerUri"`
	SubjectID string `json:"subjectId"`
	ClientID  string `json:"clientId"`
}

// Contour binds verified connections to original operators for Vault intent closure.
type Contour struct {
	bindings          map[string]Binding
	operatorURIPrefix string
	operatorClientID  string
}

var _ service.VaultMaintenanceAdmission = (*Contour)(nil)

var (
	actorID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	trustDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// NewContour creates an admission boundary for the configured SPIFFE identities.
func NewContour(bindings []Binding) (*Contour, error) {
	if len(bindings) == 0 {
		return nil, errors.New("maintenance HTTPS requires a SPIFFE operator binding")
	}
	byURI := make(map[string]Binding, len(bindings))
	for _, binding := range bindings {
		kind, id, _ := strings.Cut(binding.SubjectID, ":")
		if !ownerhttp.ValidPeerURI(binding.CallerURI) || (kind != "user" && kind != "service_account") ||
			!actorID.MatchString(id) || !actorID.MatchString(binding.ClientID) {
			return nil, errors.New("maintenance HTTPS has an invalid SPIFFE operator binding")
		}
		if _, duplicate := byURI[binding.CallerURI]; duplicate {
			return nil, errors.New("maintenance HTTPS has duplicate SPIFFE operator bindings")
		}
		byURI[binding.CallerURI] = binding
	}
	return &Contour{bindings: byURI}, nil
}

// NewUserContour binds operator-CA-issued SPIFFE identities to exact Kaname
// users and the installed primary OAuth client. The listener's client CA must
// be an issuer dedicated to operator certificates.
func NewUserContour(domain, clientID string) (*Contour, error) {
	if len(domain) > 253 || !trustDomain.MatchString(domain) || !actorID.MatchString(clientID) {
		return nil, errors.New("maintenance HTTPS requires a canonical operator trust domain and installed primary OAuth client")
	}
	return &Contour{
		operatorURIPrefix: "spiffe://" + domain + "/iori/maintenance/users/",
		operatorClientID:  clientID,
	}, nil
}

// UsesOperatorTrustDomain identifies the human-only contour that requires
// direct admission for the original Kaname token.
func (c *Contour) UsesOperatorTrustDomain() bool {
	return c.operatorURIPrefix != ""
}

func (c *Contour) bindingForURI(uri string) (Binding, bool) {
	if !c.UsesOperatorTrustDomain() {
		binding, ok := c.bindings[uri]
		return binding, ok
	}
	id, ok := strings.CutPrefix(uri, c.operatorURIPrefix)
	if !ok || !ids.IsValid(id, "usr") {
		return Binding{}, false
	}
	return Binding{CallerURI: uri, SubjectID: "user:" + id, ClientID: c.operatorClientID}, true
}

type credentialKey struct{}

type credential struct {
	contour       *Contour
	binding       Binding
	environmentID string
	intentID      string
	expiresAt     time.Time
}

// AdmitVaultIntentClose verifies the TLS binding for the original Kaname actor.
func (c *Contour) AdmitVaultIntentClose(ctx context.Context, actor access.Actor, environmentID, intentID string) (time.Time, error) {
	peer, ok := ctx.Value(credentialKey{}).(credential)
	if !ok || peer.contour != c || peer.binding.SubjectID != actor.SubjectID || peer.binding.ClientID != actor.ClientID ||
		peer.environmentID != environmentID || peer.intentID != intentID || !peer.expiresAt.After(time.Now()) {
		return time.Time{}, access.ErrUnauthenticated
	}
	return peer.expiresAt, nil
}

func (c *Contour) authenticate(state *tls.ConnectionState, now time.Time) (credential, bool) {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return credential{}, false
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return credential{}, false
	}
	binding, pinned := c.bindingForURI(leaf.URIs[0].String())
	if !pinned || !ownerhttp.MatchesPeerURI(leaf, binding.CallerURI) {
		return credential{}, false
	}

	// An established connection can outlive its verified certificates. Any
	// currently valid verified path can admit the request until that path expires.
	var expiresAt time.Time
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || !leaf.Equal(chain[0]) || !ownerhttp.CertificateChainValidAt(chain, now) {
			continue
		}
		chainExpiry := leaf.NotAfter
		for _, cert := range chain[1:] {
			if cert.NotAfter.Before(chainExpiry) {
				chainExpiry = cert.NotAfter
			}
		}
		if chainExpiry.After(expiresAt) {
			expiresAt = chainExpiry
		}
	}
	if !expiresAt.After(now) {
		return credential{}, false
	}
	return credential{contour: c, binding: binding, expiresAt: expiresAt}, true
}
