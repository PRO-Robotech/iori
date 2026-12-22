// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/tlstrust"
)

// KanameTLSMaterial covers the public OAuth lane and the private Kaname
// channels used by a single CLI login profile.
type KanameTLSMaterial struct {
	OAuth             *tls.Config
	OAuthPeerDeadline func(tls.ConnectionState, time.Time) time.Time
	Admission         access.KanameTLSMaterial
}

type kanameRotation struct {
	config  KanameConfig
	host    string
	mu      sync.Mutex
	current *kanameGeneration
	closed  bool
}

type kanameGeneration struct {
	material  KanameTLSMaterial
	transport *kanameTransport
	deadline  tlstrust.Deadline
}

func (r *kanameRotation) load() (*kanameGeneration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrKanameUnavailable
	}
	material, err := r.config.ReadTLS()
	if err != nil || !time.Now().Before(material.Admission.Deadline) ||
		!validPortalTLS(material.OAuth, false) || !validPortalTLS(material.Admission.Primary, true) ||
		(material.Admission.Revocation != nil) != (r.config.LiveAdmission.RevocationAddress != "") ||
		(material.Admission.Revocation != nil && !validPortalTLS(material.Admission.Revocation, true)) {
		_ = r.retire()
		return nil, ErrKanameUnavailable
	}
	if g := r.current; g != nil && g.valid() && g.material.same(material) {
		return g, nil
	}
	_ = r.retire()

	g := &kanameGeneration{material: material}
	g.deadline.Shorten(material.Admission.Deadline)
	config := r.config
	config.TLSConfig = g.boundTLS(material.OAuth, material.OAuthPeerDeadline)
	admission := material.Admission
	admission.Primary = g.boundTLS(admission.Primary, ownerhttp.SystemChainDeadline)
	admission.Revocation = g.boundTLS(admission.Revocation, ownerhttp.SystemChainDeadline)
	config.LiveAdmission.TLSConfig = admission.Primary
	config.LiveAdmission.ReadTLS = func() (access.KanameTLSMaterial, error) {
		if !g.valid() {
			return access.KanameTLSMaterial{}, ErrKanameUnavailable
		}
		return admission, nil
	}
	client, err := newKanameTransport(config, r.host)
	if err != nil {
		g.deadline.Close()
		return nil, err
	}
	g.transport, r.current = client, g
	return g, nil
}

func (m KanameTLSMaterial) same(other KanameTLSMaterial) bool {
	return m.Admission.Deadline.Equal(other.Admission.Deadline) &&
		samePortalTLS(m.OAuth, other.OAuth, false) &&
		samePortalTLS(m.Admission.Primary, other.Admission.Primary, true) &&
		samePortalTLS(m.Admission.Revocation, other.Admission.Revocation, true)
}

func validPortalTLS(config *tls.Config, mutual bool) bool {
	if config == nil || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) {
		return false
	}
	if mutual {
		return len(config.Certificates) == 1 && config.Certificates[0].Leaf != nil
	}
	return len(config.Certificates) == 0
}

func samePortalTLS(a, b *tls.Config, mutual bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.RootCAs.Equal(b.RootCAs) && (!mutual ||
		slices.EqualFunc(a.Certificates[0].Certificate, b.Certificates[0].Certificate, bytes.Equal))
}

func (r *kanameRotation) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return r.retire()
}

func (r *kanameRotation) retire() error {
	if r.current == nil {
		return nil
	}
	g := r.current
	r.current = nil
	g.deadline.Close()
	return g.transport.close()
}

func (g *kanameGeneration) boundTLS(base *tls.Config, peerDeadline func(tls.ConnectionState, time.Time) time.Time) *tls.Config {
	if base == nil {
		return nil
	}
	if peerDeadline == nil {
		peerDeadline = ownerhttp.SystemChainDeadline
	}
	config := base.Clone()
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if base.VerifyConnection != nil {
			if err := base.VerifyConnection(state); err != nil {
				return err
			}
		}
		cutoff := peerDeadline(state, time.Now())
		if cutoff.IsZero() {
			return ErrKanameUnavailable
		}
		g.deadline.Shorten(cutoff)
		if !g.valid() {
			return ErrKanameUnavailable
		}
		return nil
	}
	return config
}

func (g *kanameGeneration) valid() bool {
	return g.deadline.Valid()
}

func (g *kanameGeneration) bind(ctx context.Context) (context.Context, func()) {
	if g == nil {
		return ctx, func() {}
	}
	return g.deadline.Bind(ctx)
}

func (k *Kaname) currentTransport() (*kanameTransport, *kanameGeneration, error) {
	if k.rotation == nil {
		return k.transport, nil, nil
	}
	g, err := k.rotation.load()
	if err != nil {
		return nil, nil, ErrKanameUnavailable
	}
	return g.transport, g, nil
}

func (k *Kaname) currentTrust(g *kanameGeneration) bool {
	if g == nil {
		return true
	}
	current, err := k.rotation.load()
	return err == nil && current == g && g.valid()
}
