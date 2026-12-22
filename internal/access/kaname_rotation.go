// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// KanameTLSMaterial carries the current installed profiles and the deadline
// of their client certificate chains, including any retiring system root.
type KanameTLSMaterial struct {
	Primary, Revocation *tls.Config
	Deadline            time.Time
}

type kanameRotation struct {
	config  KanameConfig
	mu      sync.Mutex
	current *kanameGeneration
	closed  bool
}

type kanameGeneration struct {
	rotation            *kanameRotation
	client              *Kaname
	primary, revocation *tls.Config
	ctx                 context.Context
	cancel              context.CancelFunc
	deadline            ownerhttp.TrustDeadline
}

func newRotatingKaname(cfg KanameConfig) (*Kaname, error) {
	rotation := &kanameRotation{config: cfg}
	current, err := rotation.load()
	if err != nil {
		return nil, err
	}
	return &Kaname{kanameProfile: current.client.kanameProfile, rotation: rotation}, nil
}

func (r *kanameRotation) load() (*kanameGeneration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrUnavailable
	}
	material, err := r.config.ReadTLS()
	primary, revocation := material.Primary, material.Revocation
	if err != nil || !time.Now().Before(material.Deadline) || !validRotatingTLS(primary) || (r.config.RevocationAddress != "") != (revocation != nil) ||
		(revocation != nil && !validRotatingTLS(revocation)) {
		_ = r.retire()
		return nil, errors.New("Kaname requires current mutual TLS material")
	}
	if r.current != nil && equalKanameMaterial(r.current.primary, primary) && equalKanameMaterial(r.current.revocation, revocation) {
		r.current.deadline.Shorten(material.Deadline)
		if r.current.valid() {
			return r.current, nil
		}
	}
	_ = r.retire()
	next := &kanameGeneration{rotation: r, primary: primary, revocation: revocation}
	next.ctx, next.cancel = context.WithCancel(context.Background())
	next.deadline.Shorten(material.Deadline)
	config := r.config
	config.TLSConfig = next.boundTLS(primary)
	config.RevocationTLSConfig = next.boundTLS(revocation)
	client, err := newKaname(config, next)
	if err != nil {
		next.cancel()
		return nil, err
	}
	next.client = client
	r.current = next
	return next, nil
}

func validRotatingTLS(config *tls.Config) bool {
	return verifiedClientTLS(config) && config.RootCAs != nil && !config.RootCAs.Equal(x509.NewCertPool()) &&
		len(config.Certificates) == 1 && config.Certificates[0].Leaf != nil && config.Certificates[0].PrivateKey != nil &&
		config.GetClientCertificate == nil && config.ClientSessionCache == nil
}

func equalKanameMaterial(a, b *tls.Config) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.RootCAs.Equal(b.RootCAs) && slices.EqualFunc(a.Certificates[0].Certificate, b.Certificates[0].Certificate, bytes.Equal)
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
	current := r.current
	r.current = nil
	current.cancel()
	return current.client.Close()
}

func (g *kanameGeneration) boundTLS(source *tls.Config) *tls.Config {
	if source == nil {
		return nil
	}
	config := source.Clone()
	g.deadline.Shorten(config.Certificates[0].Leaf.NotAfter)
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if source.VerifyConnection != nil {
			if err := source.VerifyConnection(state); err != nil {
				return err
			}
		}
		deadline := ownerhttp.SystemChainDeadline(state, time.Now())
		if deadline.IsZero() || !g.valid() {
			return ErrUnavailable
		}
		g.deadline.Shorten(deadline)
		return nil
	}
	return config
}

func (g *kanameGeneration) valid() bool {
	return g.ctx.Err() == nil && time.Now().Before(g.deadline.Time())
}

func (k *Kaname) transportValid() bool {
	return k.generation == nil || k.generation.valid()
}

func (k *Kaname) bindTransport(ctx context.Context) (context.Context, func()) {
	g := k.generation
	if g == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithDeadline(ctx, g.deadline.Time())
	stop := context.AfterFunc(g.ctx, cancel)
	if g.ctx.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}
