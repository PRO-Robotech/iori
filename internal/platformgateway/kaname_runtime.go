// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const kanameServerPeer = "spiffe://kaname.local/ns/prt-kaname/sa/kaname"

func (m gatewayMaterial) runtimePolicy() (*Policy, func(), error) {
	primary, catalog := m.kanameConfigs()
	if !protectedMetricsEnabled() {
		return newKanamePolicy(primary, catalog)
	}
	rotating := &rotatingKanamePolicy{material: m, primary: primary, catalog: catalog}
	if _, err := rotating.load(); err != nil {
		return nil, nil, err
	}
	return &Policy{rotating: rotating}, rotating.close, nil
}

func newKanamePolicy(primary, catalog access.KanameConfig) (*Policy, func(), error) {
	primaryAuthority, err := access.NewKaname(primary)
	if err != nil {
		return nil, nil, errors.New("could not configure Iori gateway authorization")
	}
	catalogAuthority, err := access.NewCatalogAuthority(catalog)
	if err != nil {
		_ = primaryAuthority.Close()
		return nil, nil, errors.New("could not configure Kaname catalog authorization")
	}
	return NewPolicy(primaryAuthority, catalogAuthority), func() {
		_ = primaryAuthority.Close()
		_ = catalogAuthority.Close()
	}, nil
}

type rotatingKanamePolicy struct {
	material         gatewayMaterial
	primary, catalog access.KanameConfig
	mu               sync.Mutex
	current          *kanamePolicyGeneration
}

type kanamePolicyGeneration struct {
	policy      *Policy
	roots       *x509.CertPool
	iam         *x509.Certificate
	ctx         context.Context
	cancel      context.CancelFunc
	close       func()
	peerExpires atomic.Pointer[time.Time]
}

func (g *kanamePolicyGeneration) valid() bool {
	expires := g.peerExpires.Load()
	return g.ctx.Err() == nil && (expires == nil || time.Now().Before(*expires))
}

func (g *kanamePolicyGeneration) verifyServer(state tls.ConnectionState) error {
	expires := ownerhttp.SystemChainDeadline(state, time.Now())
	if expires.IsZero() || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], kanameServerPeer) {
		return gatewayMaterialError
	}
	// Existing HTTP and gRPC requests must also respect a retiring CA.
	for current := g.peerExpires.Load(); current == nil || expires.Before(*current); current = g.peerExpires.Load() {
		if g.peerExpires.CompareAndSwap(current, &expires) {
			break
		}
	}
	return nil
}

func (p *rotatingKanamePolicy) authorize(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
	generation, err := p.load()
	if err != nil {
		return Authorization{}, ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(generation.ctx, cancel)
	defer stop()
	if !generation.valid() {
		return Authorization{}, ErrUnavailable
	}
	// Keep Authenticate, Check and any paired registration credential on the
	// same two authorities. An actor capability belongs to its issuing client.
	decision, err := generation.policy.Authorize(ctx, route, r)
	if !generation.valid() {
		return Authorization{}, ErrUnavailable
	}
	return decision, err
}

func (p *rotatingKanamePolicy) load() (*kanamePolicyGeneration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	identity, err := p.material.kanameCredentials()
	if err != nil {
		p.closeCurrent()
		return nil, err
	}
	iam := identity.identities[iamIdentity]
	if p.current != nil && p.current.valid() && p.current.roots.Equal(identity.roots) && p.current.iam.Equal(iam.Leaf) {
		return p.current, nil
	}
	// The standard authority owns both its HTTP pool and its long-lived gRPC
	// connection. Retire both before admitting requests on replacement trust.
	p.closeCurrent()
	next := &kanamePolicyGeneration{roots: identity.roots, iam: iam.Leaf}
	primary, catalog := p.primary, p.catalog
	primary.TLSConfig = kanameAuthorityTLS(identity.roots, &iam, next.verifyServer)
	catalog.TLSConfig = primary.TLSConfig.Clone()
	policy, closePolicy, err := newKanamePolicy(primary, catalog)
	if err != nil {
		return nil, err
	}
	next.ctx, next.cancel = context.WithCancel(context.Background())
	next.policy, next.close = policy, closePolicy
	p.current = next
	return next, nil
}

func (p *rotatingKanamePolicy) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeCurrent()
}

func (p *rotatingKanamePolicy) closeCurrent() {
	if p.current != nil {
		p.current.cancel()
		p.current.close()
		p.current = nil
	}
}

type kanameTLSMaterial struct {
	roots      *x509.CertPool
	identities gatewayIdentities
}

func (m gatewayMaterial) kanameCredentials() (kanameTLSMaterial, error) {
	var material kanameTLSMaterial
	err := withGatewayGeneration(m.directory, func(projection, generation *os.Root) error {
		now := time.Now()
		trust, err := loadGatewayTrust(projection, generation, func(raw []byte) (*x509.CertPool, error) {
			return ownerhttp.SystemRoots(raw, now)
		})
		if err != nil {
			return err
		}
		if !trust.kaname.Equal(trust.backend) || !trust.kaname.Equal(trust.login) || !trust.kaname.Equal(trust.iam) {
			return gatewayMaterialError
		}
		identities, err := loadGatewayIdentities(projection, generation, trust, now)
		if err != nil {
			return err
		}
		material = kanameTLSMaterial{roots: trust.kaname, identities: identities}
		return nil
	})
	return material, err
}

func kanameAuthorityTLS(roots *x509.CertPool, client *tls.Certificate, verify func(tls.ConnectionState) error) *tls.Config {
	return &tls.Config{
		ServerName: kanameInternalHost, MinVersion: tls.VersionTLS12, RootCAs: roots, VerifyConnection: verify,
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if info.SupportsCertificate(client) != nil {
				return nil, gatewayMaterialError
			}
			return client, nil
		},
	}
}

func verifyKanameServer(state tls.ConnectionState) error {
	if !ownerhttp.SystemChainAt(state, time.Now()) || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], kanameServerPeer) {
		return gatewayMaterialError
	}
	return nil
}

func (m gatewayMaterial) kanameDialer(base *tls.Config, mutual bool) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		material, err := m.kanameCredentials()
		if err != nil {
			return nil, err
		}
		cfg := base.Clone()
		cfg.RootCAs = material.roots
		cfg.VerifyConnection = verifyKanameServer
		cfg.GetClientCertificate = nil
		var client *tls.Certificate
		if mutual {
			client = &material.identities[loginIdentity]
		}
		return dialGatewayTLS(ctx, network, address, cfg, client)
	}
}

// Each caller supplies a private TLS configuration for one HTTP/1.1 connection.
func dialGatewayTLS(ctx context.Context, network, address string, cfg *tls.Config, client *tls.Certificate) (net.Conn, error) {
	cfg.NextProtos = []string{"http/1.1"}
	requested := false
	if client != nil {
		cfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if info.SupportsCertificate(client) != nil {
				return nil, gatewayMaterialError
			}
			requested = true
			return client, nil
		}
	}
	dialer := tls.Dialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if client != nil && !requested {
		_ = conn.Close()
		return nil, gatewayMaterialError
	}
	return conn, nil
}
