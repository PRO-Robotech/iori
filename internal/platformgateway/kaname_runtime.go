// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const kanameServerPeer = "spiffe://kaname.local/ns/prt-kaname/sa/kaname"

func (m gatewayMaterial) runtimePolicy() (*Policy, func(), error) {
	return m.kanamePolicy(m.kanameConfigs())
}

func (m gatewayMaterial) kanamePolicy(primary, catalog access.KanameConfig) (*Policy, func(), error) {
	if protectedMetricsEnabled() {
		// Each audience retains its own channel and actor capabilities.
		// Both channels use the same protected TLS source.
		primary.ReadTLS = m.kanameAdmissionTLS
		catalog.ReadTLS = m.kanameAdmissionTLS
	}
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

type kanameTLSMaterial struct {
	roots      *x509.CertPool
	identities gatewayIdentities
	deadline   time.Time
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
		identities, chains, err := loadGatewayIdentities(projection, generation, trust, now)
		if err != nil {
			return err
		}
		iam := identities[iamIdentity].Leaf
		deadline := ownerhttp.SystemIdentityDeadline(iam, chains, now)
		if deadline.IsZero() {
			return gatewayMaterialError
		}
		material = kanameTLSMaterial{roots: trust.kaname, identities: identities, deadline: deadline}
		return nil
	})
	return material, err
}

func (m gatewayMaterial) kanameAdmissionTLS() (access.KanameTLSMaterial, error) {
	identity, err := m.kanameCredentials()
	if err != nil {
		return access.KanameTLSMaterial{}, err
	}
	return access.KanameTLSMaterial{
		Primary: &tls.Config{ServerName: kanameInternalHost, MinVersion: tls.VersionTLS12, RootCAs: identity.roots,
			Certificates: []tls.Certificate{identity.identities[iamIdentity]}, VerifyConnection: verifyKanameServer},
		Deadline: identity.deadline,
	}, nil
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
	if client != nil {
		cfg.GetClientCertificate = nil
		cfg.Certificates = []tls.Certificate{*client}
		return ownerhttp.DialMutualTLS(ctx, network, address, nil, cfg, nil)
	}
	dialer := tls.Dialer{Config: cfg}
	return dialer.DialContext(ctx, network, address)
}
