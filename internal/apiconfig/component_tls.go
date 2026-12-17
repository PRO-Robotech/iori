// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	installationAPIServerURI        = "spiffe://iori-kind.local/owners/iori-api"
	installationProxyInternalURI    = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal"
	installationACLProxyURI         = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-proxy"
	installationACLAPIURI           = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-api"
	installationProxyAPIURI         = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api"
	installationProjectionOrigin    = "https://iori-api-projection.prt-iori.svc.cluster.local:11443"
	installationProxyDispatchOrigin = "https://iori-vault-route.prt-iori.svc.cluster.local"
	installationProxyGuardOrigin    = "https://iori-vault-workload-route.prt-iori.svc.cluster.local"
)

func installedProxyEndpoint(origin, peer, expected string) bool {
	return peer == installationProxyServerURI && (origin == expected || origin == expected+":443")
}

func installedComponentPair(origin, peer, client string) bool {
	switch client {
	case installationProxyAPIURI, installationACLAPIURI:
		return origin == installationProjectionOrigin && peer == installationAPIServerURI
	case installationProxyInternalURI:
		return installedProxyEndpoint(origin, peer, installationProxyWALOrigin) ||
			installedProxyEndpoint(origin, peer, installationProxyPolicyOrigin) ||
			installedProxyEndpoint(origin, peer, installationProxyFenceOrigin) ||
			installedProxyEndpoint(origin, peer, installationProxyGuardOrigin)
	case installationACLProxyURI:
		return installedProxyEndpoint(origin, peer, installationProxyWALOrigin) ||
			installedProxyEndpoint(origin, peer, installationProxyFenceOrigin)
	}
	return false
}

// Only repeated references to one installed component's credential can
// collapse. Reissued leaves, different trust stores and other identities
// still go through strict role and public-key separation.
func componentRouteIdentities(peers []string, identities []vaultRouteIdentity, owners ...ownerhttp.Config) error {
	allowed := make(map[string]ownerhttp.Config)
	for _, owner := range owners {
		leaf := owner.ClientCertificate.Leaf
		if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || len(owner.ClientCertificate.Certificate) == 0 || !bytes.Equal(leaf.Raw, owner.ClientCertificate.Certificate[0]) {
			return errors.New("missing component client identity")
		}
		uri := leaf.URIs[0].String()
		switch uri {
		case installationProxyInternalURI, installationACLProxyURI, installationProxyAPIURI, installationACLAPIURI:
			if !installedComponentPair(owner.Origin, owner.PeerURI, uri) || owner.RootCAs == nil ||
				!ownerhttp.MatchesPeerURI(leaf, uri) || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
				return errors.New("component client requires the installed origin, peer and client certificate")
			}
			if first, ok := allowed[uri]; ok && !sameComponentTransport(first, owner) {
				return errors.New("component clients must use the same leaf and CA")
			}
			allowed[uri] = owner
		}
	}
	if len(allowed) == 0 {
		return separateVaultRouteIdentities(peers, identities)
	}
	_, internal := allowed[installationProxyInternalURI]
	_, acl := allowed[installationACLProxyURI]
	seen := make(map[string]bool)
	unique := make([]vaultRouteIdentity, 0, len(identities))
	for _, id := range identities {
		if err := separateVaultRouteIdentities(nil, []vaultRouteIdentity{id}); err != nil {
			return err
		}
		leaf := id.certificate.Leaf
		uri := leaf.URIs[0].String()
		if owner, ok := allowed[uri]; ok {
			if id.usage != x509.ExtKeyUsageClientAuth || !owner.ClientCertificate.Leaf.Equal(leaf) {
				return errors.New("different certificates for one installed component pair")
			}
			if seen[uri] {
				continue
			}
			seen[uri] = true
		}
		if uri == installationProxyServerURI && id.usage == x509.ExtKeyUsageServerAuth &&
			slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			seen[uri] = true
		}
		unique = append(unique, id)
	}
	uniquePeers := make([]string, 0, len(peers))
	for _, peer := range peers {
		// The proxy also calls its own listeners. A caller pin is never
		// substituted for the server certificate or its key.
		if peer == installationProxyServerURI && (internal || acl) &&
			(internal && seen[peer] || slices.Contains(uniquePeers, peer)) {
			continue
		}
		if peer == installationProxyInternalURI && internal && seen[peer] && seen[installationProxyServerURI] {
			continue
		}
		uniquePeers = append(uniquePeers, peer)
	}
	return separateVaultRouteIdentities(uniquePeers, unique)
}

func sameComponentTransport(a, b ownerhttp.Config) bool {
	return a.PeerURI == b.PeerURI && a.RootCAs != nil && b.RootCAs != nil && a.RootCAs.Equal(b.RootCAs) &&
		len(a.ClientCertificate.Certificate) > 0 && len(b.ClientCertificate.Certificate) > 0 &&
		bytes.Equal(a.ClientCertificate.Certificate[0], b.ClientCertificate.Certificate[0])
}

func installedAPIServer(leaf *x509.Certificate, listeners []tls.Certificate) bool {
	if !ownerhttp.MatchesPeerURI(leaf, installationAPIServerURI) ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || len(listeners) < 2 {
		return false
	}
	dns := slices.Clone(leaf.DNSNames)
	slices.Sort(dns)
	if !slices.Equal(dns, []string{
		"internal-gw.prt-envoy.svc.cluster.local",
		"iori-api-private.prt-iori.svc.cluster.local",
		"iori-api-projection.prt-iori.svc.cluster.local",
		"iori-api.prt-iori.svc.cluster.local",
	}) {
		return false
	}
	for _, listener := range listeners {
		if len(listener.Certificate) == 0 || !bytes.Equal(listener.Certificate[0], leaf.Raw) {
			return false
		}
	}
	return true
}
