// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const kindRouteIssuerAuthority = "managed-https"

func kindManagedHTTPSHostSuffix() string {
	if suffix := os.Getenv("IORI_MANAGED_HTTPS_HOST_SUFFIX"); suffix != "" {
		return suffix
	}
	return "prt-envoy.svc.cluster.local"
}

func kindRouteDNSZone(zone string) bool {
	if len(zone)+1+len("iori-web-")+32 > 253 || !strings.ContainsRune(zone, '.') {
		return false
	}
	if _, err := netip.ParseAddr(zone); err == nil {
		return false
	}
	for label := range strings.SplitSeq(zone, ".") {
		if !spec.ValidComponentID(label) {
			return false
		}
	}
	return true
}

func kindRouteIssuerDNSConstraint(cert *x509.Certificate, expected string) bool {
	return cert.PermittedDNSDomainsCritical && len(cert.PermittedDNSDomains) == 1 && cert.PermittedDNSDomains[0] == expected &&
		len(cert.ExcludedDNSDomains) == 0
}

// Initial Shamir setup is the only caller holding root authority. OpenBao
// generates the child CA key internally and only returns public material.
func (b baoClient) prepareKindManagedHTTPS(ctx context.Context, token, kubernetesCA string, anchors map[string]string, suffix string) error {
	now := time.Now()
	if !kindRouteDNSZone(suffix) {
		return errors.New("invalid managed HTTPS DNS zone for OpenBao bootstrap")
	}
	root, err := kindRoot(anchors["root.crt"], now)
	if err != nil {
		return err
	}
	var current kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, kindPKIRootMount+"/issuer/default", token, nil, &current); err != nil {
		return err
	}
	defer clear(current.Data.PrivateKey)
	if !entityID.MatchString(current.Data.IssuerID) || len(current.Data.PrivateKey) != 0 || !sameKindPKICert(current.Data.Certificate, root) {
		return errors.New("unexpected OpenBao platform root for managed HTTPS")
	}
	keys := make(map[[sha256.Size]byte]bool, len(anchors))
	for _, publicPEM := range anchors {
		cert, err := x509.ParseCertificate(decodeKindPKIPEM(publicPEM, "CERTIFICATE"))
		if err != nil {
			return errors.New("invalid OpenBao CA inventory for managed HTTPS")
		}
		keys[sha256.Sum256(cert.RawSubjectPublicKeyInfo)] = true
	}
	const namespace = kubeobserve.ManagedHTTPSVaultNamespace
	if err := b.writeKindPKI(ctx, token, "sys/namespaces/"+namespace, map[string]any{}, nil); err != nil {
		return err
	}
	const pki = namespace + "/" + kubeobserve.ManagedHTTPSVaultPKIMount
	if err := b.writeKindPKI(ctx, token, namespace+"/sys/mounts/"+kubeobserve.ManagedHTTPSVaultPKIMount, map[string]any{
		"type": "pki", "config": map[string]string{"max_lease_ttl": kindPKICATTL.String()},
	}, nil); err != nil {
		return err
	}
	issuer, err := b.prepareKindIntermediateAt(ctx, token, pki, "Iori Kind "+kindRouteIssuerAuthority+" CA", current.Data.IssuerID,
		root, anchors["root.crt"], keys, "."+suffix)
	if err != nil {
		return err
	}
	return b.prepareKindManagedHTTPSAuth(ctx, token, kubernetesCA, suffix, issuer.IssuerID)
}

func (b baoClient) prepareKindManagedHTTPSAuth(ctx context.Context, token, kubernetesCA, suffix, issuerID string) error {
	const base = kubeobserve.ManagedHTTPSVaultNamespace + "/"
	mount := strings.TrimPrefix(kubeobserve.ManagedHTTPSVaultAuthMount, "/v1/auth/")
	if err := b.writeKindPKI(ctx, token, base+"sys/auth/"+mount, map[string]any{"type": "kubernetes"}, nil); err != nil {
		return err
	}
	if err := b.writeKindPKI(ctx, token, base+"auth/"+mount+"/config", map[string]any{
		"kubernetes_host": FoundationKubernetesHost, "kubernetes_ca_cert": kubernetesCA, "disable_local_ca_jwt": false,
	}, nil); err != nil {
		return err
	}
	var mounts kindPKIResponse[map[string]struct {
		Accessor, Type string
		Local          bool
	}]
	if err := b.call(ctx, http.MethodGet, base+"sys/auth", token, nil, &mounts); err != nil {
		return err
	}
	identity := mounts.Data[mount+"/"]
	if identity.Type != "kubernetes" || identity.Local {
		return errors.New("missing namespaced Kubernetes auth mount for managed HTTPS")
	}
	policies, err := routeIssuerPolicies(identity.Accessor, suffix, issuerID)
	if err != nil {
		return err
	}
	for _, name := range []string{managedHTTPSRouteSigner, ManagedHTTPSIssuerReaderRole, ManagedHTTPSIssuerOwnerRole} {
		if err := b.writeKindPKI(ctx, token, base+managedHTTPSPolicyPrefix+name, map[string]any{"policy": policies[name]}, nil); err != nil {
			return err
		}
	}
	for _, name := range []string{ManagedHTTPSIssuerReaderRole, ManagedHTTPSIssuerOwnerRole} {
		role := managedHTTPSIssuerIdentity(name)
		payload, err := json.Marshal(foundationAuthRoleWrite(role).data)
		if err != nil {
			return errors.New("encode namespaced managed HTTPS controller role")
		}
		if err := b.call(ctx, http.MethodPost, base+managedHTTPSAuthRolePrefix+name, token, payload, nil); err != nil {
			return err
		}
	}
	return nil
}
