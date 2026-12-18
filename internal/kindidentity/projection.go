// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"time"
)

const (
	certificateDir           = "/var/run/iori/issued"
	bootstrapCertificateName = "tls-openbao-bootstrap-server"
	bootstrapCertificatePath = "/apis/cert-manager.io/v1/namespaces/prt-openbao/certificates/" + bootstrapCertificateName
)

var bootstrapDNS = []string{"openbao", "openbao.prt-openbao.svc", OpenBaoServerName}

type ProjectionConfig struct {
	Version      int    `json:"version"`
	APIServiceIP string `json:"apiServiceIp"`
	Namespace    string `json:"namespace"`
}

type projectedFiles map[string][]byte

func (f projectedFiles) wipe() {
	for _, b := range f {
		clear(b)
	}
}

func readCertificate(dir, role string, now time.Time) (*x509.Certificate, error) {
	raw, err := readProjected(filepath.Join(dir, role+".crt"))
	if err != nil {
		return nil, fmt.Errorf("missing %s certificate", role)
	}
	block, rest := pem.Decode(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid %s certificate encoding", role)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return nil, fmt.Errorf("invalid or expired %s certificate", role)
	}
	return c, nil
}

type projectionSecret struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   configMetadata `json:"metadata"`
	Type       string         `json:"type"`
	Immutable  bool           `json:"immutable,omitempty"`
	Data       projectedFiles `json:"data,omitempty"`
}

// ProjectKeys verifies the public OpenBao bootstrap certificates. The unified
// release additionally reads the exact cert-manager Certificate's readiness.
func ProjectKeys(ctx context.Context, cfg ProjectionConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(cfg.APIServiceIP)
	if err != nil || !usableAPIAddress(addr) || addr.String() != cfg.APIServiceIP ||
		(cfg.Version != 1 && cfg.Version != 2) || cfg.Namespace != openBaoNamespace {
		return errors.New("invalid OpenBao bootstrap certificate configuration")
	}
	now := time.Now()
	leaf, err := verifyBootstrapTLS(certificateDir, now)
	if err != nil || cfg.Version == 1 {
		return err
	}
	api, err := openAPI(cfg.APIServiceIP)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	return api.verifyBootstrapCertificate(ctx, leaf, now)
}

type bootstrapCertificate struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		configMetadata
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		SecretName string   `json:"secretName"`
		CommonName string   `json:"commonName"`
		DNSNames   []string `json:"dnsNames"`
		IsCA       bool     `json:"isCA"`
		Usages     []string `json:"usages"`
		IssuerRef  struct {
			Name  string `json:"name"`
			Group string `json:"group"`
			Kind  string `json:"kind"`
		} `json:"issuerRef"`
	} `json:"spec"`
	Status struct {
		NotBefore  time.Time `json:"notBefore"`
		NotAfter   time.Time `json:"notAfter"`
		Conditions []struct {
			Type               string `json:"type"`
			Status             string `json:"status"`
			ObservedGeneration int64  `json:"observedGeneration"`
		} `json:"conditions"`
	} `json:"status"`
}

func (api *kubernetesAPI) verifyBootstrapCertificate(ctx context.Context, leaf *x509.Certificate, now time.Time) error {
	var cert bootstrapCertificate
	if err := api.get(ctx, bootstrapCertificatePath, &cert); err != nil {
		return err
	}
	m, spec := cert.Metadata, cert.Spec
	if cert.APIVersion != "cert-manager.io/v1" || cert.Kind != "Certificate" ||
		m.Name != bootstrapCertificateName || m.Namespace != openBaoNamespace ||
		m.UID == "" || m.ResourceVersion == "" || m.Generation < 1 || m.DeletionTimestamp != nil ||
		len(m.OwnerReferences) != 0 || m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != "openbao" || m.Annotations["meta.helm.sh/release-namespace"] != openBaoNamespace ||
		spec.SecretName != "openbao-tls" || spec.CommonName != OpenBaoServerName || spec.IsCA ||
		!slices.Equal(sortedCopy(spec.DNSNames), sortedCopy(bootstrapDNS)) ||
		!slices.Equal(sortedCopy(spec.Usages), []string{"digital signature", "server auth"}) ||
		spec.IssuerRef.Name != "iori-kind-openbao-ca" || spec.IssuerRef.Kind != "Issuer" || spec.IssuerRef.Group != "cert-manager.io" {
		return errors.New("unexpected OpenBao bootstrap Certificate identity or profile")
	}
	for _, condition := range cert.Status.Conditions {
		if condition.Type == "Ready" && condition.Status == "True" && condition.ObservedGeneration == m.Generation &&
			!now.Before(cert.Status.NotBefore) && now.Before(cert.Status.NotAfter) &&
			cert.Status.NotBefore.Equal(leaf.NotBefore) && cert.Status.NotAfter.Equal(leaf.NotAfter) {
			return nil
		}
	}
	return errors.New("OpenBao bootstrap Certificate is not Ready at its current generation for the mounted leaf")
}

func sortedCopy(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return result
}

func verifyBootstrapTLS(dir string, now time.Time) (*x509.Certificate, error) {
	ca, err := readCertificate(dir, "openbao-ca", now)
	if err != nil {
		return nil, err
	}
	if !ca.IsCA || ca.Subject.CommonName != "openbao-ca" || ca.CheckSignatureFrom(ca) != nil ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid OpenBao bootstrap authority")
	}
	server, err := readCertificate(dir, "openbao", now)
	if err != nil {
		return nil, err
	}
	if server.IsCA || !slices.Contains(server.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		bytes.Equal(server.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
		return nil, errors.New("invalid OpenBao bootstrap server certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range bootstrapDNS {
		chains, err := server.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: now, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
			return nil, errors.New("OpenBao listener certificate does not match the bootstrap authority and service names")
		}
	}
	return server, nil
}
