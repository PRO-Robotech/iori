// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"time"
)

const (
	bootstrapCertificateName = "tls-openbao-bootstrap-server"
	bootstrapCertificatePath = "/apis/cert-manager.io/v1/namespaces/prt-openbao/certificates/" + bootstrapCertificateName
	bootstrapPublicFile      = "bootstrap-server.crt"
)

var bootstrapDNS = []string{"openbao", "openbao.prt-openbao.svc", OpenBaoServerName}

type projectedFiles map[string][]byte

func (f projectedFiles) wipe() {
	for _, b := range f {
		clear(b)
	}
}

type projectionSecret struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   configMetadata `json:"metadata"`
	Type       string         `json:"type"`
	Immutable  bool           `json:"immutable,omitempty"`
	Data       projectedFiles `json:"data,omitempty"`
}

func sortedCopy(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return result
}

// OpenBaoBootstrapCertificate accepts a single self-signed server leaf from
// the cert-manager projection. Only that exact certificate can be a TLS pin.
// It has no signing authority and never enters the system trust catalogue.
func OpenBaoBootstrapCertificate(raw []byte, now time.Time) (*x509.Certificate, error) {
	invalid := errors.New("invalid OpenBao bootstrap server certificate")
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
		len(rest) != 0 || !bytes.Equal(raw, pem.EncodeToMemory(block)) {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.IsCA || !cert.BasicConstraintsValid ||
		cert.SignatureAlgorithm != x509.ECDSAWithSHA256 || !kindPKIP256(cert.PublicKey) ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(cert.UnknownExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 ||
		!kindPKISubject(cert.RawSubject, OpenBaoServerName) || !bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
		!exactKindSANs(cert, kindPKIRole{dns: bootstrapDNS}) ||
		now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.NotAfter.Sub(cert.NotBefore) > 2160*time.Hour ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, invalid
	}
	return cert, nil
}

// Match the mounted public leaf to the current issued revision. A second
// self-signed server with identical names and timestamps must not pass.
func (api *kubernetesAPI) verifyBootstrapCertificate(ctx context.Context, leaf *x509.Certificate, now time.Time) (certificatePublicationProof, error) {
	var empty certificatePublicationProof
	resource := certificatePublicationResource{bootstrapCertificatePath, "Certificate", bootstrapCertificateName, openBaoNamespace}
	cert, err := api.readPublicationCertificateObject(ctx, resource)
	if err != nil {
		return empty, err
	}
	var spec struct {
		SecretName, CommonName, Duration, RenewBefore string
		DNSNames, Usages                              []string
		IsCA                                          bool
		IssuerRef                                     certificatePublicationIssuer
		PrivateKey                                    struct {
			Algorithm, Encoding, RotationPolicy string
			Size                                int
		}
	}
	issuer := certificatePublicationIssuer{Name: "iori-kind-selfsigned", Kind: "Issuer", Group: "cert-manager.io"}
	m := cert.Metadata
	if m.Generation < 1 || len(m.OwnerReferences) != 0 || m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations[releaseOwner] != "openbao" || m.Annotations["meta.helm.sh/release-namespace"] != openBaoNamespace ||
		json.Unmarshal(cert.Spec, &spec) != nil || spec.SecretName != "openbao-tls" || spec.CommonName != OpenBaoServerName || spec.IsCA ||
		spec.IssuerRef != issuer || (spec.Duration != "2160h" && spec.Duration != "2160h0m0s") ||
		(spec.RenewBefore != "360h" && spec.RenewBefore != "360h0m0s") ||
		spec.PrivateKey.Algorithm != "ECDSA" || spec.PrivateKey.Size != 256 || spec.PrivateKey.Encoding != "PKCS8" ||
		spec.PrivateKey.RotationPolicy != "Always" || !slices.Equal(sortedCopy(spec.DNSNames), bootstrapDNS) ||
		!slices.Equal(sortedCopy(spec.Usages), []string{"digital signature", "server auth"}) {
		return empty, errors.New("unexpected OpenBao bootstrap Certificate ownership or profile")
	}
	var status struct {
		Revision            int64
		NotBefore, NotAfter time.Time
		Conditions          []certificatePublicationCondition
	}
	if json.Unmarshal(cert.Status, &status) != nil || status.Revision < 1 || !readyPublicationCertificate(status.Conditions, m.Generation) ||
		now.Before(status.NotBefore) || !now.Before(status.NotAfter) ||
		!status.NotBefore.Equal(leaf.NotBefore) || !status.NotAfter.Equal(leaf.NotAfter) {
		return empty, errors.New("OpenBao bootstrap Certificate is not ready for the projected revision")
	}
	writer, err := readDatabasePhysicalServiceAccount(ctx, *api, certificatePublicationWriterNamespace, certificatePublicationWriter)
	if err != nil {
		return empty, err
	}
	revision := strconv.FormatInt(status.Revision, 10)
	name := bootstrapCertificateName + "-" + revision
	request := certificatePublicationResource{"/apis/" + certificatePublicationAPIVersion + "/namespaces/" + openBaoNamespace + "/certificaterequests/" + name, "CertificateRequest", name, openBaoNamespace}
	child, err := api.readPublicationCertificateObject(ctx, request)
	if err != nil {
		return empty, err
	}
	role := kindPKIRole{commonName: OpenBaoServerName, dns: bootstrapDNS}
	issued, err := verifyPublicationCertificateRequest(child, m, revision, issuer, writer, status.NotAfter, role)
	if err != nil {
		return empty, err
	}
	if !bytes.Equal(issued, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})) {
		return empty, errors.New("OpenBao bootstrap certificate differs from the approved cert-manager revision")
	}
	return certificatePublicationProof{cert: resource, request: request, certStamp: cert.stamp(), requestStamp: child.stamp()}, nil
}
