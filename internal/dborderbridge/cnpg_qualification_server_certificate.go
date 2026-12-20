// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const cnpgServerCertificateVersion = "cert-manager.io/v1"

// CNPGQualificationServerCA enrolls the public-only provider CA Secret, the
// exact OpenBao-backed Issuer and the Kubernetes identities of both writers.
// AccountID always comes from the confirmed namespace scope.
type CNPGQualificationServerCA struct {
	SecretName      string                       `json:"secretName"`
	SecretUID       string                       `json:"secretUid"`
	RootDERSHA256   string                       `json:"rootDerSha256"`
	IssuerName      string                       `json:"issuerName"`
	IssuerUID       string                       `json:"issuerUid"`
	CASecretWriter  dbordereffect.WriterIdentity `json:"caSecretWriter"`
	TLSSecretWriter dbordereffect.WriterIdentity `json:"tlsSecretWriter"`
}

func (c CNPGQualificationServerCA) valid(ns dbordereffect.NamespaceTarget) bool {
	sa, ok := strings.CutPrefix(c.CASecretWriter.Username, "system:serviceaccount:")
	namespace, _, found := strings.Cut(sa, ":")
	_, caWriter := qualificationServiceAccount(namespace, c.CASecretWriter)
	_, certWriter := qualificationServiceAccount("prt-cert-manager", c.TLSSecretWriter)
	return ns.Namespace == "prt-cnpg" && c.SecretName == "iori-cnpg-server-ca" && qualificationObjectName(c.IssuerName) &&
		workloaddelivery.ValidMaterialDigest(c.RootDERSHA256) && jwsv1.ValidJTI(c.SecretUID) && jwsv1.ValidJTI(c.IssuerUID) &&
		c.SecretUID != ns.NamespaceUID && c.IssuerUID != c.SecretUID && c.IssuerUID != ns.NamespaceUID &&
		ok && found && qualificationLabel.MatchString(namespace) && caWriter && certWriter &&
		c.TLSSecretWriter.Username == "system:serviceaccount:prt-cert-manager:cert-manager" &&
		c.CASecretWriter.UID != c.TLSSecretWriter.UID && c.CASecretWriter.Username != c.TLSSecretWriter.Username
}

func (c CNPGQualificationServerCA) accountEnrollment(ns dbordereffect.NamespaceTarget) dbordereffect.CNPGAccountCAEnrollment {
	return dbordereffect.CNPGAccountCAEnrollment{AccountID: ns.Scope.Address.AccountID, RootDERSHA256: c.RootDERSHA256,
		CASecret: dbordereffect.CNPGMaterialItem{Name: c.SecretName, UID: c.SecretUID}, CASecretWriter: c.CASecretWriter, TLSSecretWriter: c.TLSSecretWriter}
}

type CNPGServerCertificateQuery struct {
	Order          dborderowner.EffectOrder       `json:"order"`
	Namespace      dbordereffect.NamespaceTarget  `json:"namespace"`
	Secret         dbordereffect.CNPGMaterialItem `json:"secret"`
	CertificateUID string                         `json:"certificateUid"`
	Revision       int64                          `json:"revision"`
}

// ReadCNPGServerCertificate reads only metadata from the per-order TLS
// Secret. Run the reader inside the protected authority, since Kubernetes
// grants the full Secret to a credential authorized for PartialObjectMetadata.
type ReadCNPGServerCertificate func(context.Context, CNPGServerCertificateQuery) (dbordereffect.CNPGMaterialRevision, error)

type CNPGServerCertificate struct {
	Secret               dbordereffect.CNPGMaterialRevision
	Certificate, Request dbordereffect.CNPGMaterialRevision
	LeafChain            []byte
	LeafDERSHA256        string
	NotAfter             time.Time
}

type cnpgServerIssuerRef struct {
	Name, Kind, Group string
}

type cnpgServerCertificateSpec struct {
	SecretName     string
	DNSNames       []string
	IssuerRef      cnpgServerIssuerRef
	Usages         []string
	IsCA           bool
	IPAddresses    []string
	URIs           []string
	EmailAddresses []string
}

type cnpgServerCertificateStatus struct {
	Revision   int64
	NotAfter   time.Time
	Conditions []struct {
		Type, Status, Reason string
		ObservedGeneration   int64
	}
}

type cnpgServerCertificateRequestSpec struct {
	Request   []byte
	Username  string
	UID       string
	IsCA      bool
	IssuerRef cnpgServerIssuerRef
	Usages    []string
}

var cnpgServerCertUsages = []string{"digital signature", "server auth"}

func cnpgServerExpectedDNS(value string) []string { return []string{value} }

func cnpgServerSameValues(values, expected []string) bool {
	return len(values) == len(expected) && slices.Equal(slices.Sorted(slices.Values(values)), slices.Sorted(slices.Values(expected)))
}

func cnpgServerIssuerReady(observed qualificationObservation) bool {
	var state cnpgServerCertificateStatus
	return json.Unmarshal(observed.Status, &state) == nil && state.ready(observed.Metadata.Generation, false)
}

func (s cnpgServerCertificateStatus) ready(generation int64, request bool) bool {
	var ready, approved bool
	for _, condition := range s.Conditions {
		switch condition.Type {
		case "Denied":
			return false
		case "Approved":
			if approved || !request || condition.Status != "True" {
				return false
			}
			approved = true
		case "Ready":
			if ready || condition.Status != "True" ||
				condition.ObservedGeneration != 0 && condition.ObservedGeneration != generation ||
				request && condition.Reason != "Issued" {
				return false
			}
			ready = true
		}
	}
	return ready && (!request || approved)
}

func cnpgServerPublicCA(observed qualificationObservation, pin string) (*x509.Certificate, error) {
	var data map[string][]byte
	var immutable bool
	if !jsonFieldsEqual(observed.Material, "type", "Opaque") || json.Unmarshal(observed.Material["data"], &data) != nil ||
		json.Unmarshal(observed.Material["immutable"], &immutable) != nil || !immutable || len(data) != 1 || len(observed.Metadata.OwnerReferences) != 0 {
		return nil, dborderowner.ErrDenied
	}
	block, rest := pem.Decode(data["ca.crt"])
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, dborderowner.ErrDenied
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) ||
		fmt.Sprintf("sha256:%x", sha256.Sum256(ca.Raw)) != pin {
		return nil, dborderowner.ErrDenied
	}
	return ca, nil
}

// ReadServerCertificate verifies cert-manager's public Certificate and
// current CertificateRequest, the CA chain and the independent TLS Secret
// metadata. It never fetches the private key.
func (r *CNPGQualificationProfileReader) ReadServerCertificate(ctx context.Context, profile dbordereffect.CNPGOrderPlanProfile,
	order dborderowner.EffectOrder,
) (CNPGServerCertificate, error) {
	var empty CNPGServerCertificate
	if r == nil || r.config.ServerCA == nil || r.config.ReadServerCert == nil || profile.Namespace != r.config.Namespace ||
		profile.AccountCA != r.config.ServerCA.accountEnrollment(profile.Namespace) || ctx == nil {
		return empty, dborderowner.ErrUnavailable
	}
	trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	config := *r.config.ServerCA
	ns := profile.Namespace.Namespace
	caResource := qualificationResource{"v1", "Secret", "secrets", ns, config.SecretName, config.SecretUID}
	caObserved, err := r.read(ctx, token, caResource)
	if err != nil {
		return empty, err
	}
	ca, err := cnpgServerPublicCA(caObserved, config.RootDERSHA256)
	if err != nil {
		return empty, err
	}
	certificateResource := qualificationResource{cnpgServerCertificateVersion, "Certificate", "certificates", ns, trust.TLSSecret.Name, ""}
	certificate, err := r.read(ctx, token, certificateResource)
	if err != nil {
		return empty, err
	}
	var spec cnpgServerCertificateSpec
	var status cnpgServerCertificateStatus
	ref := cnpgServerIssuerRef{Name: config.IssuerName, Kind: "Issuer", Group: "cert-manager.io"}
	san := cnpgServerExpectedDNS(trust.ServerDNS)
	if json.Unmarshal(certificate.Material["spec"], &spec) != nil || json.Unmarshal(certificate.Status, &status) != nil ||
		spec.IssuerRef != ref || spec.SecretName != trust.TLSSecret.Name || spec.IsCA ||
		len(spec.IPAddresses) != 0 || len(spec.URIs) != 0 || len(spec.EmailAddresses) != 0 ||
		!cnpgServerSameValues(spec.DNSNames, san) || !cnpgServerSameValues(spec.Usages, cnpgServerCertUsages) ||
		status.Revision <= 0 || !status.ready(certificate.Metadata.Generation, false) {
		return empty, dborderowner.ErrDenied
	}
	revision := strconv.FormatInt(status.Revision, 10)
	requestResource := qualificationResource{cnpgServerCertificateVersion, "CertificateRequest", "certificaterequests", ns, trust.TLSSecret.Name + "-" + revision, ""}
	request, err := r.read(ctx, token, requestResource)
	if err != nil {
		return empty, err
	}
	leaf, chain, err := cnpgServerIssuedLeaf(request, certificate.Metadata, revision, ref, config.TLSSecretWriter, ca, san)
	if err != nil || !leaf.NotAfter.Equal(status.NotAfter) {
		return empty, dborderowner.ErrDenied
	}
	query := CNPGServerCertificateQuery{Order: order, Namespace: profile.Namespace, Secret: trust.TLSSecret,
		CertificateUID: certificate.Metadata.UID, Revision: status.Revision}
	metadata, err := r.config.ReadServerCert(ctx, query)
	if err != nil || ctx.Err() != nil || metadata.Item.Name != trust.TLSSecret.Name || !jwsv1.ValidJTI(metadata.Item.UID) ||
		metadata.Item.UID == caObserved.Metadata.UID || metadata.Item.UID == certificate.Metadata.UID || metadata.Item.UID == request.Metadata.UID ||
		metadata.Item.UID == profile.Namespace.NamespaceUID || !jwsv1.ValidID(metadata.ResourceVersion) || metadata.ResourceVersion == "0" {
		return empty, dborderowner.ErrDenied
	}
	current, err := r.read(ctx, token, certificateResource)
	if err != nil || current.Metadata.UID != certificate.Metadata.UID || current.Metadata.ResourceVersion != certificate.Metadata.ResourceVersion ||
		ctx.Err() != nil || !time.Now().Before(leaf.NotAfter) {
		return empty, dborderowner.ErrUnavailable
	}
	return CNPGServerCertificate{
		Secret: metadata, Certificate: cnpgServerResourceRevision(certificate), Request: cnpgServerResourceRevision(request),
		LeafChain: chain, LeafDERSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(leaf.Raw)), NotAfter: leaf.NotAfter,
	}, nil
}

func cnpgServerResourceRevision(observed qualificationObservation) dbordereffect.CNPGMaterialRevision {
	return dbordereffect.CNPGMaterialRevision{Item: dbordereffect.CNPGMaterialItem{Name: observed.Metadata.Name, UID: observed.Metadata.UID},
		ResourceVersion: observed.Metadata.ResourceVersion}
}

func cnpgServerIssuedLeaf(request qualificationObservation, certificate qualificationMetadata, revision string, issuer cnpgServerIssuerRef,
	writer dbordereffect.WriterIdentity, ca *x509.Certificate, dns []string,
) (*x509.Certificate, []byte, error) {
	var spec cnpgServerCertificateRequestSpec
	var status struct {
		Certificate []byte
		cnpgServerCertificateStatus
	}
	var owner struct {
		APIVersion, Kind, Name, UID string
	}
	meta := request.Metadata
	if len(meta.OwnerReferences) != 1 || json.Unmarshal(meta.OwnerReferences[0], &owner) != nil ||
		owner.APIVersion != cnpgServerCertificateVersion || owner.Kind != "Certificate" || owner.Name != certificate.Name || owner.UID != certificate.UID ||
		meta.UID == certificate.UID || meta.Annotations["cert-manager.io/certificate-name"] != certificate.Name ||
		meta.Annotations["cert-manager.io/certificate-revision"] != revision ||
		json.Unmarshal(request.Material["spec"], &spec) != nil || spec.IsCA || spec.IssuerRef != issuer ||
		spec.Username != writer.Username || spec.UID != writer.UID || !cnpgServerSameValues(spec.Usages, cnpgServerCertUsages) ||
		json.Unmarshal(request.Status, &status) != nil || !status.ready(meta.Generation, true) {
		return nil, nil, dborderowner.ErrDenied
	}
	csrBlock, tail := pem.Decode(spec.Request)
	if csrBlock == nil || csrBlock.Type != "CERTIFICATE REQUEST" || len(csrBlock.Headers) != 0 || len(strings.TrimSpace(string(tail))) != 0 {
		return nil, nil, dborderowner.ErrDenied
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil || csr.CheckSignature() != nil || !cnpgServerSameValues(csr.DNSNames, dns) ||
		len(csr.EmailAddresses)+len(csr.URIs)+len(csr.IPAddresses) != 0 {
		return nil, nil, dborderowner.ErrDenied
	}
	chain := strings.TrimSpace(string(status.Certificate))
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	var leaf *x509.Certificate
	for len(chain) != 0 {
		block, rest := pem.Decode([]byte(chain))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !strings.HasPrefix(chain, "-----BEGIN CERTIFICATE-----") {
			return nil, nil, dborderowner.ErrDenied
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, dborderowner.ErrDenied
		}
		if leaf == nil {
			leaf = cert
		} else if !cert.Equal(ca) {
			if !cert.IsCA {
				return nil, nil, dborderowner.ErrDenied
			}
			intermediates.AddCert(cert)
		}
		chain = strings.TrimSpace(string(rest))
	}
	if leaf == nil || leaf.IsCA || !cnpgServerSameValues(leaf.DNSNames, dns) ||
		len(leaf.EmailAddresses)+len(leaf.URIs)+len(leaf.IPAddresses) != 0 ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(leaf.UnknownExtKeyUsage) != 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		return nil, nil, dborderowner.ErrDenied
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(csr.PublicKey) {
		return nil, nil, dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: dns[0], Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, nil, dborderowner.ErrDenied
	}
	return leaf, status.Certificate, nil
}

// ReadServerSecretMetadata runs inside the protected installation authority.
// Only this authority holds credentials that would also permit a full Secret
// GET. Recompute the order's exact Secret name before sending the request.
func (r *CNPGQualificationProfileReader) ReadServerSecretMetadata(ctx context.Context, query CNPGServerCertificateQuery,
	credentials func(context.Context) (string, error),
) (dbordereffect.CNPGMaterialRevision, error) {
	var empty dbordereffect.CNPGMaterialRevision
	if r == nil || r.config.ServerCA == nil || query.Namespace != r.config.Namespace || !jwsv1.ValidJTI(query.CertificateUID) ||
		query.Revision <= 0 || credentials == nil {
		return empty, dborderowner.ErrDenied
	}
	profile := dbordereffect.CNPGOrderPlanProfile{Namespace: r.config.Namespace, AccountCA: r.config.ServerCA.accountEnrollment(r.config.Namespace)}
	trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, query.Order)
	if err != nil || query.Secret.Name != trust.TLSSecret.Name {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	const accept = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
	resource := qualificationResource{"v1", "Secret", "secrets", query.Namespace.Namespace, query.Secret.Name, query.Secret.UID}
	observed, err := r.readAs(ctx, token, resource, accept, "meta.k8s.io/v1", "PartialObjectMetadata")
	if err != nil {
		return empty, err
	}
	meta := observed.Metadata
	if len(observed.Material) != 0 || len(observed.Status) != 0 || meta.ResourceVersion == "0" ||
		meta.Annotations["cert-manager.io/certificate-name"] != query.Secret.Name ||
		meta.Annotations["cert-manager.io/issuer-name"] != r.config.ServerCA.IssuerName ||
		meta.Annotations["cert-manager.io/issuer-kind"] != "Issuer" ||
		meta.Annotations["cert-manager.io/issuer-group"] != "cert-manager.io" || len(meta.OwnerReferences) > 1 {
		return empty, dborderowner.ErrDenied
	}
	if len(meta.OwnerReferences) == 1 {
		var owner struct{ APIVersion, Kind, Name, UID string }
		if json.Unmarshal(meta.OwnerReferences[0], &owner) != nil || owner.APIVersion != cnpgServerCertificateVersion ||
			owner.Kind != "Certificate" || owner.Name != query.Secret.Name || owner.UID != query.CertificateUID {
			return empty, dborderowner.ErrDenied
		}
	}
	return cnpgServerResourceRevision(observed), nil
}
