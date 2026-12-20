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
	"strconv"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type certificatePublicationMetadata struct {
	configMetadata
	Generation int64 `json:"generation"`
}

type certificatePublicationIssuer struct {
	Name, Kind, Group string
}

type certificatePublicationCondition struct {
	Type, Status, Reason string
	ObservedGeneration   int64
}

type certificatePublicationObject struct {
	APIVersion, Kind string
	Metadata         certificatePublicationMetadata
	Spec, Status     json.RawMessage
}

func (o certificatePublicationObject) stamp() certificatePublicationStamp {
	return certificatePublicationStamp{o.Metadata.UID, o.Metadata.ResourceVersion}
}

type certificatePublicationResource struct {
	path, kind, name, namespace string
}

type certificatePublicationProof struct {
	cert, request           certificatePublicationResource
	certStamp, requestStamp certificatePublicationStamp
}

func (p certificatePublicationProof) confirm(ctx context.Context, api *kubernetesAPI) error {
	for _, check := range []struct {
		resource certificatePublicationResource
		stamp    certificatePublicationStamp
	}{{p.cert, p.certStamp}, {p.request, p.requestStamp}} {
		current, err := api.readPublicationCertificateObject(ctx, check.resource)
		if err != nil || current.stamp() != check.stamp {
			return errors.New("certificate issuance changed before sealing the public record")
		}
	}
	return ctx.Err()
}

func (api *kubernetesAPI) verifiedCertificateRequestChain(ctx context.Context, group certificatePublicationGroup,
	target certificatePublicationTarget, role kindPKIRole, issuerUID string, now time.Time,
) ([]byte, certificatePublicationProof, error) {
	var empty certificatePublicationProof
	prefix := "/apis/" + certificatePublicationAPIVersion + "/namespaces/" + group.namespace
	cert := certificatePublicationResource{prefix + "/certificates/" + target.Name, "Certificate", target.Name, group.namespace}
	issued, err := api.readPublicationCertificateObject(ctx, cert)
	if err != nil {
		return nil, empty, err
	}
	metadata := issued.Metadata
	issuer := certificatePublicationIssuer{Name: "bao-" + role.name, Kind: "Issuer", Group: "cert-manager.io"}
	var spec struct {
		SecretName string
		IssuerRef  certificatePublicationIssuer
		IsCA       bool
	}
	if len(metadata.OwnerReferences) != 0 || metadata.Generation <= 0 || metadata.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		metadata.Annotations[releaseOwner] != group.release || metadata.Annotations["meta.helm.sh/release-namespace"] != group.namespace ||
		json.Unmarshal(issued.Spec, &spec) != nil || spec.SecretName != target.Secret || spec.IssuerRef != issuer || spec.IsCA {
		return nil, empty, errors.New("unexpected Certificate ownership or issuer")
	}
	var status struct {
		Revision   int64
		NotAfter   time.Time
		Conditions []certificatePublicationCondition
	}
	if len(issued.Status) == 0 {
		return nil, empty, errCertificatePublicationPending
	}
	if json.Unmarshal(issued.Status, &status) != nil {
		return nil, empty, errors.New("invalid Certificate status")
	}
	if status.Revision <= 0 || !status.NotAfter.After(now) || !readyPublicationCertificate(status.Conditions, metadata.Generation) {
		return nil, empty, errCertificatePublicationPending
	}
	revision := strconv.FormatInt(status.Revision, 10)
	name := target.Name + "-" + revision
	request := certificatePublicationResource{prefix + "/certificaterequests/" + name, "CertificateRequest", name, group.namespace}
	child, err := api.readPublicationCertificateObject(ctx, request)
	if err != nil {
		return nil, empty, err
	}
	chain, err := verifyPublicationCertificateRequest(child, metadata, revision, issuer, issuerUID, status.NotAfter, role)
	if err != nil {
		return nil, empty, err
	}
	proof := certificatePublicationProof{cert: cert, request: request, certStamp: issued.stamp(), requestStamp: child.stamp()}
	return chain, proof, nil
}

func (api *kubernetesAPI) readPublicationCertificateObject(ctx context.Context, r certificatePublicationResource) (certificatePublicationObject, error) {
	var empty certificatePublicationObject
	var raw json.RawMessage
	err := api.get(ctx, r.path, &raw)
	if errors.Is(err, errKubernetesNotFound) {
		return empty, errCertificatePublicationPending
	}
	if err != nil {
		return empty, err
	}
	canonical, err := jcs.Transform(raw)
	var out certificatePublicationObject
	if err != nil || json.Unmarshal(canonical, &out) != nil {
		return empty, errors.New("invalid certificate API response")
	}
	m := out.Metadata
	if out.APIVersion != certificatePublicationAPIVersion || out.Kind != r.kind || m.Name != r.name || m.Namespace != r.namespace ||
		!jwsv1.ValidJTI(m.UID) || !jwsv1.ValidID(m.ResourceVersion) || m.ResourceVersion == "0" || m.DeletionTimestamp != nil {
		return empty, errors.New("unexpected certificate API identity")
	}
	return out, nil
}

func readyPublicationCertificate(conditions []certificatePublicationCondition, generation int64) bool {
	var ready bool
	for _, c := range conditions {
		switch c.Type {
		case "Ready":
			if ready || c.Status != "True" || c.ObservedGeneration != generation {
				return false
			}
			ready = true
		case "Issuing":
			if c.Status != "False" {
				return false
			}
		}
	}
	return ready
}

func verifyPublicationCertificateRequest(request certificatePublicationObject, parent certificatePublicationMetadata,
	revision string, issuer certificatePublicationIssuer, writerUID string, notAfter time.Time, role kindPKIRole,
) ([]byte, error) {
	var owner struct {
		APIVersion, Kind, Name, UID string
		Controller                  bool
	}
	meta := request.Metadata
	if len(meta.OwnerReferences) != 1 || json.Unmarshal(meta.OwnerReferences[0], &owner) != nil ||
		owner.APIVersion != certificatePublicationAPIVersion || owner.Kind != "Certificate" || !owner.Controller ||
		owner.Name != parent.Name || owner.UID != parent.UID || meta.UID == parent.UID ||
		meta.Annotations["cert-manager.io/certificate-name"] != parent.Name ||
		meta.Annotations["cert-manager.io/certificate-revision"] != revision {
		return nil, errors.New("the CertificateRequest does not belong to the enrolled Certificate revision")
	}
	var spec struct {
		Request       []byte
		IssuerRef     certificatePublicationIssuer
		UID, Username string
		IsCA          bool
	}
	if json.Unmarshal(request.Spec, &spec) != nil || spec.IssuerRef != issuer || spec.IsCA ||
		spec.Username != "system:serviceaccount:"+certificatePublicationWriterNamespace+":"+certificatePublicationWriter || spec.UID != writerUID {
		return nil, errors.New("the CertificateRequest has a different issuer or authenticated creator")
	}
	var status struct {
		Certificate []byte
		Conditions  []certificatePublicationCondition
	}
	if json.Unmarshal(request.Status, &status) != nil || !issuedPublicationRequest(status.Conditions) {
		return nil, errors.New("the CertificateRequest is not approved and issued")
	}
	csr, err := x509.ParseCertificateRequest(decodeKindPKIPEM(string(spec.Request), "CERTIFICATE REQUEST"))
	if err != nil || csr.CheckSignature() != nil || !kindPKISubject(csr.RawSubject, role.commonName) ||
		!exactKindSANs(&x509.Certificate{DNSNames: csr.DNSNames, EmailAddresses: csr.EmailAddresses,
			URIs: csr.URIs, IPAddresses: csr.IPAddresses, Extensions: csr.Extensions}, role) {
		return nil, errors.New("the signed CSR has a different certificate identity")
	}
	block, _ := pem.Decode(status.Certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		return nil, errors.New("missing attested leaf certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !leaf.NotAfter.Equal(notAfter) || !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("the attested certificate differs from the CSR or Certificate status")
	}
	return status.Certificate, nil
}

func issuedPublicationRequest(conditions []certificatePublicationCondition) bool {
	var approved, ready bool
	for _, condition := range conditions {
		switch condition.Type {
		case "Approved":
			if approved || condition.Status != "True" {
				return false
			}
			approved = true
		case "Ready":
			if ready || condition.Status != "True" || condition.Reason != "Issued" {
				return false
			}
			ready = true
		case "Denied", "InvalidRequest":
			return false
		}
	}
	return approved && ready
}
