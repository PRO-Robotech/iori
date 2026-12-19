// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

type baoDatabaseDataCertificateRequest struct {
	APIVersion string                             `json:"apiVersion"`
	Kind       string                             `json:"kind"`
	Metadata   BaoDatabaseDataCertificateMetadata `json:"metadata"`
	Spec       struct {
		IssuerRef BaoDatabaseDataCertificateIssuer `json:"issuerRef"`
		Username  string                           `json:"username"`
		UID       string                           `json:"uid"`
		Duration  string                           `json:"duration"`
		Usages    []string                         `json:"usages"`
		Request   []byte                           `json:"request"`
		IsCA      bool                             `json:"isCA"`
	} `json:"spec"`
	Status struct {
		Certificate []byte                                `json:"certificate"`
		CA          []byte                                `json:"ca"`
		Conditions  []BaoDatabaseDataCertificateCondition `json:"conditions"`
	} `json:"status"`
}

// VerifyBaoDatabaseDataCertificateIssuance supplies only public leaf material
// for OpenBao enrollment. Obtain certificate and requestRaw by exact-name GET
// of the Certificate and the CertificateRequest named by its current status
// revision (<certificate>-<revision>).
// requesterUID is the confirmed UID of prt-cert-manager/cert-manager.
func VerifyBaoDatabaseDataCertificateIssuance(p dborderowner.Publication, certificate BaoDatabaseDataCertificate, requestRaw []byte,
	requesterUID string, anchors map[string]string,
) (DatabaseDataEnrollmentDesired, error) {
	var none DatabaseDataEnrollmentDesired
	now := time.Now()
	status, owner := certificate.Status, certificate.Metadata
	if ValidateBaoDatabaseDataCertificate(p, certificate) != nil || !jwsv1.ValidJTI(owner.UID) || owner.ResourceVersion == "" ||
		owner.Generation != 1 || status == nil || status.Revision <= 0 || !status.NotBefore.Before(status.NotAfter) ||
		now.Before(status.NotBefore) || !now.Before(status.NotAfter) || !jwsv1.ValidJTI(requesterUID) ||
		len(requestRaw) > maxJSON || !databaseDataCertificateReady(certificate) {
		return none, errDatabaseDataCertificate
	}
	var request baoDatabaseDataCertificateRequest
	if _, err := nativecreate.DecodeObject(requestRaw); err != nil || json.Unmarshal(requestRaw, &request) != nil ||
		!databaseDataCertificateRequestMatches(certificate, request, requesterUID) {
		return none, errDatabaseDataCertificate
	}
	root, issuer := databaseDataCertificateAuthorities(anchors)
	if root == nil || !pinnedDatabaseDataCertificateCAs(request.Status.CA, root, issuer) {
		return none, errDatabaseDataCertificate
	}
	leaf := verifiedDatabaseDataCertificateLeaf(request.Status.Certificate, certificate.Spec.CommonName, root, issuer, now)
	if leaf == nil || !leaf.NotBefore.Equal(status.NotBefore) || !leaf.NotAfter.Equal(status.NotAfter) {
		return none, errDatabaseDataCertificate
	}
	csrDER, csrTail := decodeDatabaseDataCertificatePEM(request.Spec.Request, "CERTIFICATE REQUEST")
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || len(csrTail) != 0 || csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubject, leaf.RawSubject) ||
		!bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return none, errDatabaseDataCertificate
	}
	return DatabaseDataEnrollmentDesired{Publication: p,
		CertificatePEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		CertificateSPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo),
	}, nil
}

func databaseDataCertificateReady(certificate BaoDatabaseDataCertificate) bool {
	var ready bool
	for _, condition := range certificate.Status.Conditions {
		switch condition.Type {
		case "Issuing":
			if condition.Status != "False" {
				return false
			}
		case "Ready":
			if ready || condition.Status != "True" || condition.ObservedGeneration != certificate.Metadata.Generation {
				return false
			}
			ready = true
		}
	}
	return ready
}

func databaseDataCertificateRequestIdentity(certificate BaoDatabaseDataCertificate) (name, revision string) {
	if certificate.Status == nil || certificate.Status.Revision <= 0 {
		return "", ""
	}
	revision = strconv.FormatInt(certificate.Status.Revision, 10)
	return certificate.Metadata.Name + "-" + revision, revision
}

func databaseDataCertificateRequestOwner(certificate BaoDatabaseDataCertificate, request baoDatabaseDataCertificateRequest, requesterUID string) bool {
	name, revision := databaseDataCertificateRequestIdentity(certificate)
	spec, meta := request.Spec, request.Metadata
	owner := baoDatabaseDataCertificateOwnerReference{APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
		Name: certificate.Metadata.Name, UID: certificate.Metadata.UID}
	return name != "" && request.APIVersion == databaseDataCertificateVersion && request.Kind == "CertificateRequest" &&
		meta.Namespace == databaseDataCertificateNamespace && meta.Name == name && jwsv1.ValidJTI(meta.UID) &&
		meta.UID != owner.UID && meta.ResourceVersion != "" && meta.DeletionTimestamp == nil &&
		slices.Equal(meta.OwnerReferences, []baoDatabaseDataCertificateOwnerReference{owner}) &&
		meta.Annotations["cert-manager.io/certificate-name"] == owner.Name && meta.Annotations["cert-manager.io/certificate-revision"] == revision &&
		spec.IssuerRef == certificate.Spec.IssuerRef && spec.Username == "system:serviceaccount:"+databaseCertificateRequesterNamespace+":"+databaseCertificateRequesterAccount &&
		spec.UID == requesterUID && !spec.IsCA && spec.Duration == certificate.Spec.Duration && slices.Equal(spec.Usages, certificate.Spec.Usages)
}

func databaseDataCertificateRequestMatches(certificate BaoDatabaseDataCertificate, request baoDatabaseDataCertificateRequest, requesterUID string) bool {
	if !databaseDataCertificateRequestOwner(certificate, request, requesterUID) {
		return false
	}
	var approved, ready bool
	for _, condition := range request.Status.Conditions {
		switch condition.Type {
		case "Denied":
			return false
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
		}
	}
	return approved && ready
}
