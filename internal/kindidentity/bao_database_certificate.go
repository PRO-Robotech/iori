// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	databaseDataCertificateNamespace = "prt-iori"
	databaseDataCertificateVersion   = "cert-manager.io/v1"
	databaseDataCertificateGroup     = "cert-manager.io"
	databaseDataCertificateDuration  = "24h0m0s"
	databaseDataCertEnrollmentPin    = "iori.pro-robotech.io/database-data-enrollment-sha256"
	databaseDataCertPublicationPin   = "iori.pro-robotech.io/database-data-publication"
)

var errDatabaseDataCertificate = errors.New("invalid or unavailable OpenBao database data certificate")

// BaoDatabaseDataCertificate is the public cert-manager object used by the
// platform controller after it confirms the immutable publication in the WAL.
type BaoDatabaseDataCertificate struct {
	APIVersion string                             `json:"apiVersion"`
	Kind       string                             `json:"kind"`
	Metadata   BaoDatabaseDataCertificateMetadata `json:"metadata"`
	Spec       BaoDatabaseDataCertificateSpec     `json:"spec"`
	Status     *BaoDatabaseDataCertificateStatus  `json:"status,omitempty"`
}

type BaoDatabaseDataCertificateMetadata struct {
	Name              string                                     `json:"name"`
	Namespace         string                                     `json:"namespace"`
	UID               string                                     `json:"uid,omitempty"`
	ResourceVersion   string                                     `json:"resourceVersion,omitempty"`
	Generation        int64                                      `json:"generation,omitempty"`
	DeletionTimestamp *time.Time                                 `json:"deletionTimestamp,omitempty"`
	Annotations       map[string]string                          `json:"annotations,omitempty"`
	OwnerReferences   []baoDatabaseDataCertificateOwnerReference `json:"ownerReferences,omitempty"`
}

type BaoDatabaseDataCertificateSpec struct {
	SecretName            string                                   `json:"secretName"`
	CommonName            string                                   `json:"commonName"`
	IssuerRef             BaoDatabaseDataCertificateIssuer         `json:"issuerRef"`
	PrivateKey            BaoDatabaseDataCertificatePrivateKey     `json:"privateKey"`
	SecretTemplate        BaoDatabaseDataCertificateSecretTemplate `json:"secretTemplate"`
	Usages                []string                                 `json:"usages"`
	Duration              string                                   `json:"duration"`
	RenewBefore           string                                   `json:"renewBefore"`
	RevisionHistoryLimit  int                                      `json:"revisionHistoryLimit"`
	IsCA                  bool                                     `json:"isCA,omitempty"`
	EncodeUsagesInRequest bool                                     `json:"encodeUsagesInRequest"`
}

type BaoDatabaseDataCertificateIssuer struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Group string `json:"group"`
}

type BaoDatabaseDataCertificatePrivateKey struct {
	Algorithm      string `json:"algorithm"`
	Size           int    `json:"size"`
	Encoding       string `json:"encoding"`
	RotationPolicy string `json:"rotationPolicy"`
}

type BaoDatabaseDataCertificateSecretTemplate struct {
	Annotations map[string]string `json:"annotations"`
}

type BaoDatabaseDataCertificateStatus struct {
	Revision   int64                                 `json:"revision"`
	NotBefore  time.Time                             `json:"notBefore"`
	NotAfter   time.Time                             `json:"notAfter"`
	Conditions []BaoDatabaseDataCertificateCondition `json:"conditions"`
}

type BaoDatabaseDataCertificateCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	ObservedGeneration int64  `json:"observedGeneration"`
}

type baoDatabaseDataCertificateOwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

func (s *BaoDatabaseDataCertificateSpec) UnmarshalJSON(raw []byte) error {
	if _, err := nativecreate.DecodeObject(raw); err != nil {
		return errDatabaseDataCertificate
	}
	type plainSpec BaoDatabaseDataCertificateSpec
	exact := plainSpec{EncodeUsagesInRequest: true}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&exact) != nil {
		return errDatabaseDataCertificate
	}
	*s = BaoDatabaseDataCertificateSpec(exact)
	return nil
}

type databaseDataCertificateProfile struct {
	name, role, issuer, enrollmentPin string
}

func newDatabaseDataCertificateProfile(sourceID string, enrollment databaseidentity.OpenBaoEnrollment) (databaseDataCertificateProfile, error) {
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(enrollment.Generation, sourceID)
	if err != nil || !enrollment.Valid() {
		return databaseDataCertificateProfile{}, errDatabaseDataCertificate
	}
	// The role already binds the source and generation with a full SHA-256
	// digest. Use 160 bits in the Kubernetes name to leave room for suffixes.
	name := "tls-iori-database-" + strings.TrimPrefix(role, "db-data-")[:32] + "-client"
	pin := sha256.Sum256([]byte(strings.Join([]string{"iori/database/openbao/certificate-enrollment/v1",
		role, enrollment.NamespaceID, enrollment.MountAccessor}, "\x00")))
	return databaseDataCertificateProfile{name: name, role: role, issuer: "bao-" + role, enrollmentPin: hex.EncodeToString(pin[:])}, nil
}

// BaoDatabaseDataCertificateName derives the exact Secret name for an
// enrolled order. An RBAC Role in prt-iori must grant only get on secrets,
// with this literal name in resourceNames, to prt-iori/iori-proxy.
func BaoDatabaseDataCertificateName(entry dborderowner.OpenBaoDatabaseDataIssuerEnrollment) (string, error) {
	profile, err := newDatabaseDataCertificateProfile(entry.SourceID, entry.Enrollment)
	return profile.name, err
}

// BuildBaoDatabaseDataCertificate prepares one Certificate for an already
// WAL-confirmed publication. The platform controller only manages this public
// object and reads the public issuance; cert-manager generates the private
// key and writes the named Secret. Renewal retains the name and changes the
// pinned leaf even with the same key.
func BuildBaoDatabaseDataCertificate(p dborderowner.Publication) (BaoDatabaseDataCertificate, error) {
	s, r := p.Key.Scope, p.Binding.Reference
	a := s.Address
	source := databaseidentity.SourceID(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, p.Key.RequestID)
	namespace := databaseidentity.OpenBaoNamespace(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	prefix, exactPath := strings.CutSuffix(r.Path, "/"+source)
	profile, err := newDatabaseDataCertificateProfile(p.Binding.SourceID, p.Enrollment)
	if err != nil || source != p.Binding.SourceID || p.Vault.Namespace != namespace || p.Vault.KVMount != databaseBindingMount ||
		p.Vault.AuthMode != vaultkv.AuthProtectedOAuth || p.Vault.Validate() != nil ||
		!exactPath || !strings.HasPrefix(prefix, databaseBindingMount+"/data/") || len(prefix) <= len(databaseBindingMount+"/data/") ||
		!r.Valid() || p.Binding.LogicalVersion != "initial" || r.Version != "1" || p.SourceRevision != "1" ||
		!workloaddelivery.ValidMaterialDigest(p.SourceDigest) || !workloaddelivery.ValidMaterialDigest(p.EvidenceDigest) ||
		!jwsv1.ValidJTI(p.AttemptID) || !validDatabaseDataResources(p.Resources) || p.PublishedAt.IsZero() || p.PublishedAt.After(time.Now()) {
		return BaoDatabaseDataCertificate{}, errDatabaseDataCertificate
	}
	return BaoDatabaseDataCertificate{
		APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
		Metadata: BaoDatabaseDataCertificateMetadata{
			Name: profile.name, Namespace: databaseDataCertificateNamespace,
			Annotations: map[string]string{databaseDataCertPublicationPin: p.SourceDigest, databaseDataCertEnrollmentPin: profile.enrollmentPin},
		},
		Spec: BaoDatabaseDataCertificateSpec{
			SecretName: profile.name, CommonName: profile.role,
			IssuerRef:      BaoDatabaseDataCertificateIssuer{Name: profile.issuer, Group: databaseDataCertificateGroup, Kind: "Issuer"},
			PrivateKey:     BaoDatabaseDataCertificatePrivateKey{Algorithm: "ECDSA", Size: 256, Encoding: "PKCS8", RotationPolicy: "Never"},
			SecretTemplate: BaoDatabaseDataCertificateSecretTemplate{Annotations: map[string]string{databaseDataCertEnrollmentPin: profile.enrollmentPin}},
			Usages:         []string{"digital signature", "client auth"}, Duration: databaseDataCertificateDuration, RenewBefore: "8h0m0s",
			RevisionHistoryLimit: 1, EncodeUsagesInRequest: true,
		},
	}, nil
}

// ValidateBaoDatabaseDataCertificate checks the public object's exact
// certificate profile and publication binding before the controller uses it.
func ValidateBaoDatabaseDataCertificate(p dborderowner.Publication, found BaoDatabaseDataCertificate) error {
	want, err := BuildBaoDatabaseDataCertificate(p)
	if err != nil || found.APIVersion != want.APIVersion || found.Kind != want.Kind ||
		found.Metadata.Name != want.Metadata.Name || found.Metadata.Namespace != want.Metadata.Namespace ||
		found.Metadata.DeletionTimestamp != nil || len(found.Metadata.OwnerReferences) != 0 ||
		!maps.Equal(found.Metadata.Annotations, want.Metadata.Annotations) || !reflect.DeepEqual(found.Spec, want.Spec) {
		return errDatabaseDataCertificate
	}
	return nil
}
