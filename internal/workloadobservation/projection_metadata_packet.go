// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	ProjectionMetadataLifecycleVersion = 1
	MaxProjectionMetadataRequestBytes  = 16 << 10
)

// ProjectionMetadataQuery selects the exact metadata of one Deployment
// projection. The account names the Namespace and the application names the
// ServiceAccount in the installed delivery scope.
type ProjectionMetadataQuery struct {
	Scope                  workloaddelivery.Scope  `json:"scope"`
	Vault                  ProjectionMetadataVault `json:"vault"`
	FenceTargetID          string                  `json:"fenceTargetId"`
	ProtectedTargetsDigest string                  `json:"protectedTargetsDigest"`
	FenceInventoryDigest   string                  `json:"fenceInventoryDigest"`
	MaterialDigest         string                  `json:"materialDigest"`
	ACLDigest              string                  `json:"aclDigest"`
	VaultAudience          string                  `json:"vaultAudience"`
	ServiceAccountID       string                  `json:"serviceAccountId"`
	ClientID               string                  `json:"clientId"`
}

type ProjectionMetadataVault struct {
	Origin    string           `json:"origin"`
	JWTMount  string           `json:"jwtMount"`
	KVMount   string           `json:"kvMount"`
	Namespace string           `json:"namespace"`
	AuthMode  vaultkv.AuthMode `json:"authMode"`
}

// TargetScope validates the query and extracts the expected placement to
// compare with the independently authorized GetTarget.
func (q ProjectionMetadataQuery) TargetScope() (statusevidence.Scope, bool) {
	scope, vault := q.Scope, vaultkv.Endpoint(q.Vault)
	if !scope.Valid() || scope.VaultNamespace != vault.Namespace || vault.AuthMode != vaultkv.AuthProtectedOAuth || vault.Validate() != nil ||
		!jwsv1.ValidID(q.FenceTargetID) || !workloaddelivery.ValidMaterialDigest(q.ProtectedTargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(q.FenceInventoryDigest) || !workloaddelivery.ValidMaterialDigest(q.MaterialDigest) ||
		!workloaddelivery.ValidMaterialDigest(q.ACLDigest) || !workloaddelivery.ValidSubjectTokenAudience(q.VaultAudience) ||
		!jwsv1.ValidID(q.ServiceAccountID) || !jwsv1.ValidID(q.ClientID) {
		return statusevidence.Scope{}, false
	}
	// Scope.Valid checks canonical positive decimals.
	generation, _ := strconv.ParseInt(scope.AssignmentGeneration, 10, 64)
	revision, _ := strconv.ParseInt(scope.Revision, 10, 64)
	return statusevidence.Scope{
		Address:              store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID},
		AssignmentGeneration: generation, SpecRevision: revision, ProtectedTargetsDigest: q.ProtectedTargetsDigest,
	}, true
}

// ProjectionMetadataIdentity is the installed private peer and verified OAuth
// profile of the Projection owner. The query separately names the workload
// identity for which Projection measures its ACL.
type ProjectionMetadataIdentity struct {
	PeerURI       string            `json:"peerUri"`
	PeerKeySHA256 [sha256.Size]byte `json:"peerSpkiSha256"`
	SubjectID     string            `json:"subjectId"`
	ClientID      string            `json:"clientId"`
	AccountID     string            `json:"accountId"`
}

// ProjectionMetadataRequestDigest binds all phases to the same private owner,
// installed slot and request challenge. Each typed field has one encoding.
func ProjectionMetadataRequestDigest(identity ProjectionMetadataIdentity, slot, challenge string, query ProjectionMetadataQuery) (string, error) {
	if len(identity.PeerURI) > 2048 || !ownerhttp.ValidPeerURI(identity.PeerURI) || identity.PeerKeySHA256 == ([sha256.Size]byte{}) ||
		!workloaddelivery.ValidSubjectID(identity.SubjectID) || !jwsv1.ValidID(identity.ClientID) || !jwsv1.ValidID(identity.AccountID) ||
		!jwsv1.ValidID(slot) || !jwsv1.ValidJTI(challenge) || identity.AccountID != query.Scope.AccountID {
		return "", walauthority.ErrObservationInvalid
	}
	if _, ok := query.TargetScope(); !ok {
		return "", walauthority.ErrObservationInvalid
	}
	encoded, err := json.Marshal(struct {
		Identity  ProjectionMetadataIdentity `json:"identity"`
		Slot      string                     `json:"slot"`
		Challenge string                     `json:"requestId"`
		Query     ProjectionMetadataQuery    `json:"query"`
	}{identity, slot, challenge, query})
	if err != nil || len(encoded) > MaxProjectionMetadataRequestBytes {
		return "", walauthority.ErrObservationInvalid
	}
	return openingMaterialDigest(sha256.Sum256(append([]byte("iori-projection-metadata-request/v1\x00"), encoded...))), nil
}

// ProjectionMetadataAppliedACL is the applied revision and digest independently
// observed at the native ACL transition.
type ProjectionMetadataAppliedACL struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

func (acl ProjectionMetadataAppliedACL) ResultDigest(requestDigest string) (string, error) {
	if !vaultgrant.AppliedProjection(acl).Valid() || !workloaddelivery.ValidMaterialDigest(requestDigest) {
		return "", walauthority.ErrObservationInvalid
	}
	encoded, err := json.Marshal(struct {
		RequestDigest string                       `json:"requestDigest"`
		Applied       ProjectionMetadataAppliedACL `json:"applied"`
	}{requestDigest, acl})
	if err != nil {
		return "", walauthority.ErrObservationInvalid
	}
	return openingMaterialDigest(sha256.Sum256(append([]byte("iori-projection-metadata-applied-acl/v1\x00"), encoded...))), nil
}

// MatchesProjectionMetadataLifecycle checks that the installed issuer pair
// serves the exact purpose, scope and installation selected by ingress.
func (v *ObservationOpeningVerifier) MatchesProjectionMetadataLifecycle(signer *ObservationOpeningSigner, installationID string, pin ObservationOpeningScopePin) bool {
	if v == nil || signer == nil || !v.trust.hasPhase(ReceiptProjectionMetadataPhase) ||
		!signer.trust.hasPhase(ReceiptProjectionMetadataPhase) || v.trust.Graph.installationID != installationID ||
		signer.trust.Graph.installationID != installationID || v.trust.Scope != pin || signer.trust.Scope != pin {
		return false
	}
	return v.trust.Graph.coordinator == signer.trust.Graph.coordinator && v.trust.Graph.digest == signer.trust.Graph.digest &&
		v.trust.Issuer == signer.trust.Issuer && v.trust.KeyID == signer.trust.KeyID && v.trust.Authority == signer.trust.Authority &&
		v.key.Equal(signer.key.Public().(ed25519.PublicKey))
}
