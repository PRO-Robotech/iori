// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const Path = "/v1/scoped-workload-profile-observation"

const (
	packetVersion    = 1
	maxRequestBytes  = workloadgrant.MaxProofBytes + 2*(32<<10) + 16<<10
	maxResponseBytes = 16 << 10
)

var (
	ErrConfig   = errors.New("invalid scoped workload Profile configuration")
	errEvidence = errors.New("invalid scoped workload Profile evidence")
)

type request struct {
	Version       int                                    `json:"version"`
	Proof         string                                 `json:"proof"`
	Openings      workloadobservation.ProfileOpeningSet  `json:"openings"`
	ClosingEffect workloadobservation.ObservationOutcome `json:"closing_effect"`
}

func (r request) valid() bool {
	return r.Version == packetVersion && r.Proof != "" && len(r.Proof) <= workloadgrant.MaxProofBytes &&
		r.Openings.After != "" && r.Openings.Profile != "" && r.ClosingEffect.Receipt != ""
}

type response struct {
	Version int                           `json:"version"`
	Claim   walauthority.ObservationClaim `json:"claim"`
	Result  Result                        `json:"result"`
	Receipt string                        `json:"receipt"`
}

// Identity names the exact Kubernetes resources selected by the approved
// profile. AccountID is the Namespace and ApplicationID is the ServiceAccount.
type Identity struct {
	ClusterID         string `json:"cluster_id"`
	AccountID         string `json:"account_id"`
	ApplicationID     string `json:"application_id"`
	NamespaceUID      string `json:"namespace_uid"`
	ServiceAccountUID string `json:"service_account_uid"`
}

func (i Identity) query() kubeobserve.ProfileIdentityQuery {
	return kubeobserve.ProfileIdentityQuery{
		ClusterID: i.ClusterID, AccountID: i.AccountID, ApplicationID: i.ApplicationID,
		NamespaceUID: kubeobserve.UID(i.NamespaceUID), ServiceAccountUID: kubeobserve.UID(i.ServiceAccountUID),
	}
}

// Result records the owner’s live decision about the selected identity.
// Matches is false only when Kubernetes established absence or a mismatch.
type Result struct {
	Identity   Identity  `json:"identity"`
	MeasuredAt time.Time `json:"measured_at"`
	Matches    bool      `json:"matches"`
}

// Digest binds the complete typed physical observation to its owner receipt.
func (r Result) Digest() (string, error) {
	identity := r.Identity
	if !jwsv1.ValidID(identity.ClusterID) || !jwsv1.ValidID(identity.AccountID) ||
		!jwsv1.ValidApplicationID(identity.ApplicationID) || !jwsv1.ValidJTI(identity.NamespaceUID) ||
		!jwsv1.ValidJTI(identity.ServiceAccountUID) || r.MeasuredAt.IsZero() {
		return "", errEvidence
	}
	raw, err := encodePacket(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("iori-scoped-profile-result/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func encodePacket(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

type profileScope struct {
	key      workloadfence.Key
	layout   workloadobservation.ProfileOpeningLayout
	owner    workloadobservation.ReceiptOwner
	proofs   *workloadgrant.Verifier
	openings *workloadobservation.ObservationOpeningVerifier
}

func newProfileScope(key workloadfence.Key, layout workloadobservation.ProfileOpeningLayout, ownerURI string,
	proofs *workloadgrant.Verifier, openings *workloadobservation.ObservationOpeningVerifier,
) (profileScope, error) {
	address := key.Address
	if proofs == nil || openings == nil || !ownerhttp.ValidPeerURI(ownerURI) ||
		!jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) || !jwsv1.ValidID(key.TargetID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return profileScope{}, ErrConfig
	}
	owners, ok := openings.ProfileOpeningOwners(layout)
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptProfileRole, Identity: ownerURI}
	if !ok || owners[1] != owner {
		return profileScope{}, ErrConfig
	}
	return profileScope{key: key, layout: layout, owner: owner, proofs: proofs, openings: openings}, nil
}

type verifiedRead struct {
	layout   workloadobservation.ProfileOpeningLayout
	openings workloadobservation.VerifiedProfileOpenings
	identity Identity
}

func (s profileScope) verify(now time.Time, packet request) (verifiedRead, error) {
	return s.verifyLayouts(now, packet, []workloadobservation.ProfileOpeningLayout{s.layout})
}

func (s profileScope) verifyLayouts(now time.Time, packet request, layouts []workloadobservation.ProfileOpeningLayout) (verifiedRead, error) {
	if !packet.valid() {
		return verifiedRead{}, errEvidence
	}
	metadata, err := s.proofs.VerifySignedMetadata(now, packet.Proof)
	if err != nil || metadata.Approval().Scope.InstallationID != s.key.InstallationID {
		return verifiedRead{}, errEvidence
	}
	layout, openings, err := s.openings.VerifyProfileOpeningLayouts(now, packet.Openings, metadata, layouts,
		func(layout workloadobservation.ProfileOpeningLayout, target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([2]string, error) {
			scope := s
			scope.layout = layout
			return scope.selectors(target, read)
		})
	if err != nil || openings.After.VerifyOutcome(now, packet.ClosingEffect) != nil {
		return verifiedRead{}, errEvidence
	}
	scope := metadata.Approval().Scope
	identity := Identity{ClusterID: scope.ClusterID, AccountID: scope.AccountID, ApplicationID: scope.ApplicationID,
		NamespaceUID: scope.NamespaceUID, ServiceAccountUID: scope.ServiceAccountUID}
	return verifiedRead{layout: layout, openings: openings, identity: identity}, nil
}

func (s profileScope) selectors(target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([2]string, error) {
	fence, err := scopedeffect.SelectionFor(s.key, target)
	if err != nil {
		return [2]string{}, err
	}
	after, err := fence.Digest()
	if err != nil {
		return [2]string{}, err
	}
	profile, err := workloadobservation.GuardSelectorDigest(s.layout.Profile, s.owner, target, read)
	if err != nil {
		return [2]string{}, err
	}
	return [2]string{after, profile}, nil
}

func (r verifiedRead) checkResponse(now time.Time, after workloadobservation.ObservationOutcome, reply response) (
	workloadobservation.ObservationOutcome, error,
) {
	result := reply.Result
	if reply.Version != packetVersion || result.Identity != r.identity ||
		r.openings.VerifyClaim(now, after, reply.Claim) != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	digest, err := result.Digest()
	if err != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	outcome := workloadobservation.ObservationOutcome{Claim: reply.Claim, ResultDigest: digest,
		MeasuredAt: result.MeasuredAt, Receipt: reply.Receipt}
	if r.openings.Profile.VerifyOutcome(now, outcome) != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	return outcome, nil
}
