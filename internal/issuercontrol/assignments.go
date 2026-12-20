// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package issuercontrol binds managed HTTPS issuer reconciliation to the
// central Iori assignment API.
package issuercontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	AssignmentBatchLimit     = 8
	AssignmentPermitLifetime = 12 * time.Second
)

var (
	ErrInvalidAssignment = errors.New("invalid managed HTTPS issuer assignment")
	assignmentDigest     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// AssignmentAPI is the issuer's view of the central Iori authority. Pull
// discovers durable intent. Recheck confirms its current authorization,
// including the positive retirement decision for a retire intent.
// Report commits an observation for the exact intent and must be idempotent.
type AssignmentAPI interface {
	Pull(context.Context) ([]AssignmentIntent, error)
	Recheck(context.Context, AssignmentRef) (AssignmentPermit, error)
	Report(context.Context, AssignmentResult) error
}

type AssignmentAction string

const (
	AssignmentEnsure AssignmentAction = "ensure"
	AssignmentRetire AssignmentAction = "retire"
)

type AssignmentRef struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
}

func (r AssignmentRef) Validate() error {
	if !jwsv1.ValidID(r.ID) || !assignmentDigest.MatchString(r.Digest) {
		return ErrInvalidAssignment
	}
	return nil
}

// AssignmentRetirement identifies a positive, durable central decision to
// retire the enrolled Issuer. Target retains the original workload UIDs.
type AssignmentRetirement struct {
	ID           string `json:"id"`
	Epoch        uint64 `json:"epoch"`
	OldIssuerUID string `json:"oldIssuerUid"`
}

type AssignmentIntent struct {
	Ref            AssignmentRef                    `json:"ref"`
	InstallationID string                           `json:"installationId"`
	ClusterID      string                           `json:"clusterId"`
	Target         kubeobserve.ManagedHTTPSTarget   `json:"target"`
	Revision       kubeobserve.ManagedHTTPSRevision `json:"revision"`
	SpecDigest     string                           `json:"specDigest"`
	Action         AssignmentAction                 `json:"action"`
	Retirement     *AssignmentRetirement            `json:"retirement,omitempty"`
}

// NewAssignmentIntent takes ownership of a copy of the intent and assigns its
// digest. An existing digest must match the same intent.
func NewAssignmentIntent(intent AssignmentIntent) (AssignmentIntent, error) {
	intent.Target.Selector = maps.Clone(intent.Target.Selector)
	if intent.Retirement != nil {
		retirement := *intent.Retirement
		intent.Retirement = &retirement
	}
	digest, err := intent.Digest()
	if err != nil || (intent.Ref.Digest != "" && intent.Ref.Digest != digest) {
		return AssignmentIntent{}, ErrInvalidAssignment
	}
	intent.Ref.Digest = digest
	return intent, nil
}

// Digest binds every immutable field, including the reference ID and action.
// The domain-separated JCS encoding uses an empty reference digest.
func (i AssignmentIntent) Digest() (string, error) {
	if !i.validBody() {
		return "", ErrInvalidAssignment
	}
	i.Ref.Digest = ""
	raw, err := encodeAssignment([]any{"iori-managed-https-assignment-v1", i})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func (i AssignmentIntent) Validate() error {
	if err := i.Ref.Validate(); err != nil {
		return err
	}
	digest, err := i.Digest()
	if err != nil || digest != i.Ref.Digest {
		return ErrInvalidAssignment
	}
	return nil
}

func (i AssignmentIntent) validBody() bool {
	if !jwsv1.ValidID(i.Ref.ID) || !jwsv1.ValidID(i.InstallationID) || !jwsv1.ValidID(i.ClusterID) ||
		!assignmentDigest.MatchString(i.SpecDigest) || !assignmentDigest.MatchString(i.Revision.TargetsDigest) ||
		i.Revision.Generation <= 0 || i.Revision.Generation > jwsv1.MaxSafeEpoch ||
		i.Revision.Revision <= 0 || i.Revision.Revision > jwsv1.MaxSafeEpoch ||
		!validAssignmentTarget(i.Target, i.ClusterID) {
		return false
	}
	if i.Action == AssignmentEnsure {
		return i.Retirement == nil
	}
	r := i.Retirement
	return i.Action == AssignmentRetire && r != nil && jwsv1.ValidID(r.ID) &&
		r.Epoch > 0 && r.Epoch <= jwsv1.MaxSafeEpoch && validAssignmentUID(r.OldIssuerUID) &&
		r.OldIssuerUID != i.Target.Deployment.UID && r.OldIssuerUID != i.Target.Deployment.NamespaceUID &&
		r.OldIssuerUID != string(i.Target.ServiceAccountUID)
}

func validAssignmentTarget(t kubeobserve.ManagedHTTPSTarget, clusterID string) bool {
	address, deployment := t.Address, t.Deployment
	serviceAccountUID := string(t.ServiceAccountUID)
	return ids.IsValid(address.AccountID, "acc") && ids.IsValid(address.ProjectID, "prj") &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		spec.ValidComponentID(t.ComponentID) && t.Port > 0 && managedroute.ValidProbePath(t.ProbePath) &&
		deployment.ClusterID == clusterID && deployment.Namespace == address.AccountID && deployment.Name == address.EnvironmentID &&
		validAssignmentUID(deployment.NamespaceUID) && validAssignmentUID(deployment.UID) && validAssignmentUID(serviceAccountUID) &&
		deployment.UID != deployment.NamespaceUID && serviceAccountUID != deployment.UID && serviceAccountUID != deployment.NamespaceUID &&
		len(t.Selector) == 1 && t.Selector["iori.pro-robotech.io/environment-id"] == address.EnvironmentID
}

// ValidateAssignmentBatch confirms installation scope and rejects competing
// actions for the same deterministic Issuer name in a single page.
func ValidateAssignmentBatch(installationID, clusterID string, intents []AssignmentIntent) error {
	if !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || intents == nil || len(intents) > AssignmentBatchLimit {
		return ErrInvalidAssignment
	}
	refs := make(map[string]bool, len(intents))
	slots := make(map[string]bool, len(intents))
	for _, intent := range intents {
		if intent.InstallationID != installationID || intent.ClusterID != clusterID || intent.Validate() != nil {
			return ErrInvalidAssignment
		}
		address := intent.Target.Address
		slot := managedroute.Name(installationID, clusterID, address.AccountID, address.ProjectID, address.ApplicationID,
			address.EnvironmentID, intent.Target.ComponentID)
		if refs[intent.Ref.ID] || slots[slot] {
			return ErrInvalidAssignment
		}
		refs[intent.Ref.ID], slots[slot] = true, true
	}
	return nil
}

type AssignmentPermit struct {
	Ref        AssignmentRef `json:"ref"`
	ValidUntil time.Time     `json:"validUntil"`
}

func (p AssignmentPermit) Validate(ref AssignmentRef, now time.Time) error {
	if p.Ref != ref || ref.Validate() != nil || now.IsZero() || p.ValidUntil.Location() != time.UTC ||
		!now.Before(p.ValidUntil) || p.ValidUntil.After(now.Add(AssignmentPermitLifetime)) {
		return ErrInvalidAssignment
	}
	return nil
}

// AssignmentResult reports the current Issuer UID after ensure, or the old
// Issuer UID whose retirement has been confirmed after retire.
type AssignmentResult struct {
	Ref       AssignmentRef    `json:"ref"`
	Action    AssignmentAction `json:"action"`
	IssuerUID string           `json:"issuerUid"`
}

func (r AssignmentResult) Validate() error {
	if r.Ref.Validate() != nil || (r.Action != AssignmentEnsure && r.Action != AssignmentRetire) || !validAssignmentUID(r.IssuerUID) {
		return ErrInvalidAssignment
	}
	return nil
}

func (r AssignmentResult) ValidateFor(intent AssignmentIntent) error {
	if r.Validate() != nil || intent.Validate() != nil || r.Ref != intent.Ref || r.Action != intent.Action ||
		r.IssuerUID == intent.Target.Deployment.UID || r.IssuerUID == intent.Target.Deployment.NamespaceUID ||
		r.IssuerUID == string(intent.Target.ServiceAccountUID) ||
		(r.Action == AssignmentRetire && r.IssuerUID != intent.Retirement.OldIssuerUID) {
		return ErrInvalidAssignment
	}
	return nil
}

func validAssignmentUID(raw string) bool {
	uid, err := uuid.Parse(raw)
	return err == nil && uid != uuid.Nil && uid.String() == raw
}

func encodeAssignment(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrInvalidAssignment
	}
	raw, err = jcs.Transform(raw)
	if err != nil {
		return nil, ErrInvalidAssignment
	}
	return raw, nil
}
