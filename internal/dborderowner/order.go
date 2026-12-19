// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package dborderowner records admissions, physical resource identities and
// immutable binding publications for an external database owner.
package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var (
	ErrInvalid     = errors.New("invalid database order record")
	ErrDenied      = errors.New("database order is outside the approved scope or admission")
	ErrNotFound    = errors.New("database order or required record not found")
	ErrConflict    = errors.New("database order conflicts with an immutable record")
	ErrUnavailable = errors.New("database order owner storage or evidence unavailable")
)

const maxAdmissionEvidence = 64 << 10

var requestIDPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type Scope struct {
	InstallationID string
	Address        store.Address
}

func (s Scope) valid() bool {
	a := s.Address
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID)
}

func (s Scope) openBaoNamespace() string {
	a := s.Address
	return databaseidentity.OpenBaoNamespace(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
}

func validOpenBaoEnrollment(scope Scope, vault vaultkv.Endpoint, scoped bool, enrollment databaseidentity.OpenBaoEnrollment) bool {
	if !scoped {
		return enrollment == (databaseidentity.OpenBaoEnrollment{})
	}
	return vault.Namespace != "" && vault.Namespace == scope.openBaoNamespace() && enrollment.Valid()
}

type Key struct {
	Scope     Scope
	RequestID string
}

type Admission struct {
	Key                    Key
	Class                  string
	AttemptID              string
	DecisionID             string // Stable identity inside the signed decision, independent of the evidence envelope.
	ControllerSubjectID    string
	AssignmentGeneration   int64
	SpecRevision           int64
	SpecDigest             string
	ProtectedTargetsDigest string
}

func (a Admission) valid() bool {
	controller, ok := strings.CutPrefix(a.ControllerSubjectID, "service_account:")
	return a.Key.Scope.valid() && requestIDPattern.MatchString(a.Key.RequestID) && a.Class == spec.DatabaseClassPostgresSmall &&
		jwsv1.ValidJTI(a.AttemptID) && jwsv1.ValidJTI(a.DecisionID) && ok && jwsv1.ValidID(controller) &&
		a.AssignmentGeneration > 0 && a.SpecRevision > 0 &&
		workloaddelivery.ValidMaterialDigest(a.SpecDigest) && workloaddelivery.ValidMaterialDigest(a.ProtectedTargetsDigest)
}

// VerifyAdmission checks trusted evidence that an authority admitted this
// exact immutable order. A fresh controller target read alone cannot attest
// admission. The verifier checks the stable signed DecisionID as well as each
// fresh evidence envelope. An error is an unavailable decision; false is a denial.
type VerifyAdmission func(context.Context, Admission, []byte) (ProofVerification, error)

// ProofVerification carries the shortest verified proof and current authority
// deadline. The authority guarantees the decision through ValidUntil. A zero
// result with no error denies the exact fact.
type ProofVerification struct {
	ValidUntil time.Time
}

type AcceptedOrder struct {
	Admission
	EvidenceDigest string
	AcceptedAt     time.Time
}

// Resources pins the actual Kubernetes UIDs from the trusted reconciler's
// observation. DatabaseClusterUID identifies the CNPG Cluster resource.
type Resources struct {
	ClusterID          string
	NamespaceUID       string
	DatabaseClusterUID string
	DatabaseUID        string
	RuntimeRoleUID     string
}

func (r Resources) valid() bool {
	return jwsv1.ValidID(r.ClusterID) && jwsv1.ValidJTI(r.NamespaceUID) && jwsv1.ValidJTI(r.DatabaseClusterUID) &&
		jwsv1.ValidJTI(r.DatabaseUID) && jwsv1.ValidJTI(r.RuntimeRoleUID) && r.DatabaseClusterUID != r.DatabaseUID &&
		r.DatabaseClusterUID != r.RuntimeRoleUID && r.DatabaseUID != r.RuntimeRoleUID
}

type Binding struct {
	SourceID       string
	LogicalVersion string
	Reference      workloaddelivery.Reference
}

type ResourceAttestation struct {
	Key       Key
	AttemptID string
	Resources Resources
}

type PublicationAttestation struct {
	ResourceAttestation
	Binding    Binding
	Vault      vaultkv.Endpoint
	Enrollment databaseidentity.OpenBaoEnrollment `json:",omitzero"`
}

// VerifyResources verifies independent, current evidence for the exact
// resource observation. It records identities after the external provider
// applies its own fence to the first physical effect.
type VerifyResources func(context.Context, ResourceAttestation, []byte) (ProofVerification, error)

// VerifyPublication verifies independent PostgreSQL and Vault facts, including
// the first CAS0 write and exact version-1 read-back under the owner's fence.
type VerifyPublication func(context.Context, PublicationAttestation, []byte) (ProofVerification, error)

// Publication is the terminal registry fact for the initial credential
// version of the order. Live SQL, attachment, and grants are proved elsewhere.
type Publication struct {
	Key            Key
	AttemptID      string
	Resources      Resources
	Binding        Binding
	Vault          vaultkv.Endpoint
	Enrollment     databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	SourceRevision string
	SourceDigest   string
	EvidenceDigest string
	PublishedAt    time.Time
}

// Keys is the fixed key set for the supported database class.
func (Publication) Keys() [2]string { return [2]string{"ca", "dsn"} }

type Order struct {
	Accepted               AcceptedOrder
	Resources              *Resources
	ResourceEvidenceDigest string
	Publication            *Publication
}

func (p Publication) sourceDigest() (string, error) {
	content := struct {
		Key        Key
		AttemptID  string
		Resources  Resources
		Binding    Binding
		Vault      vaultkv.Endpoint
		Keys       [2]string
		Enrollment databaseidentity.OpenBaoEnrollment `json:",omitzero"`
	}{p.Key, p.AttemptID, p.Resources, p.Binding, p.Vault, p.Keys(), p.Enrollment}
	encoded, err := json.Marshal(content)
	if err != nil {
		return "", err
	}
	return digest(encoded), nil
}

func digest(content []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(content))
}

func verifyEvidence(ctx context.Context, evidence []byte, verify func([]byte) (bool, error)) (string, error) {
	if len(evidence) == 0 || len(evidence) > maxAdmissionEvidence {
		return "", ErrInvalid
	}
	evidence = bytes.Clone(evidence)
	fingerprint := digest(evidence)
	allowed, err := verify(evidence)
	if err != nil || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	if !allowed {
		return "", ErrDenied
	}
	return fingerprint, nil
}

func verifyMutationEvidence(ctx context.Context, evidence []byte, verify func([]byte) (ProofVerification, error)) (string, time.Time, error) {
	var deadline time.Time
	fingerprint, err := verifyEvidence(ctx, evidence, func(proof []byte) (bool, error) {
		verified, err := verify(proof)
		if err != nil || verified.ValidUntil.IsZero() {
			return false, err
		}
		deadline = verified.ValidUntil
		if !validTime(deadline) || !time.Now().Before(deadline) {
			return false, ErrUnavailable
		}
		return true, nil
	})
	return fingerprint, deadline, err
}
