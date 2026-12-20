// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgMigrationApprovalDomain = "iori/database/cnpg/migration-approval/v1"
	cnpgMigrationLoginDomain    = "iori/database/cnpg/migration-login/v1"
	cnpgMigrationLoginPrefix    = "iori_migrate_"

	// MaxCNPGMigrationLoginLifetime bounds the signed approval and password login.
	MaxCNPGMigrationLoginLifetime = 5 * time.Minute
)

// CNPGMigrationJob pins an independently read Job declaration and its current
// assignment. The Job ledger supplies the physical Job and Pod identities
// after this approval and before any credential can be delivered.
type CNPGMigrationJob struct {
	Key              jobledger.Key
	Gate             jobledger.Gate
	SpecDigest       string
	DefinitionDigest string
	ImageDigest      string
}

// CNPGMigrationDatabase pins the registry publication, its registered logical
// version and the frozen native order. The signed payload contains no Secret
// material or caller-selected PostgreSQL address.
type CNPGMigrationDatabase struct {
	Order              dborderowner.EffectOrder
	Namespace          NamespaceTarget
	Resources          dborderowner.Resources
	SourceID           string
	RegisteredVersion  string
	SourceRevision     string
	SourceDigest       string
	ProviderPlanDigest string
}

type CNPGMigrationTarget struct {
	// Job and Database carry their own Environment identities. The application
	// coordinates must match even when the Job is placed in a separate Environment.
	Job      CNPGMigrationJob
	Database CNPGMigrationDatabase
}

// CNPGMigrationApproval is the human authorization for the exact migration
// effect. DecisionID identifies the immutable authorization. IssuedAt and
// ExpiresAt are whole-second timestamps, also used for PostgreSQL VALID UNTIL.
type CNPGMigrationApproval struct {
	Target     CNPGMigrationTarget
	SubjectID  string
	DecisionID string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// CNPGMigrationState comes from separately enrolled live Job, database and
// user-grant authorities. FreshUntil limits the immediate use of the snapshot.
// ValidUntil bounds a resulting login by the current PostgreSQL TLS chain.
type CNPGMigrationState struct {
	Target              CNPGMigrationTarget
	ServerLeafDERSHA256 string
	ObservedAt          time.Time
	FreshUntil          time.Time
	ValidUntil          time.Time
}

// ReadCNPGMigrationState must verify the current human migration grant, open
// Job assignment and WAL-confirmed publication at the exact native registration
// version. Closed or retired effects must be denied. The supplied version is a
// selector and has to be confirmed by the live registration authority.
type ReadCNPGMigrationState func(ctx context.Context, subject string, job jobledger.Key,
	order dborderowner.EffectOrder, registeredVersion string) (CNPGMigrationState, error)

func (s CNPGMigrationState) fresh(started, now time.Time) bool {
	return !s.ObservedAt.Before(started) && !now.Before(s.ObservedAt) && now.Before(s.FreshUntil) &&
		s.FreshUntil.Sub(s.ObservedAt) <= dborderowner.DatabaseProviderProbeLifetime && !s.ValidUntil.Before(s.FreshUntil)
}

type CNPGMigrationVerifier struct {
	key       ed25519.PublicKey
	readState ReadCNPGMigrationState
}

// NewCNPGMigrationVerifier enrolls the dedicated human migration authority's
// public key and the independent readback port.
func NewCNPGMigrationVerifier(key ed25519.PublicKey, readState ReadCNPGMigrationState) (*CNPGMigrationVerifier, error) {
	if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) || readState == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationVerifier{key: bytes.Clone(key), readState: readState}, nil
}

// CNPGMigrationPlan provides the exact role and stable authorization digest
// for a future durable, single-use Job reservation. Verification grants no SQL
// privileges and never returns credentials.
type CNPGMigrationPlan struct {
	approval   CNPGMigrationApproval
	login      string
	digest     string
	serverLeaf string
}

func (p CNPGMigrationPlan) Approval() CNPGMigrationApproval { return p.approval }
func (p CNPGMigrationPlan) Login() string                   { return p.login }
func (p CNPGMigrationPlan) Digest() string                  { return p.digest }

// CNPGMigrationApprovalMessage encodes the exact signed statement. The wire
// uses typed fields and preserves the full integer revision and generation.
func CNPGMigrationApprovalMessage(approval CNPGMigrationApproval) ([]byte, error) {
	user, human := strings.CutPrefix(approval.SubjectID, "user:")
	if !human || !ids.IsValid(user, "usr") || !jwsv1.ValidJTI(approval.DecisionID) || !approval.Target.valid() ||
		approval.IssuedAt.Unix() <= 0 || approval.IssuedAt.Nanosecond() != 0 || approval.ExpiresAt.Nanosecond() != 0 ||
		!approval.ExpiresAt.After(approval.IssuedAt) || approval.ExpiresAt.Sub(approval.IssuedAt) > MaxCNPGMigrationLoginLifetime {
		return nil, dborderowner.ErrInvalid
	}
	approval.IssuedAt, approval.ExpiresAt = approval.IssuedAt.UTC(), approval.ExpiresAt.UTC()
	raw, err := json.Marshal(approval)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte(cnpgMigrationApprovalDomain+"\x00"), raw...), nil
}

func (t CNPGMigrationTarget) valid() bool {
	job := t.Job
	key, gate := job.Key, job.Gate
	scope := t.Database.Order.Key.Scope
	a := scope.Address
	jobEnv := key.Address
	if !gate.Open || key.InstallationID != scope.InstallationID || jobEnv.AccountID != a.AccountID ||
		jobEnv.ProjectID != a.ProjectID || jobEnv.ApplicationID != a.ApplicationID || !jwsv1.ValidEnvironmentID(jobEnv.EnvironmentID) ||
		gate.Scope.InstallationID != key.InstallationID || gate.Scope.Address != jobEnv || !dnsLabel.MatchString(key.ComponentID) ||
		!jwsv1.ValidID(key.RunKey) || !jwsv1.ValidID(gate.Scope.OwnerID) || !jwsv1.ValidID(gate.Scope.TargetID) || !jwsv1.ValidID(gate.ControllerID) ||
		gate.Pair.Generation <= 0 || gate.Pair.Revision <= 0 || !workloaddelivery.ValidMaterialDigest(gate.Pair.TargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(job.SpecDigest) || !workloaddelivery.ValidMaterialDigest(job.DefinitionDigest) ||
		!workloaddelivery.ValidMaterialDigest(job.ImageDigest) {
		return false
	}
	return t.Database.valid()
}

// Valid reports whether the public migration coordinates identify one database.
func (db CNPGMigrationDatabase) Valid() bool { return db.valid() }

func (db CNPGMigrationDatabase) valid() bool {
	scope := db.Order.Key.Scope
	a := scope.Address
	_, versionOK := databaseidentity.RegistrationTime(db.RegisteredVersion)
	return databaseidentity.ValidSourceID(db.SourceID) && db.SourceID == databaseidentity.SourceID(scope.InstallationID,
		a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, db.Order.Key.RequestID) && versionOK &&
		observedNamespaceValid(db.Namespace) && db.Namespace.Scope == scope && jwsv1.ValidJTI(db.Order.AttemptID) && jwsv1.ValidJTI(db.Order.DecisionID) &&
		db.Resources.ClusterID == db.Namespace.ClusterID && db.Resources.NamespaceUID == db.Namespace.NamespaceUID &&
		distinctMaterialUIDs(db.Namespace.NamespaceUID, db.Resources.DatabaseClusterUID, db.Resources.DatabaseUID, db.Resources.RuntimeRoleUID) &&
		db.SourceRevision == "1" && workloaddelivery.ValidMaterialDigest(db.SourceDigest) && workloaddelivery.ValidMaterialDigest(db.ProviderPlanDigest)
}

// Verify checks the separate approval and fetches current evidence before
// returning immutable coordinates for the migration role. The same Job run
// and physical database always derive the same role name, including retries.
func (v *CNPGMigrationVerifier) Verify(ctx context.Context, approval CNPGMigrationApproval, signature []byte) (CNPGMigrationPlan, error) {
	var empty CNPGMigrationPlan
	if v == nil || v.readState == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	message, err := CNPGMigrationApprovalMessage(approval)
	now := time.Now()
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(v.key, message, signature) ||
		now.Before(approval.IssuedAt) || !now.Before(approval.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, approval.ExpiresAt)
	defer cancel()
	target := approval.Target
	started := time.Now()
	current, err := v.readState(ctx, approval.SubjectID, target.Job.Key, target.Database.Order, target.Database.RegisteredVersion)
	if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || !current.fresh(started, time.Now()) {
		return empty, dborderowner.ErrUnavailable
	}
	if current.Target != target || current.ValidUntil.Before(approval.ExpiresAt) ||
		!workloaddelivery.ValidMaterialDigest(current.ServerLeafDERSHA256) {
		return empty, dborderowner.ErrDenied
	}
	login := cnpgMigrationLogin(target.Job.Key, target.Database.Resources)
	if login == "" || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	approval.IssuedAt, approval.ExpiresAt = approval.IssuedAt.UTC(), approval.ExpiresAt.UTC()
	return CNPGMigrationPlan{approval: approval, login: login,
		digest: domainDigest(cnpgMigrationApprovalDomain, message[len(cnpgMigrationApprovalDomain)+1:]), serverLeaf: current.ServerLeafDERSHA256}, nil
}

func cnpgMigrationLogin(job jobledger.Key, resources dborderowner.Resources) string {
	roleKey := struct {
		Job                     jobledger.Key
		ClusterUID, DatabaseUID string
	}{job, resources.DatabaseClusterUID, resources.DatabaseUID}
	raw, err := json.Marshal(roleKey)
	if err != nil {
		return ""
	}
	roleDigest := strings.TrimPrefix(domainDigest(cnpgMigrationLoginDomain, raw), "sha256:")
	return cnpgMigrationLoginPrefix + roleDigest[:32]
}
