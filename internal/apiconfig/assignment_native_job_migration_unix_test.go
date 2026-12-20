//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstalledNativeJobMigrationBindsPrepareAndFreshActivation(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	permit, err := fixture.approvalFor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if permit.preparation.Selection != fixture.evidence.Selection || !bytes.Equal(permit.preparation.Receipt, fixture.evidence.Receipt) {
		t.Fatal("Prepare lost the exact WAL-confirmed approval")
	}
	// JobPreparer verifies this permit before writing material or freezing a plan.
	if _, err := permit.preparation.Verifier.Verify(t.Context(), permit.receipt.Approval, permit.receipt.Signature); err != nil {
		t.Fatalf("the live migration verifier denied the authorized Prepare: %v", err)
	}
	namespaceUID := uuid.NewString()
	if _, err := activatePreparedNativeJob(t.Context(), fixture.query, namespaceUID, permit, func(ctx context.Context, got jobeffectapi.NativeActivationQuery) (jobledger.JobActivationReceipt, error) {
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(fixture.approval.ExpiresAt) || got.Gate != fixture.query.Gate || got.Key != fixture.query.Key ||
			got.NamespaceUID != namespaceUID || got.DefinitionDigest != fixture.query.DefinitionDigest || got.MigrationApproval != fixture.evidence.Selection ||
			fixture.permitReads != 2 || fixture.databaseReads != 2 || fixture.definitionReads != 4 || fixture.gateReads != 2 {
			t.Fatal("activation escaped the rechecked permit, current Job or its deadline")
		}
		return jobledger.JobActivationReceipt{ID: uuid.NewString()}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInstalledNativeJobMigrationDeniesActivationAfterPermitOrStateChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *installedJobMigrationFixture, *installedJobMigrationApproval)
		want   error
	}{
		{"not found", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.readErr = workloadplans.ErrJobMigrationApprovalNotFound
		}, workloadplans.ErrJobMigrationApprovalNotFound},
		{"expired", func(_ *testing.T, _ *installedJobMigrationFixture, permit *installedJobMigrationApproval) {
			permit.receipt.Approval.ExpiresAt = time.Now().Add(-time.Second)
		}, workloadplans.ErrJobMigrationApprovalExpired},
		{"changed receipt", func(t *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			different := f.approval
			different.DecisionID = uuid.NewString()
			f.evidence = signInstalledJobMigration(t, different, f.signer)
		}, jobledger.ErrStale},
		{"database grant revoked", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.databaseErr = dborderowner.ErrDenied
		}, jobledger.ErrDenied},
		{"database evidence unavailable", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.databaseErr = dborderowner.ErrUnavailable
		}, jobledger.ErrUnavailable},
		{"gate closed", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.gateErr = jobledger.ErrStale
		}, jobledger.ErrDenied},
		{"definition changed", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.definitionErr = jobledger.ErrConflict
		}, jobledger.ErrDenied},
		{"different job selection", func(_ *testing.T, f *installedJobMigrationFixture, _ *installedJobMigrationApproval) {
			f.query.Gate.Pair.Revision++
		}, jobledger.ErrStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newInstalledJobMigrationFixture(t)
			permit, err := fixture.approvalFor(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			tc.change(t, fixture, permit)
			if _, err := activatePreparedNativeJob(t.Context(), fixture.query, uuid.NewString(), permit, unexpectedMigrationActivation(t)); !errors.Is(err, tc.want) {
				t.Fatalf("native migration returned %v, want %v", err, tc.want)
			}
		})
	}
}

func TestInstalledNativeJobMigrationNeverDowngradesDeclaredJob(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	fixture.readErr = workloadplans.ErrJobMigrationApprovalNotFound
	if p, err := fixture.approvalFor(t.Context()); p != nil || !errors.Is(err, workloadplans.ErrJobMigrationApprovalNotFound) {
		t.Fatalf("missing approval should block Prepare: %v", err)
	}
	fixture.readErr = nil
	expired := fixture.approval
	expired.IssuedAt = expired.IssuedAt.Add(-2 * time.Minute)
	expired.ExpiresAt = expired.ExpiresAt.Add(-2 * time.Minute)
	fixture.evidence = signInstalledJobMigration(t, expired, fixture.signer)
	if p, err := fixture.approvalFor(t.Context()); p != nil || !errors.Is(err, workloadplans.ErrJobMigrationApprovalExpired) {
		t.Fatalf("expired approval should block Prepare: %v", err)
	}
	if _, err := activatePreparedNativeJob(t.Context(), fixture.query, uuid.NewString(), nil, unexpectedMigrationActivation(t)); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("migration without a permit did not fail closed: %v", err)
	}
	plain := fixture.query
	plain.Current = proto.CloneOf(plain.Current)
	plain.Current.Spec.Components[0].DatabaseMigration = nil
	activationCalls := 0
	if _, err := activatePreparedNativeJob(t.Context(), plain, uuid.NewString(), nil, func(ctx context.Context, _ jobeffectapi.NativeActivationQuery) (jobledger.JobActivationReceipt, error) {
		if ctx != t.Context() {
			t.Fatal("ordinary Job inherited a migration deadline")
		}
		activationCalls++
		return jobledger.JobActivationReceipt{ID: uuid.NewString()}, nil
	}); err != nil || activationCalls != 1 || fixture.databaseReads != 0 || fixture.definitionReads != 0 {
		t.Fatalf("ordinary Job touched the migration authority: %v", err)
	}
}

func TestInstalledNativeJobMigrationVerifiesTheDedicatedSignatureAndDatabaseOrder(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	_, other := databaseOrderGuardKey(t)
	fixture.evidence = signInstalledJobMigration(t, fixture.approval, other)
	permit, err := fixture.approvalFor(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := permit.preparation.Verifier.Verify(t.Context(), permit.receipt.Approval, permit.receipt.Signature); !errors.Is(err, dborderowner.ErrDenied) ||
		fixture.databaseReads != 0 {
		t.Fatalf("non-installed signing key reached the live database authority: %v", err)
	}
	foreign := fixture.approval
	foreign.Target.Job.DefinitionDigest = fixture.approval.Target.Database.SourceDigest
	fixture.evidence = signInstalledJobMigration(t, foreign, fixture.signer)
	if p, err := fixture.approvalFor(t.Context()); p != nil || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("valid permit for a different definition was accepted: %v", err)
	}
	fixture.query.Current = proto.CloneOf(fixture.query.Current)
	fixture.query.Current.Spec.Components[0].DatabaseMigration.RequestId = "different-request"
	fixture.evidence = signInstalledJobMigration(t, fixture.approval, fixture.signer)
	if p, err := fixture.approvalFor(t.Context()); p != nil || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("declared database differs from the signed order: %v", err)
	}
}

func TestNativeJobActivationReadsTheExactStoredApprovalDeadline(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	query := jobeffectapi.NativeActivationQuery{Gate: fixture.query.Gate, Key: fixture.query.Key,
		DefinitionDigest: fixture.query.DefinitionDigest, MigrationApproval: fixture.evidence.Selection}
	read := func(_ context.Context, target workloadplans.JobMigrationApprovalTarget) (workloadplans.JobMigrationApprovalEvidence, error) {
		if target != installedJobMigrationTarget(fixture.query) {
			t.Fatal("activation looked up a different gate or Job definition")
		}
		return fixture.evidence, nil
	}
	expires, err := readNativeJobActivationApproval(t.Context(), read, query)
	if err != nil || !expires.Equal(fixture.approval.ExpiresAt) {
		t.Fatalf("activation did not take its deadline from the stored permit: %v", err)
	}
	query.MigrationApproval.DecisionID = uuid.NewString()
	if _, err := readNativeJobActivationApproval(t.Context(), read, query); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("activation substituted a different stored permit: %v", err)
	}
}

func TestInstalledNativeJobStartDeadlineBindsThePreparedRun(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	target := installedJobMigrationTarget(fixture.query)
	approval := &installedJobStartApproval{target: target, expiresAt: fixture.approval.ExpiresAt}
	gate, key, definition := target.Selection.Gate, target.Selection.Key, target.DefinitionDigest
	if deadline, err := approval.deadline(gate, key, definition); err != nil || !deadline.Equal(approval.expiresAt) {
		t.Fatalf("exact prepared Job lost its permission deadline: %v", err)
	}
	if _, err := approval.deadline(gate, key, fixture.approval.Target.Database.SourceDigest); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("another Job definition inherited the deadline: %v", err)
	}
	gate.Pair.Revision++
	if _, err := approval.deadline(gate, key, definition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("another Job revision inherited the deadline: %v", err)
	}
	var absent *installedJobStartApproval
	if _, err := absent.deadline(target.Selection.Gate, key, definition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("Start without a successful migration Prepare was authorized: %v", err)
	}
}

func unexpectedMigrationActivation(t *testing.T) func(context.Context, jobeffectapi.NativeActivationQuery) (jobledger.JobActivationReceipt, error) {
	t.Helper()
	return func(context.Context, jobeffectapi.NativeActivationQuery) (jobledger.JobActivationReceipt, error) {
		t.Fatal("an unauthorized request reached Activate")
		return jobledger.JobActivationReceipt{}, jobledger.ErrDenied
	}
}

type installedJobMigrationFixture struct {
	query           controllertarget.JobPlanQuery
	approval        dbordereffect.CNPGMigrationApproval
	evidence        workloadplans.JobMigrationApprovalEvidence
	key             ed25519.PublicKey
	signer          ed25519.PrivateKey
	observation     func() dborderbridge.NativeMigrationDatabaseObservation
	readErr         error
	databaseErr     error
	definitionErr   error
	gateErr         error
	permitReads     int
	databaseReads   int
	definitionReads int
	gateReads       int
}

func newInstalledJobMigrationFixture(t *testing.T) *installedJobMigrationFixture {
	t.Helper()
	approval, observation := cnpgMigrationProofFixture()
	key, signer := databaseOrderGuardKey(t)
	job := &approval.Target.Job
	job.Gate.Scope.OwnerID = "native-jobs"
	job.Gate.ControllerID, job.Gate.Pair.Generation = "sva00000000000000001", 1
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	job.Gate.Pair.TargetsDigest = digest
	db := approval.Target.Database.Order.Key
	desired := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		Kind: "job", ComponentId: job.Key.ComponentID, RunKey: proto.String(job.Key.RunKey), Image: "registry.test/team/migration@" + job.ImageDigest,
		DatabaseMigration: &ioriv1.JobDatabaseMigration{EnvironmentId: db.Scope.Address.EnvironmentID, RequestId: db.RequestID, RegisteredVersion: approval.Target.Database.RegisteredVersion},
	}}}
	normalized, err := spec.NormalizeV1(desired, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	job.DefinitionDigest, job.SpecDigest = normalized.ComponentFingerprints[job.Key.ComponentID], normalized.Digest
	query := controllertarget.JobPlanQuery{Gate: job.Gate, Key: job.Key, DefinitionDigest: job.DefinitionDigest, ProtectedTargets: targets,
		Current: &ioriv1.SpecSnapshot{Revision: job.Gate.Pair.Revision, NormalizationVersion: spec.Version3, Spec: normalized.Spec, SpecDigest: normalized.Digest,
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: job.Key.ComponentID, Fingerprint: job.DefinitionDigest}}},
		Federation: &ioriv1.LiveWorkloadIdentity{ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
			ClusterId: "iori-kind", ServiceAccountId: "sva00000000000000002", ClientId: "soc00000000000000001", Audience: "urn:iori:openbao"}}
	return &installedJobMigrationFixture{query: query, approval: approval, evidence: signInstalledJobMigration(t, approval, signer),
		key: key, signer: signer, observation: observation}
}

func signInstalledJobMigration(t *testing.T, approval dbordereffect.CNPGMigrationApproval, signer ed25519.PrivateKey) workloadplans.JobMigrationApprovalEvidence {
	t.Helper()
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, ed25519.Sign(signer, message))
	if err != nil {
		t.Fatal(err)
	}
	return workloadplans.JobMigrationApprovalEvidence{Selection: selection, Receipt: raw}
}

func (f *installedJobMigrationFixture) approvalFor(ctx context.Context) (*installedJobMigrationApproval, error) {
	return newInstalledJobMigrationApproval(ctx, f.query, f.key,
		func(_ context.Context, target workloadplans.JobMigrationApprovalTarget) (workloadplans.JobMigrationApprovalEvidence, error) {
			f.permitReads++
			if target != installedJobMigrationTarget(f.query) {
				return workloadplans.JobMigrationApprovalEvidence{}, jobledger.ErrDenied
			}
			return f.evidence, f.readErr
		}, f, func(_ context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
			f.databaseReads++
			if subject != f.approval.SubjectID || order != f.approval.Target.Database.Order || version != f.approval.Target.Database.RegisteredVersion {
				return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
			}
			return f.observation(), f.databaseErr
		}, func(context.Context) error {
			f.gateReads++
			return f.gateErr
		})
}

func (f *installedJobMigrationFixture) ReadJobDefinition(_ context.Context, gate jobledger.Gate, key jobledger.Key, digest string) (controllertarget.JobPlanQuery, error) {
	f.definitionReads++
	if gate != f.query.Gate || key != f.query.Key || digest != f.query.DefinitionDigest {
		return controllertarget.JobPlanQuery{}, jobledger.ErrStale
	}
	return f.query, f.definitionErr
}
