// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbmigrationapi_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbmigrationapi"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPreviewAndApproveReturnTheCurrentTargetAndOriginalReceipt(t *testing.T) {
	f := newFixture(t)
	api := f.authority(t)
	preview, err := api.Preview(t.Context(), f.actor, f.job)
	if err != nil {
		t.Fatal(err)
	}
	if preview.GetEnvironmentId() != f.job.EnvironmentID || preview.GetComponentId() != "migrate" || preview.GetRunKey() != "release.1" ||
		preview.GetRevision() != 4 || preview.GetSpecDigest() != f.target.Current.SpecDigest || preview.GetImageDigest() != digest("a") ||
		preview.GetDatabaseEnvironmentId() != f.database.EnvironmentID || preview.GetRequestId() != f.basis.RequestID ||
		preview.GetSourceId() != f.basis.SourceID || preview.GetRegisteredVersion() != f.primary.RegisteredVersion ||
		preview.GetTargetDigest() == "" || f.puts != 0 || f.jobChecks != 2 || f.dbChecks != 2 || f.primaryReads != 2 {
		t.Fatalf("unexpected preview or incomplete live checks: %v", preview)
	}

	decision := uuid.NewString()
	var original dbordereffect.CNPGMigrationApproval
	f.put = func(_ context.Context, target workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error) {
		signed := readReceipt(t, evidence)
		job := signed.Target.Job
		if signed.DecisionID != decision || signed.SubjectID != f.actor.SubjectID || signed.Target.Database != f.primary ||
			target.Selection.Gate != job.Gate || target.Selection.Key != job.Key || target.DefinitionDigest != job.DefinitionDigest {
			t.Fatal("the write was outside the approved target")
		}
		if len(f.saved.Receipt) == 0 {
			original = signed
			// A previous attempt reached WAL before the caller received its response.
			original.IssuedAt = original.IssuedAt.Add(-time.Second)
			original.ExpiresAt = original.ExpiresAt.Add(-time.Second)
			f.saved = signReceipt(t, original, f.cfg.SigningKey)
		}
		return f.saved, nil
	}
	first, err := api.Approve(t.Context(), f.actor, f.job, preview.GetTargetDigest(), decision)
	if err != nil {
		t.Fatal(err)
	}
	again, err := api.Approve(t.Context(), f.actor, f.job, preview.GetTargetDigest(), decision)
	if err != nil || f.puts != 2 || !proto.Equal(first, again) ||
		first.GetDecisionId() != decision || first.GetTargetDigest() != preview.GetTargetDigest() ||
		first.GetEnvironmentId() != f.job.EnvironmentID || first.GetIssuedAt() != original.IssuedAt.Format(time.RFC3339) ||
		first.GetExpiresAt() != original.ExpiresAt.Format(time.RFC3339) {
		t.Fatalf("retry changed the committed receipt: %v, %v", first, err)
	}
}

func TestMigrationInteractiveSessionWithoutActiveAccount(t *testing.T) {
	f := newFixture(t)
	f.actor.AccountID = ""
	api := f.authority(t)
	digest := previewDigest(t, api, f)
	if _, err := api.Approve(t.Context(), f.actor, f.job, digest, uuid.NewString()); err != nil || f.puts != 1 {
		t.Fatalf("interactive approval for the two checked resources: %v, writes %d", err, f.puts)
	}
}

func TestMigrationDeniesNonHumanAndWithdrawnGrants(t *testing.T) {
	t.Run("non-human actor cannot read or approve", func(t *testing.T) {
		f := newFixture(t)
		api := f.authority(t)
		for _, actor := range []access.Actor{
			{SubjectID: "service_account:sva00000000000000009", AccountID: f.actor.AccountID, ExpiresAt: f.actor.ExpiresAt},
			{SubjectID: f.actor.SubjectID, AccountID: f.actor.AccountID, ExpiresAt: f.actor.ExpiresAt, InstallationController: true},
			{SubjectID: f.actor.SubjectID, AccountID: "acc00000000000000003", ExpiresAt: f.actor.ExpiresAt},
			{SubjectID: f.actor.SubjectID, AccountID: f.actor.AccountID, ExpiresAt: time.Now().Add(-time.Second)},
		} {
			_, err := api.Preview(t.Context(), actor, f.job)
			assertError(t, err, codes.PermissionDenied, "FORBIDDEN_ACTION")
			_, err = api.Approve(t.Context(), actor, f.job, digest("a"), uuid.NewString())
			assertError(t, err, codes.PermissionDenied, "FORBIDDEN_ACTION")
		}
		if f.jobReads != 0 || f.dbChecks != 0 || f.puts != 0 {
			t.Fatal("ineligible actor reached a migration authority")
		}
	})
	t.Run("writespec revoked across preview", func(t *testing.T) {
		f := newFixture(t)
		f.allow = func(object string, count int) bool {
			return !strings.HasPrefix(object, "iori_environment:") || count == 1
		}
		_, err := f.authority(t).Preview(t.Context(), f.actor, f.job)
		assertError(t, err, codes.PermissionDenied, "FORBIDDEN_ACTION")
	})
	t.Run("database grant revoked before signing", func(t *testing.T) {
		f := newFixture(t)
		api := f.authority(t)
		before := previewDigest(t, api, f)
		checks := f.dbChecks
		f.allow = func(object string, count int) bool {
			return !strings.HasPrefix(object, "iori_database:") || count == checks+1
		}
		_, err := api.Approve(t.Context(), f.actor, f.job, before, uuid.NewString())
		assertError(t, err, codes.PermissionDenied, "FORBIDDEN_ACTION")
		if f.puts != 0 {
			t.Fatal("revoked migration grant reached persistence")
		}
	})
	t.Run("database grant revoked while persisting", func(t *testing.T) {
		f := newFixture(t)
		api := f.authority(t)
		before := previewDigest(t, api, f)
		f.put = func(_ context.Context, _ workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error) {
			f.allow = func(object string, _ int) bool { return !strings.HasPrefix(object, "iori_database:") }
			return evidence, nil
		}
		_, err := api.Approve(t.Context(), f.actor, f.job, before, uuid.NewString())
		assertError(t, err, codes.PermissionDenied, "FORBIDDEN_ACTION")
		if f.puts != 1 {
			t.Fatal("test did not reach the persistence boundary")
		}
	})
}

func TestMigrationRejectsChangedOrForeignTargets(t *testing.T) {
	t.Run("another deployment revision", func(t *testing.T) {
		f := newFixture(t)
		api := f.authority(t)
		before := previewDigest(t, api, f)
		f.target.Target.Revision = proto.Int64(5)
		f.target.Current.Revision = 5
		_, err := api.Approve(t.Context(), f.actor, f.job, before, uuid.NewString())
		assertError(t, err, codes.Aborted, "SPEC_CONFLICT")
		if f.puts != 0 {
			t.Fatal("changed revision reached persistence")
		}
	})
	t.Run("database UID changes between proof reads", func(t *testing.T) {
		f := newFixture(t)
		api := f.authority(t)
		before := previewDigest(t, api, f)
		changeAt := f.primaryReads + 2
		f.primaryHook = func(fact *dborderbridge.NativeMigrationDatabaseObservation) {
			if f.primaryReads == changeAt {
				fact.Database.Resources.DatabaseUID = uuid.NewString()
			}
		}
		_, err := api.Approve(t.Context(), f.actor, f.job, before, uuid.NewString())
		assertError(t, err, codes.Aborted, "SPEC_CONFLICT")
		if f.puts != 0 {
			t.Fatal("replacement database reached persistence")
		}
	})
	t.Run("source substituted the Job environment", func(t *testing.T) {
		f := newFixture(t)
		f.target.Target.Address.EnvironmentId = f.database.EnvironmentID
		_, err := f.authority(t).Preview(t.Context(), f.actor, f.job)
		assertError(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		if f.basisReads != 0 {
			t.Fatal("foreign Job caused a database lookup")
		}
	})
	t.Run("source substituted the database environment", func(t *testing.T) {
		f := newFixture(t)
		f.basis.Address.EnvironmentID = f.job.EnvironmentID
		_, err := f.authority(t).Preview(t.Context(), f.actor, f.job)
		assertError(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		if f.primaryReads != 0 {
			t.Fatal("foreign basis was sent to the provider")
		}
	})
	t.Run("provider substituted the database namespace", func(t *testing.T) {
		f := newFixture(t)
		f.primary.Namespace.ClusterID = "other-cluster"
		_, err := f.authority(t).Preview(t.Context(), f.actor, f.job)
		assertError(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	})
	t.Run("provider returned a stale observation", func(t *testing.T) {
		f := newFixture(t)
		f.primaryHook = func(fact *dborderbridge.NativeMigrationDatabaseObservation) {
			fact.ObservedAt = fact.ObservedAt.Add(-time.Second)
		}
		_, err := f.authority(t).Preview(t.Context(), f.actor, f.job)
		assertError(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	})
}

func TestMigrationChecksStoredReceiptAndRedactsErrors(t *testing.T) {
	for _, test := range []struct {
		name    string
		replace func(*dbordereffect.CNPGMigrationApproval, *ed25519.PrivateKey)
		putErr  error
		code    codes.Code
		reason  string
	}{
		{"another subject", func(a *dbordereffect.CNPGMigrationApproval, _ *ed25519.PrivateKey) {
			a.SubjectID = "user:usr00000000000000002"
		},
			nil, codes.Aborted, "IDEMPOTENCY_CONFLICT"},
		{"another decision", func(a *dbordereffect.CNPGMigrationApproval, _ *ed25519.PrivateKey) { a.DecisionID = uuid.NewString() },
			nil, codes.Aborted, "IDEMPOTENCY_CONFLICT"},
		{"another complete target", func(a *dbordereffect.CNPGMigrationApproval, _ *ed25519.PrivateKey) {
			a.Target.Database.Resources.DatabaseClusterUID = uuid.NewString()
		}, nil, codes.Aborted, "IDEMPOTENCY_CONFLICT"},
		{"wrong signer", func(_ *dbordereffect.CNPGMigrationApproval, key *ed25519.PrivateKey) {
			seed := [ed25519.SeedSize]byte{8}
			*key = ed25519.NewKeyFromSeed(seed[:])
		}, nil, codes.Unavailable, "DEPENDENCY_UNAVAILABLE"},
		{"expired receipt", func(a *dbordereffect.CNPGMigrationApproval, _ *ed25519.PrivateKey) {
			a.ExpiresAt = a.IssuedAt.Add(-time.Second)
			a.IssuedAt = a.ExpiresAt.Add(-time.Minute)
		}, nil, codes.Aborted, "SPEC_CONFLICT"},
		{"expired in WAL", nil, workloadplans.ErrJobMigrationApprovalExpired, codes.Aborted, "SPEC_CONFLICT"},
		{"owner conflict", nil, jobledger.ErrConflict, codes.Aborted, "IDEMPOTENCY_CONFLICT"},
		{"owner failure", nil, errors.New("cannot open postgres://private.example/credentials"), codes.Unavailable, "DEPENDENCY_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			api := f.authority(t)
			f.put = func(_ context.Context, _ workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error) {
				if test.putErr != nil {
					return workloadplans.JobMigrationApprovalEvidence{}, test.putErr
				}
				signed := readReceipt(t, evidence)
				key := f.cfg.SigningKey
				test.replace(&signed, &key)
				return signReceipt(t, signed, key), nil
			}
			before := previewDigest(t, api, f)
			out, err := api.Approve(t.Context(), f.actor, f.job, before, uuid.NewString())
			assertError(t, err, test.code, test.reason)
			if out != nil || strings.Contains(err.Error(), "private.example") || f.puts != 1 {
				t.Fatalf("unverified receipt or raw error escaped: %v", err)
			}
		})
	}
}

type fixture struct {
	t                    *testing.T
	cfg                  dbmigrationapi.Config
	job, database        store.Address
	actor                access.Actor
	basis                dborderstatus.Basis
	target               *ioriv1.ControllerTarget
	primary              dbordereffect.CNPGMigrationDatabase
	jobReads, basisReads int
	jobChecks, dbChecks  int
	primaryReads, puts   int
	saved                workloadplans.JobMigrationApprovalEvidence
	allow                func(object string, count int) bool
	primaryHook          func(*dborderbridge.NativeMigrationDatabaseObservation)
	put                  func(context.Context, workloadplans.JobMigrationApprovalTarget, workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	const installation, cluster = "iori-mvp", "iori-kind"
	const audience = "https://openbao.prt-openbao.svc.cluster.local:8200/workload"
	const controller = "sva00000000000000001"
	const requestID = "primary"
	f := &fixture{t: t}
	f.job = store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	f.database = f.job
	f.database.EnvironmentID = "ien-00000000000000002"
	f.actor = access.Actor{AccountID: f.job.AccountID, SubjectID: "user:usr00000000000000001", ExpiresAt: time.Now().Add(time.Minute)}
	stamp := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	version := databaseidentity.RegisteredVersion(stamp)
	source := databaseidentity.SourceID(installation, f.database.AccountID, f.database.ProjectID, f.database.ApplicationID, f.database.EnvironmentID, requestID)
	f.basis = dborderstatus.Basis{InstallationID: installation, Address: f.database, RequestID: requestID, SourceID: source,
		Class: spec.DatabaseClassPostgresSmall, SpecDigest: digest("b"), ProtectedTargetsDigest: digest("c"), ControllerSubjectID: "service_account:" + controller,
		Revision: 7, AssignmentGeneration: 2}
	scope := dborderowner.Scope{InstallationID: installation, Address: f.database}
	namespace := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: cluster, Namespace: "prt-cnpg", NamespaceUID: uuid.NewString()}
	f.primary = dbordereffect.CNPGMigrationDatabase{
		Order:     dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: requestID}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Namespace: namespace, Resources: dborderowner.Resources{ClusterID: cluster, NamespaceUID: namespace.NamespaceUID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		SourceID: source, RegisteredVersion: version, SourceRevision: "1", SourceDigest: digest("d"), ProviderPlanDigest: digest("e"),
	}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		Kind: "job", ComponentId: "migrate", RunKey: proto.String("release.1"), Image: "registry.example/team/job@" + digest("a"),
		DatabaseMigration: &ioriv1.JobDatabaseMigration{EnvironmentId: f.database.EnvironmentID, RequestId: requestID, RegisteredVersion: version},
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	_, targetsDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	f.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(4),
			Address: &ioriv1.EnvironmentAddress{AccountId: f.job.AccountID, ProjectId: f.job.ProjectID,
				ApplicationId: f.job.ApplicationID, EnvironmentId: f.job.EnvironmentID}},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: "native-jobs"}}, ProtectedTargetsDigest: targetsDigest,
		Current: &ioriv1.SpecSnapshot{Revision: 4, NormalizationVersion: spec.Version3, SpecDigest: normalized.Digest, Spec: normalized.Spec,
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "migrate", Fingerprint: normalized.ComponentFingerprints["migrate"]}}},
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: cluster, Audience: audience,
			ServiceAccountId: "sva00000000000000002", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	}
	seed := [ed25519.SeedSize]byte{7}
	f.cfg = dbmigrationapi.Config{InstallationID: installation, ClusterID: cluster, Audience: audience, OwnerID: "native-jobs",
		Installation: service.VaultWorkloadInstallation{ControllerHomeAccountID: "acc00000000000000002",
			ControllerSubjectID: controller, TargetID: "native-jobs"},
		SigningKey: ed25519.NewKeyFromSeed(seed[:]), ReadDatabase: f.readPrimary, PutApproval: f.putApproval,
		StateReader: func(job func(context.Context, jobledger.Key) (dbordereffect.CNPGMigrationJob, error),
			db dborderbridge.ReadNativeMigrationDatabaseOrder) (dbordereffect.ReadCNPGMigrationState, error) {
			return apiconfig.NewAssignmentCNPGMigrationStateReader(job, db)
		},
	}
	return f
}

func (f *fixture) authority(t *testing.T) *dbmigrationapi.Authority {
	t.Helper()
	a, err := dbmigrationapi.New(&f.cfg, f, f)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f *fixture) Authenticate(context.Context, string) (access.Actor, error) {
	f.t.Error("the migration authority attempted to authenticate a credential")
	return access.Actor{}, access.ErrUnauthenticated
}

func (f *fixture) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	f.t.Helper()
	if actor != f.actor {
		f.t.Fatal("the migration authority replaced its verified principal")
	}
	var count int
	switch {
	case object == "iori_environment:"+f.job.EnvironmentID && relation == "v_writespec":
		f.jobChecks++
		count = f.jobChecks
	case object == "iori_database:"+f.primary.SourceID && relation == "v_migratedatabase":
		f.dbChecks++
		count = f.dbChecks
	default:
		f.t.Fatalf("unexpected permission check %s on %s", relation, object)
	}
	return f.allow == nil || f.allow(object, count), nil
}

func (f *fixture) ReadInstallationJobTarget(_ context.Context, pin service.VaultWorkloadInstallation, address store.Address) (*ioriv1.ControllerTarget, error) {
	f.t.Helper()
	f.jobReads++
	if pin != f.cfg.Installation || address != f.job {
		f.t.Fatal("Job lookup escaped the installed subject or exact Environment")
	}
	return proto.CloneOf(f.target), nil
}

func (f *fixture) ReadMigrationDatabaseBasis(_ context.Context, address store.Address, requestID string) (dborderstatus.Basis, error) {
	f.t.Helper()
	f.basisReads++
	if address != f.database || requestID != f.primary.Order.Key.RequestID {
		f.t.Fatal("database basis lookup escaped the stored Job declaration")
	}
	return f.basis, nil
}

func (f *fixture) readPrimary(_ context.Context, subject string, basis dborderstatus.Basis, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	f.t.Helper()
	f.primaryReads++
	if subject != f.actor.SubjectID || basis != f.basis || version != f.primary.RegisteredVersion {
		f.t.Fatal("database provider lookup used a substituted subject, basis or registration")
	}
	now := time.Now()
	fact := dborderbridge.NativeMigrationDatabaseObservation{Database: f.primary, ServerLeafDERSHA256: digest("f"),
		ObservedAt: now, FreshUntil: now.Add(2 * time.Second), ValidUntil: now.Add(3 * time.Minute)}
	if f.primaryHook != nil {
		f.primaryHook(&fact)
	}
	return fact, nil
}

func (f *fixture) putApproval(ctx context.Context, target workloadplans.JobMigrationApprovalTarget, evidence workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error) {
	f.puts++
	if f.put != nil {
		return f.put(ctx, target, evidence)
	}
	return evidence, nil
}

func previewDigest(t *testing.T, a *dbmigrationapi.Authority, f *fixture) string {
	t.Helper()
	preview, err := a.Preview(t.Context(), f.actor, f.job)
	if err != nil {
		t.Fatal(err)
	}
	return preview.GetTargetDigest()
}

func signReceipt(t *testing.T, a dbordereffect.CNPGMigrationApproval, key ed25519.PrivateKey) workloadplans.JobMigrationApprovalEvidence {
	t.Helper()
	message, err := dbordereffect.CNPGMigrationApprovalMessage(a)
	if err != nil {
		t.Fatal(err)
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(a, ed25519.Sign(key, message))
	if err != nil {
		t.Fatal(err)
	}
	return workloadplans.JobMigrationApprovalEvidence{Selection: selection, Receipt: raw}
}

func readReceipt(t *testing.T, evidence workloadplans.JobMigrationApprovalEvidence) dbordereffect.CNPGMigrationApproval {
	t.Helper()
	signed, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(evidence.Selection, evidence.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	return signed.Approval
}

func assertError(t *testing.T, err error, code codes.Code, reason string) {
	t.Helper()
	s := status.Convert(err)
	if s.Code() != code {
		t.Fatalf("wanted %v, got %v", code, err)
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == apierror.Domain && info.GetReason() == reason {
			return
		}
	}
	t.Fatalf("wanted %s, got %v", reason, err)
}

func digest(fill string) string { return "sha256:" + strings.Repeat(fill, 64) }
