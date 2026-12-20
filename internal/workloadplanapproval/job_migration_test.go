// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func testMigrationPermit(t *testing.T, q controllertarget.JobPlanQuery, mode string, reads *int) *JobMigrationApproval {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	uid := func(i int) string { return fmt.Sprintf("5109bf52-d02b-4af5-be60-%012d", i) }
	a := q.Key.Address
	a.EnvironmentID = "ien-0123456789abcdefh"
	scope := dborderowner.Scope{InstallationID: q.Key.InstallationID, Address: a}
	image, err := spec.ParseImage(q.Current.Spec.Components[0].Image)
	if err != nil {
		t.Fatal(err)
	}
	job := dbordereffect.CNPGMigrationJob{Key: q.Key, Gate: q.Gate, DefinitionDigest: q.DefinitionDigest, ImageDigest: image.Digest, SpecDigest: q.Current.SpecDigest}
	switch mode {
	case "foreign run":
		job.Key.RunKey = "Run.other"
	case "stale gate":
		job.Gate.Pair.Generation++
	case "wrong image":
		job.ImageDigest = materialDigest("8")
	case "wrong definition":
		job.DefinitionDigest = materialDigest("9")
	case "wrong spec":
		job.SpecDigest = materialDigest("6")
	case "same environment":
		scope.Address = q.Key.Address
		a = scope.Address
	}
	database := dbordereffect.CNPGMigrationDatabase{
		Order:             dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "postgres"}, AttemptID: uid(1), DecisionID: uid(2)},
		Namespace:         dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "cluster", Namespace: a.AccountID, NamespaceUID: uid(3)},
		Resources:         dborderowner.Resources{ClusterID: "cluster", NamespaceUID: uid(3), DatabaseClusterUID: uid(4), DatabaseUID: uid(5), RuntimeRoleUID: uid(6)},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "postgres"),
		RegisteredVersion: "initial-1796389931234567", SourceRevision: "1", SourceDigest: materialDigest("3"), ProviderPlanDigest: materialDigest("4"),
	}
	target := dbordereffect.CNPGMigrationTarget{Job: job, Database: database}
	approval := dbordereffect.CNPGMigrationApproval{Target: target, SubjectID: "user:usr" + strings.Repeat("0", 16) + "1", DecisionID: uid(7), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(2 * time.Minute)}
	if mode == "expired" {
		approval.IssuedAt = now.Add(-time.Minute)
		approval.ExpiresAt = now.Add(-time.Second)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(private, message)
	if mode == "bad signature" {
		sig[0] ^= 1
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, sig)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "wrong digest" {
		selection.ApprovalDigest = materialDigest("8")
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(public, func(_ context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
		*reads++
		if subject != approval.SubjectID || key != q.Key || order != database.Order || version != database.RegisteredVersion {
			t.Fatal("wrong human, Job or database read")
		}
		if mode == "unavailable" {
			return dbordereffect.CNPGMigrationState{}, dborderowner.ErrUnavailable
		}
		if mode == "withdrawn at write" && *reads == 3 || mode == "withdrawn before freeze" && *reads == 4 {
			return dbordereffect.CNPGMigrationState{}, dborderowner.ErrDenied
		}
		observed := time.Now()
		return dbordereffect.CNPGMigrationState{Target: target, ObservedAt: observed, FreshUntil: observed.Add(time.Second), ValidUntil: now.Add(3 * time.Minute), ServerLeafDERSHA256: materialDigest("7")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &JobMigrationApproval{Selection: selection, Receipt: raw, Verifier: verifier}
}

func TestMigrationJobBindsPermitBeforePublishingMaterial(t *testing.T) {
	for _, mode := range []string{"accepted", "foreign run", "stale gate", "wrong image", "wrong definition", "wrong spec", "wrong database", "different registration", "same environment", "bad signature", "expired", "wrong digest", "unavailable", "withdrawn at write", "withdrawn before freeze"} {
		t.Run(mode, func(t *testing.T) {
			kube, factory, renderer, q := jobMaterialFixture(t)
			plain, _, err := factory.PrepareJob(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			q.Current.Spec.Components[0].DatabaseMigration = &ioriv1.JobDatabaseMigration{
				EnvironmentId: "ien-0123456789abcdefh", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567",
			}
			if mode == "different registration" {
				q.Current.Spec.Components[0].DatabaseMigration.RegisteredVersion = "initial-1796389931234568"
			}
			if mode == "wrong database" {
				q.Current.Spec.Components[0].DatabaseMigration.RequestId = "another"
			}
			normalized, err := spec.NormalizeV1(q.Current.Spec, spec.Version3)
			if err != nil {
				t.Fatal(err)
			}
			q.Current.Spec = normalized.Spec
			q.Current.SpecDigest = normalized.Digest
			q.DefinitionDigest = normalized.ComponentFingerprints[q.Key.ComponentID]
			q.Current.ComponentFingerprints[0].Fingerprint = q.DefinitionDigest
			if _, _, err = factory.PrepareJob(t.Context(), q); err == nil {
				t.Fatal("migration silently fell back to an ordinary Job")
			}
			var reads, writes, plans int
			permit := testMigrationPermit(t, q, mode, &reads)
			receipt := bytes.Clone(permit.Receipt)
			selection := permit.Selection
			preparer, err := NewJobPreparer(JobPreparationConfig{
				Migration: permit, Material: factory,
				Definitions: testJobDefinitions(func(context.Context, jobledger.Gate, jobledger.Key, string) (controllertarget.JobPlanQuery, error) {
					return q, nil
				}),
				Policy: testJobPolicy(func(_ context.Context, plan *effectreadback.WorkloadPlan) (string, error) {
					if plan.DirectDelivery.JobMigration != selection || !bytes.Equal(plan.JobMigrationApproval, receipt) {
						t.Fatal("permit missing from policy read")
					}
					return materialDigest("7"), nil
				}),
				Write: func(ctx context.Context, _ controllertarget.JobPlanQuery, digest string, cm DeliveryConfigMap, authorize func(context.Context) error) error {
					if err := authorize(ctx); err != nil {
						return err
					}
					writes++
					var config workloaddelivery.FileConfig
					raw := []byte(cm.Data[workloaddelivery.ConfigFileName])
					if err := json.Unmarshal(raw, &config); err != nil || config.Delivery.JobMigration != selection || !config.ApprovedPaths() ||
						bytes.Contains(raw, []byte("signature")) || bytes.Contains(raw, []byte("user:")) || digest == plain.DirectDelivery.MaterialDigest {
						t.Fatal("public material must bind only the decision ID and digest of the migration")
					}
					kube.install(cm)
					return nil
				},
				Plans: testJobPlans(func(ctx context.Context, _ controllertarget.JobPlanQuery, raw json.RawMessage) error {
					plans++
					plan, err := effectreadback.DecodeProtectedJobProfile(raw, plain.Scope, plain.Target, plain.ComponentID)
					if err != nil || plan.DirectDelivery.JobMigration != selection || !bytes.Equal(plan.JobMigrationApproval, receipt) ||
						plan.LaunchPlanDigest == plain.LaunchPlanDigest {
						t.Fatalf("private profile lost migration binding: %v", err)
					}
					launch, err := renderer.Prepare(ctx, q, &deploymentrender.ProtectedJobPlan{Workload: plan, RunKey: q.Key.RunKey, DefinitionDigest: q.DefinitionDigest})
					if err != nil || !bytes.Contains(launch.Plan.PodTemplate, []byte(workloaddelivery.MigrationDatabaseURLEnv)) ||
						!bytes.Contains(launch.Plan.PodTemplate, []byte(workloaddelivery.MigrationDatabaseCAEnv)) {
						t.Fatalf("migration launch not rendered: %v", err)
					}
					return nil
				}),
			})
			if err == nil {
				permit.Receipt[0] ^= 1
				err = preparer.Prepare(t.Context(), q)
			}
			if factory.migration != nil {
				t.Fatal("permit leaked to another run")
			}
			switch mode {
			case "accepted":
				if err != nil || writes != 1 || plans != 1 || reads != 5 {
					t.Fatalf("accepted: %v, reads %d, writes %d, plans %d", err, reads, writes, plans)
				}
			case "withdrawn before freeze":
				if !errors.Is(err, jobledger.ErrDenied) || writes != 1 || plans != 0 {
					t.Fatalf("withdrawal: %v, writes %d, plans %d", err, writes, plans)
				}
			default:
				if err == nil || writes != 0 || plans != 0 || mode == "unavailable" && !errors.Is(err, jobledger.ErrUnavailable) {
					t.Fatalf("unsafe result: %v, writes %d, plans %d", err, writes, plans)
				}
			}
		})
	}
}
