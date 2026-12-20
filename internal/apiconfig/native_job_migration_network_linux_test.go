//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func migrationNetworkFixture(t *testing.T, identity int) (cnpgMigrationNetworkIntent, workloadfederation.JobMigrationHandoff) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	uid := func(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i) }
	digest := "sha256:" + strings.Repeat("a", 64)
	addr := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	dbScope := dborderowner.Scope{InstallationID: "iori-mvp", Address: addr}
	addr.EnvironmentID = "ien-0123456789abcdefh"
	job := dbordereffect.CNPGMigrationJob{Key: jobledger.Key{InstallationID: "iori-mvp", Address: addr, ComponentID: "migrate", RunKey: "migration.1"},
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: addr},
			Pair: jobledger.Pair{Generation: 2, Revision: 3, TargetsDigest: digest}, ControllerID: "controller", Open: true},
		SpecDigest: digest, DefinitionDigest: digest, ImageDigest: digest}
	db := dbordereffect.CNPGMigrationDatabase{
		Order:             dborderowner.EffectOrder{Key: dborderowner.Key{Scope: dbScope, RequestID: "postgres"}, AttemptID: uid(1), DecisionID: uid(2)},
		Namespace:         dbordereffect.NamespaceTarget{Scope: dbScope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uid(3)},
		Resources:         dborderowner.Resources{ClusterID: "iori-kind", NamespaceUID: uid(3), DatabaseClusterUID: uid(4), DatabaseUID: uid(5), RuntimeRoleUID: uid(6)},
		SourceID:          databaseidentity.SourceID(dbScope.InstallationID, addr.AccountID, addr.ProjectID, addr.ApplicationID, dbScope.Address.EnvironmentID, "postgres"),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute)), SourceRevision: "1", SourceDigest: digest, ProviderPlanDigest: digest,
	}
	target := dbordereffect.CNPGMigrationTarget{Job: job, Database: db}
	approval := dbordereffect.CNPGMigrationApproval{Target: target, SubjectID: "user:usr00000000000000001", DecisionID: uid(identity + 7),
		IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(public, func(_ context.Context, subject string, key jobledger.Key,
		order dborderowner.EffectOrder, version string,
	) (dbordereffect.CNPGMigrationState, error) {
		if subject != approval.SubjectID || key != job.Key || order != db.Order || version != db.RegisteredVersion {
			return dbordereffect.CNPGMigrationState{}, dborderowner.ErrDenied
		}
		observed := time.Now()
		return dbordereffect.CNPGMigrationState{Target: target, ServerLeafDERSHA256: digest, ObservedAt: observed,
			FreshUntil: observed.Add(time.Second), ValidUntil: now.Add(2 * time.Minute)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	run := jobledger.ActiveRunQuery{Gate: job.Gate, Key: job.Key, DefinitionDigest: digest, ChangeDigest: digest, JobUID: uid(identity + 8),
		Slot: jobledger.Slot{ClusterID: "iori-kind", Namespace: addr.AccountID, NamespaceUID: uid(9), Name: jobledger.JobName(job.Key)}}
	pod := dbordereffect.CNPGMigrationPod{Name: "migration-pod", UID: uid(identity + 10)}
	broker, err := dbordereffect.NewCNPGMigrationBroker(verifier,
		func(context.Context, jobledger.Key, dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
			return dbordereffect.CNPGMigrationJobWitness{Run: run, Pod: pod, ServiceAccountUID: uid(11), PodAuditID: uid(identity + 12),
				ImageDigest: digest, AdmittedTemplateDigest: digest, ValidUntil: approval.ExpiresAt}, nil
		}, func(context.Context, dbordereffect.CNPGMigrationDatabase) (dbordereffect.CNPGMigrationMachineTLS, error) {
			return dbordereffect.CNPGMigrationMachineTLS{}, dborderowner.ErrDenied
		})
	if err != nil {
		t.Fatal(err)
	}
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, message)
	key, err := broker.Prepare(t.Context(), approval, signature, pod)
	if err != nil {
		t.Fatal(err)
	}
	selection, _, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	intent := cnpgMigrationNetworkIntent{Lease: dbordereffect.CNPGMigrationLeaseRequest{Key: key, Job: job.Key, ExpiresAt: approval.ExpiresAt},
		Witness: workloadfederation.JobMigrationWitness{Selection: selection, Run: run,
			Pod:               workloadfederation.ApprovalQuery{PodName: pod.Name, PodUID: pod.UID},
			ServiceAccountUID: uid(11), AuditID: uid(identity + 12), ImageDigest: digest, TemplateDigest: digest, SpecDigest: digest},
		AttemptID: uid(identity + 13), Prepare: jobissuance.Receipt{Digest: digest, RecordedAt: now}}
	if !intent.valid() {
		t.Fatal("the authorized test Job and database cannot form a network grant")
	}
	return intent, workloadfederation.JobMigrationHandoff{Witness: intent.Witness, AttemptID: intent.AttemptID,
		Prepare: intent.Prepare, ValidUntil: approval.ExpiresAt}
}

func TestNativeJobMigrationIngressProtectsTheExactLease(t *testing.T) {
	intent, handoff := migrationNetworkFixture(t, 0)
	api, fake := newNetworkKubeFixture(t, intent)
	instances := json.RawMessage(`{"metadata":{"name":"iori-cnpg-instances","namespace":"prt-cnpg"},
		"spec":{"podSelector":{"matchLabels":{"cnpg.io/podRole":"instance"}},"policyTypes":["Ingress"],
		"ingress":[{"ports":[{"protocol":"TCP","port":8000}]}]}}`)
	var spec map[string]any
	if json.Unmarshal(fake.policy, &spec) != nil {
		t.Fatal("read the ordinary policy")
	}
	extra, err := os.ReadFile("../../deploy/iori/files/kind/cnpg-migration-ingress.cel")
	if err != nil {
		t.Fatal(err)
	}
	matcher := spec["matchConditions"].([]any)[0].(map[string]any)
	matcher["expression"] = strings.ReplaceAll(matcher["expression"].(string), "^iori-cnpg-workload-", "^iori-cnpg-(workload|migration)-")
	rule := spec["validations"].([]any)[0].(map[string]any)
	rule["expression"] = "(" + rule["expression"].(string) + ") || (" + strings.ReplaceAll(strings.TrimSpace(string(extra)),
		"@NAMESPACE_UID@", intent.targetNamespaceUID()) + ")"
	fake.policy, err = json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	api.timeout = 3 * time.Second
	network := &nativeJobMigrationNetwork{kube: api}
	if err := network.enable(t.Context(), intent.Lease, handoff); !errors.Is(err, dborderowner.ErrDenied) || fake.object != nil {
		t.Fatalf("accepted CNPG without its instance ingress isolation policy: %v", err)
	}
	fake.additional = []json.RawMessage{instances}
	if err := network.enable(t.Context(), intent.Lease, handoff); err != nil {
		t.Fatal(err)
	}
	p := fake.object.Spec.Ingress[0].From[0]
	if p.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != intent.Lease.Job.Address.AccountID ||
		p.PodSelector.MatchLabels[assignmentWorkloadEnvironmentLabel] != intent.Lease.Job.Address.EnvironmentID ||
		p.PodSelector.MatchLabels[cnpgMigrationJobUIDLabel] != intent.Lease.Key.JobUID ||
		fake.object.Metadata.OwnerReferences[0].UID != intent.Lease.Key.Database.Resources.DatabaseClusterUID {
		t.Fatal("the grant selected another Job or database")
	}
	replacement, _ := migrationNetworkFixture(t, 20)
	if replacement.name() == intent.name() {
		t.Fatal("a replacement Job shared the previous grant")
	}
	if len(fake.mutations) != 1 || fake.mutations[0] != "POST" {
		t.Fatal("a grant needs exactly one write")
	}
	// An authorized retry on the same Pod keeps the original public intent.
	handoff.AttemptID = "10000000-0000-4000-8000-000000000010"
	if err := network.enable(t.Context(), intent.Lease, handoff); err != nil || len(fake.mutations) != 1 {
		t.Fatalf("an exact migration retry rewrote its grant: %v", err)
	}
	var revocations int
	revoke := func(_ context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
		if lease != intent.Lease || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
			t.Fatal("revocation did not follow closing the exact network policy")
		}
		revocations++
		if revocations == 1 {
			return workloadfederation.ErrApprovalUnavailable
		}
		return nil
	}
	for _, step := range []struct {
		check        error
		exists, open bool
		revocations  int
	}{
		{workloadfederation.ErrApprovalUnavailable, true, false, 0},
		{nil, true, true, 0},
		{workloadfederation.ErrApprovalDenied, true, false, 1},
		{workloadfederation.ErrApprovalDenied, false, false, 2},
	} {
		network.sweep(t.Context(), func(_ context.Context, read cnpgMigrationNetworkIntent) error {
			if read != intent {
				t.Fatal("a different lease was observed during reconciliation")
			}
			return step.check
		}, revoke, false)
		if (fake.object != nil) != step.exists || (step.exists && (len(fake.object.Spec.Ingress) > 0) != step.open) ||
			revocations != step.revocations {
			t.Fatalf("unexpected reconciled policy state for %v", step.check)
		}
	}
	if err := network.enable(t.Context(), intent.Lease, handoff); err != nil {
		t.Fatal(err)
	}
	fake.additional = []json.RawMessage{instances, json.RawMessage(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
		"metadata":{"name":"overlapping","namespace":"prt-cnpg"},"spec":{"podSelector":{},"policyTypes":["Ingress"],
		"ingress":[{"ports":[{"protocol":"TCP","port":5432}]}]}}`)}
	if err := network.enable(t.Context(), intent.Lease, handoff); !errors.Is(err, dborderowner.ErrDenied) || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatalf("another SQL ingress policy did not prevent the grant and close its existing rule: %v", err)
	}
}

func TestNativeJobMigrationIngressDetectsAdditiveCNPGPolicy(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	other, _ := migrationNetworkFixture(t, 20)
	for _, tt := range []struct {
		name, rule string
		admit      bool
	}{
		{"operator instance manager", `{"ports":[{"protocol":"TCP","port":8000}]}`, false},
		{"controller primary verification", `{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-iori"}}}],"ports":[{"port":5432}]}`, false},
		{"same namespace capture", `{"from":[{"podSelector":{"matchLabels":{"app":"capture"}}}],"ports":[{"port":5432}]}`, false},
		{"ordinary application grant", `{"from":[{"namespaceSelector":{},"podSelector":{"matchLabels":{"iori.pro-robotech.io/database-network":"ordinary"}}}],"ports":[{"port":5432}]}`, false},
		{"another migration Job", fmt.Sprintf(`{"from":[{"namespaceSelector":{},"podSelector":{"matchLabels":{"batch.kubernetes.io/controller-uid":%q}}}],"ports":[{"port":5432}]}`, other.Lease.Key.JobUID), false},
		{"unrestricted ingress", `{}`, true},
		{"unrestricted PostgreSQL peer", `{"from":[{"namespaceSelector":{}}],"ports":[{"protocol":"TCP","port":5432}]}`, true},
		{"port range and retained UID", fmt.Sprintf(`{"from":[{"namespaceSelector":{},"podSelector":{"matchExpressions":[{"key":"batch.kubernetes.io/controller-uid","operator":"In","values":[%q]}]}}],"ports":[{"port":5430,"endPort":5433}]}`, intent.Lease.Key.JobUID), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var rule cnpgIngressRule
			if err := json.Unmarshal([]byte(tt.rule), &rule); err != nil {
				t.Fatal(err)
			}
			var policy cnpgIngressInspection
			// Another physical cluster is still a CNPG instance.
			policy.Spec.PodSelector.MatchLabels = map[string]string{"cnpg.io/cluster": "different", "cnpg.io/podRole": "instance"}
			policy.Spec.Ingress = []cnpgIngressRule{rule}
			if got := policy.couldAdmitMigration(intent); got != tt.admit {
				t.Fatalf("effective ingress: got %v, want %v", got, tt.admit)
			}
		})
	}
}
