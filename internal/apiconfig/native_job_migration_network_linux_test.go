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
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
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
			Pod: workloadfederation.ApprovalQuery{PodName: pod.Name, PodUID: pod.UID, ProfileID: "test-profile",
				LaunchPlanDigest: digest, MaterialDigest: digest},
			ServiceAccountUID: uid(11), AuditID: uid(identity + 12), ImageDigest: digest, TemplateDigest: digest, SpecDigest: digest},
		AttemptID: uid(identity + 13), Prepare: jobissuance.Receipt{Digest: digest, RecordedAt: now}}
	if !intent.valid() {
		t.Fatal("the authorized test Job and database cannot form a network grant")
	}
	return intent, workloadfederation.JobMigrationHandoff{Witness: intent.Witness, AttemptID: intent.AttemptID,
		Prepare: intent.Prepare, ValidUntil: approval.ExpiresAt}
}

var migrationCNPGInstances = json.RawMessage(`{"metadata":{"name":"iori-cnpg-instances","namespace":"prt-cnpg"},
	"spec":{"podSelector":{"matchLabels":{"cnpg.io/podRole":"instance"}},"policyTypes":["Ingress"],
	"ingress":[{"ports":[{"protocol":"TCP","port":8000}]}]}}`)

func migrationNetworkKubeFixture(t *testing.T, intent cnpgMigrationNetworkIntent) (*cnpgNetworkKubernetes, *cnpgNetworkKubeFixture) {
	t.Helper()
	api, fake := newNetworkKubeFixture(t, intent)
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
	api.timeout = time.Second
	return api, fake
}

// Callers supply intents in decision cursor order.
func migrationNetworkJournalFixture(t *testing.T, intents ...cnpgMigrationNetworkIntent) readMigrationNetworkIntents {
	t.Helper()
	rows := make([]dbordereffect.CNPGMigrationNetworkRow, 0, len(intents))
	for _, intent := range intents {
		raw, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, dbordereffect.CNPGMigrationNetworkRow{DecisionID: intent.Lease.Key.DecisionID, Intent: raw})
	}
	return func(_ context.Context, after string, _ int) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
		if after != "" {
			return nil, nil
		}
		return rows, nil
	}
}

func TestNativeJobMigrationIngressProtectsTheExactLease(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	api, fake := migrationNetworkKubeFixture(t, intent)
	network := newNativeJobMigrationNetwork(api)
	read := migrationNetworkJournalFixture(t, intent)
	var checkErr error
	check := func(_ context.Context, read cnpgMigrationNetworkIntent) error {
		if read != intent {
			t.Fatal("a different lease was observed during reconciliation")
		}
		return checkErr
	}
	network.sweep(t.Context(), read, check, nil)
	if err := network.observations[intent.Lease.Key.DecisionID].err; !errors.Is(err, dborderowner.ErrDenied) || fake.object != nil {
		t.Fatalf("accepted CNPG without its instance ingress isolation policy: %v", err)
	}
	fake.additional = []json.RawMessage{migrationCNPGInstances}
	network.sweep(t.Context(), read, check, nil)
	if err := network.observations[intent.Lease.Key.DecisionID].err; err != nil || fake.object == nil {
		t.Fatalf("failed to reconcile an issued lease: %v", err)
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
	network.sweep(t.Context(), read, check, nil)
	if len(fake.mutations) != 1 || fake.mutations[0] != "POST" {
		t.Fatal("the stored lease was granted more than once")
	}
	var revocations int
	revoke := func(_ context.Context, confirmed cnpgMigrationNetworkIntent) error {
		if confirmed != intent || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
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
		checkErr = step.check
		network.sweep(t.Context(), read, check, revoke)
		if (fake.object != nil) != step.exists || (step.exists && (len(fake.object.Spec.Ingress) > 0) != step.open) ||
			revocations != step.revocations {
			t.Fatalf("unexpected reconciled policy state for %v", step.check)
		}
	}
	checkErr = nil
	network.sweep(t.Context(), read, check, nil)
	fake.additional = []json.RawMessage{migrationCNPGInstances, json.RawMessage(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
		"metadata":{"name":"overlapping","namespace":"prt-cnpg"},"spec":{"podSelector":{},"policyTypes":["Ingress"],
		"ingress":[{"ports":[{"protocol":"TCP","port":5432}]}]}}`)}
	network.sweep(t.Context(), read, check, nil)
	if err := network.observations[intent.Lease.Key.DecisionID].err; !errors.Is(err, dborderowner.ErrDenied) || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatalf("another SQL ingress policy did not close the existing rule: %v", err)
	}
}

func TestNativeJobMigrationNetworkRecoversAfterPrepareAndControllerExit(t *testing.T) {
	intent, handoff := migrationNetworkFixture(t, 0)
	api, fake := migrationNetworkKubeFixture(t, intent)
	fake.additional = []json.RawMessage{migrationCNPGInstances}
	read := migrationNetworkJournalFixture(t, intent)
	// The fixture accepts writes only from the real controller loop, including
	// cleanup. The waiting Prepare requests use unmarked contexts below.
	type controllerKey struct{}
	controller := context.WithValue(t.Context(), controllerKey{}, true)
	wrote := make(chan struct{}, 1)
	fake.write = func(request *http.Request) {
		if request.Context().Value(controllerKey{}) != true {
			t.Error("Prepare issued a Kubernetes mutation")
		}
		if request.Method == http.MethodPost && request.URL.Query().Get("dryRun") == "" {
			select {
			case wrote <- struct{}{}:
			default:
			}
		}
	}

	first := newNativeJobMigrationNetwork(api)
	reading := make(chan struct{})
	stop := first.start(controller, read, func(ctx context.Context, _ cnpgMigrationNetworkIntent) error {
		close(reading)
		<-ctx.Done()
		return ctx.Err()
	}, nil)
	t.Cleanup(stop)
	<-reading
	wait, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	if err := first.wait(wait, intent.Lease, handoff.Witness); !errors.Is(err, workloadfederation.ErrApprovalUnavailable) {
		t.Fatalf("a pending controller was reported ready: %v", err)
	}
	stop()
	if len(fake.mutations) != 0 {
		t.Fatal("a Kubernetes mutation occurred before the controller recovered")
	}

	restarted := newNativeJobMigrationNetwork(api)
	stop = restarted.start(controller, read, func(_ context.Context, got cnpgMigrationNetworkIntent) error {
		if got != intent {
			t.Error("restarted controller used a different Prepare receipt")
			return dborderowner.ErrDenied
		}
		return nil
	}, nil)
	t.Cleanup(stop)
	deadline, finish := context.WithTimeout(t.Context(), 5*time.Second)
	defer finish()
	select {
	case <-wrote:
	case <-deadline.Done():
		t.Fatal("no ingress reconciliation occurred independently of Prepare")
	}
	fake.mu.Lock()
	opened := fake.object != nil && len(fake.object.Spec.Ingress) == 1
	fake.mu.Unlock()
	if !opened {
		t.Fatal("the restarted controller did not install the persisted ingress")
	}

	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- restarted.wait(deadline, intent.Lease, handoff.Witness) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatalf("an exact concurrent waiter did not receive readback: %v", err)
		}
	}
	wrong := handoff.Witness
	wrong.Pod.PodUID = "10000000-0000-4000-8000-000000000010"
	if err := restarted.wait(deadline, intent.Lease, wrong); !errors.Is(err, workloadfederation.ErrApprovalDenied) {
		t.Fatalf("a different Pod used an observed grant: %v", err)
	}
	fake.mu.Lock()
	fake.guardReady = func(ctx context.Context) bool { return ctx.Value(controllerKey{}) == true }
	fake.mu.Unlock()
	if err := restarted.wait(deadline, intent.Lease, handoff.Witness); !errors.Is(err, workloadfederation.ErrApprovalUnavailable) {
		t.Fatalf("Prepare accepted a drifted admission policy after the controller's observation: %v", err)
	}
	stop()
	if !reflect.DeepEqual(fake.mutations, []string{"POST", "PUT"}) || len(fake.object.Spec.Ingress) != 0 {
		t.Fatalf("controller did not open once and close on exit: %v", fake.mutations)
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

func TestNativeJobMigrationNetworkClosesKnownGrantAfterFailedList(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	api, fake := migrationNetworkKubeFixture(t, intent)
	fake.additional = []json.RawMessage{migrationCNPGInstances}
	log := &cnpgNetworkObserverTransport{next: api.client.Transport}
	api.client.Transport = log
	network := newNativeJobMigrationNetwork(api)
	read := migrationNetworkJournalFixture(t, intent)
	check := func(context.Context, cnpgMigrationNetworkIntent) error { return nil }
	network.sweep(t.Context(), read, check, nil)
	if fake.object == nil || len(fake.object.Spec.Ingress) != 1 {
		t.Fatal("missing initial ingress")
	}
	log.failList = true
	unavailable := func(context.Context, string, int) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
		return nil, dborderowner.ErrUnavailable
	}
	network.sweep(t.Context(), unavailable, check, nil)
	if fake.object == nil || len(fake.object.Spec.Ingress) != 0 || network.observations[intent.Lease.Key.DecisionID].err == nil {
		t.Fatal("last known ingress stayed open during partial discovery")
	}
	network.sweep(t.Context(), read, check, nil)
	if len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("reopened without a complete list")
	}
	log.failList = false
	network.sweep(t.Context(), read, check, nil)
	if len(fake.object.Spec.Ingress) != 1 {
		t.Fatal("failed to recover from journal after list recovery")
	}
	network.sweep(t.Context(), unavailable, check, nil)
	if len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("a complete list kept ingress open without a current journal")
	}
}

func TestNativeJobMigrationNetworkClosesExpiredBeforeReadingJournal(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	intent.Lease.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
	api, fake := migrationNetworkKubeFixture(t, intent)
	if err := api.apply(t.Context(), intent, true, false); err != nil {
		t.Fatal(err)
	}
	network := newNativeJobMigrationNetwork(api)
	read := func(context.Context, string, int) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.object != nil {
			t.Error("an expired policy stayed installed while the journal was queried")
		}
		return nil, dborderowner.ErrUnavailable
	}
	network.sweep(t.Context(), read, nil, nil)
	if !reflect.DeepEqual(fake.mutations, []string{"POST", "DELETE"}) {
		t.Fatalf("expired policy mutations: %v", fake.mutations)
	}
}

func TestNativeJobMigrationNetworkClosesOrphanBeforeCheckingRevocation(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	api, fake := migrationNetworkKubeFixture(t, intent)
	if err := api.apply(t.Context(), intent, true, false); err != nil {
		t.Fatal(err)
	}
	network := newNativeJobMigrationNetwork(api)
	assertClosed := func(got cnpgMigrationNetworkIntent) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if got != intent || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
			t.Error("SQL withdrawal did not follow the exact closed policy")
		}
	}
	checks, revocations := 0, 0
	check := func(_ context.Context, got cnpgMigrationNetworkIntent) error {
		assertClosed(got)
		checks++
		return workloadfederation.ErrApprovalDenied
	}
	revoke := func(_ context.Context, got cnpgMigrationNetworkIntent) error {
		assertClosed(got)
		revocations++
		if revocations == 1 {
			return workloadfederation.ErrApprovalUnavailable
		}
		return nil
	}
	read := migrationNetworkJournalFixture(t)
	network.sweep(t.Context(), read, check, revoke)
	if fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("lost the closed policy while SQL revocation was unavailable")
	}
	network.sweep(t.Context(), read, check, revoke)
	if checks != 2 || revocations != 2 || fake.object != nil || !reflect.DeepEqual(fake.mutations, []string{"POST", "PUT", "DELETE"}) {
		t.Fatalf("withdrawal did not recover: checks=%d, revocations=%d, mutations=%v", checks, revocations, fake.mutations)
	}
}

func TestNativeJobMigrationNetworkConfirmsRemovalBeforeReplacement(t *testing.T) {
	previous, _ := migrationNetworkFixture(t, 0)
	wanted := previous
	wanted.AttemptID = "a3000000-0000-4000-8000-000000000053"
	api, fake := migrationNetworkKubeFixture(t, previous)
	fake.additional = []json.RawMessage{migrationCNPGInstances}
	if err := api.apply(t.Context(), previous, true, false); err != nil {
		t.Fatal(err)
	}
	transport := &cnpgNetworkObserverTransport{next: fake, failDelete: true}
	api.client.Transport = transport
	network := newNativeJobMigrationNetwork(api)
	read := migrationNetworkJournalFixture(t, wanted)
	checks := 0
	check := func(_ context.Context, got cnpgMigrationNetworkIntent) error {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		checks++
		if got != wanted || (checks == 1 && fake.object != nil) {
			t.Error("replacement authorization raced removal of the previous receipt")
		}
		return nil
	}
	network.sweep(t.Context(), read, check, nil)
	if checks != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("a failed deletion allowed replacement or left the old ingress open")
	}
	transport.failDelete = false
	network.sweep(t.Context(), read, check, nil)
	if checks != 2 || fake.object == nil || len(fake.object.Spec.Ingress) != 1 ||
		!reflect.DeepEqual(fake.mutations, []string{"POST", "PUT", "DELETE", "POST"}) {
		t.Fatalf("replacement did not recover: checks=%d, mutations=%v", checks, fake.mutations)
	}
}

func TestNativeJobMigrationNetworkReconcilesWhileAnotherDecisionWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slow, _ := migrationNetworkFixture(t, 0)
		fast, _ := migrationNetworkFixture(t, 20)
		api, fake := migrationNetworkKubeFixture(t, fast)
		fake.additional = []json.RawMessage{migrationCNPGInstances}
		api.client.Transport = kindControlPlaneRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == cnpgNetworkPolicyPath+"/"+slow.name() {
				return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader("{}")), ContentLength: 2}, nil
			}
			return fake.RoundTrip(r)
		})
		network := newNativeJobMigrationNetwork(api)
		read := migrationNetworkJournalFixture(t, slow, fast)
		ctx, cancel := context.WithCancel(t.Context())
		done, slowStarted := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			network.sweep(ctx, read, func(ctx context.Context, intent cnpgMigrationNetworkIntent) error {
				if intent == slow {
					close(slowStarted)
					<-ctx.Done()
					return workloadfederation.ErrApprovalUnavailable
				}
				return nil
			}, nil)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()
		select {
		case <-slowStarted:
		default:
			t.Fatal("the slow authorization did not start")
		}
		fake.mu.Lock()
		open := fake.object != nil && len(fake.object.Spec.Ingress) == 1
		fake.mu.Unlock()
		if !open {
			t.Fatal("the fast decision waited for the slow authorization")
		}
	})
}

func TestNativeJobMigrationIngressBatchBoundsAndSerializesWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var batch migrationIngressBatch
		started := make(chan int, 7)
		for index := range 6 {
			var intent cnpgMigrationNetworkIntent
			intent.Lease.Key.DecisionID = fmt.Sprint(index)
			batch.add(intent, func() {
				started <- index
				<-ctx.Done()
			})
			if index == 0 {
				batch.add(intent, func() { started <- 6 })
			}
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			batch.run(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()
		if len(started) != 4 {
			t.Fatalf("expected four active decisions, got %d", len(started))
		}
		for range 4 {
			if index := <-started; index >= 4 {
				t.Fatalf("unrelated pending work or a duplicate decision ran early: %d", index)
			}
		}
		cancel()
		<-done
		if len(started) != 0 {
			t.Fatal("new work started after cancellation")
		}
	})
}
