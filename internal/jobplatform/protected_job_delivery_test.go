// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestProtectedJobDeliveryReadsVerifiedPrivateProfileOnlyForDeliveryPeers(t *testing.T) {
	query, renderer, profile := jobDeliveryFixture(t)
	gate, key := query.Gate, query.Key
	target := &deliveryTargetFixture{gate: gate}
	address := gate.Scope.Address
	current := &ioriv1.ControllerTarget{PlanState: "usable", Current: query.Current, ProtectedTargetsDigest: gate.Pair.TargetsDigest,
		Target: &ioriv1.ControllerTargetSummary{Generation: gate.Pair.Generation, Revision: proto.Int64(gate.Pair.Revision), Mode: "active",
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: gate.Scope.TargetID}},
	}
	target.current.Store(current)
	definitions, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{Scope: gate.Scope,
		ControllerID: gate.ControllerID, ClusterID: "cluster", NamespaceUID: "namespace-uid", Targets: target})
	if err != nil {
		t.Fatal(err)
	}
	const (
		readerURI    = "spiffe://test.example/jobs/read"
		publisherURI = "spiffe://test.example/jobs/publish"
		brokerURI    = "spiffe://test.example/delivery/broker"
		guardURI     = "spiffe://test.example/delivery/guard"
	)
	var checks atomic.Int64
	var changeAfterLookup atomic.Bool
	plans := &deliveryPlanFixture{afterRead: func() {
		if changeAfterLookup.Load() {
			updated := proto.CloneOf(current)
			updated.Target.Mode = "pending_barrier"
			target.current.Store(updated)
		}
	}}
	cfg := ProtectedPlanOwnerConfig{
		Scope: gate.Scope, ControllerID: gate.ControllerID, ComponentID: key.ComponentID,
		ReaderURI: readerURI, PublisherURI: publisherURI, DeliveryReaderURIs: []string{brokerURI, guardURI},
		KubernetesVersion: ProtectedJobTemplateKubernetesVersion, Timeout: time.Second, Definitions: definitions, Plans: plans, Renderer: renderer,
		Material: func(_ context.Context, p *effectreadback.WorkloadPlan) (bool, error) {
			checks.Add(1)
			if p.ProfileID != "once" || p.Scope.Address != address || p.Target.Kind != "jobs" || p.ComponentID != key.ComponentID ||
				p.ACLDigest != jobDigest || len(p.Render) != 1 || int64(p.Render[0].VaultKVVersion) != 7 || p.Render[0].DatabaseBindingDigest != testManifest {
				t.Error("material verifier did not receive the exact scoped profile")
				return false, nil
			}
			return true, nil
		},
	}
	reader, publisher, err := NewProtectedPlanOwner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	makeClient := func(peer string, scope jobledger.Scope) *ProtectedJobDeliveryClient {
		t.Helper()
		configuration := ProtectedJobDeliveryClientConfig{Scope: scope, ControllerID: gate.ControllerID, ComponentID: key.ComponentID,
			Owner: authorityHandlerConfig(t, ownerPeer, peer, ProtectedJobDeliveryPath, reader)}
		client, err := NewProtectedJobDeliveryClient(configuration)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return client
	}
	broker := makeClient(brokerURI, gate.Scope)
	assertFailure := func(client *ProtectedJobDeliveryClient, want error) {
		t.Helper()
		got, err := client.ReadCurrentJobDelivery(t.Context())
		if got != nil || !errors.Is(err, want) {
			t.Fatalf("expected a closed delivery read (%v), got approval=%v error=%v", want, got != nil, err)
		}
	}
	assertFailure(broker, jobledger.ErrDenied)
	publisherClient := authorityHandlerClient(t, ownerPeer, publisherURI, ProtectedPlanPublishPath, true, publisher)
	if err := publisherClient.PublishProtectedPlan(t.Context(), query, profile); err != nil {
		t.Fatal(err)
	}
	saved := plans.saved.Load()
	if saved == nil || !bytes.Equal(saved.DeliveryProfile, profile) {
		t.Fatal("publication omitted or changed the profile it verified")
	}
	guard := makeClient(guardURI, gate.Scope)
	for _, client := range []*ProtectedJobDeliveryClient{broker, guard} {
		got, err := client.ReadCurrentJobDelivery(t.Context())
		wantRun := jobledger.ActiveRunQuery{Gate: gate, Key: key, DefinitionDigest: query.DefinitionDigest,
			ChangeDigest: saved.ChangeDigest, Slot: saved.Plan.Slot}
		if err != nil || got == nil || got.Run != wantRun || got.ImageDigest != jobDigest || got.ManifestDigest != testManifest ||
			!bytes.Equal(got.PodTemplate, saved.Plan.PodTemplate) || got.Profile.ACLDigest != jobDigest ||
			len(got.Profile.Render) != 1 || int64(got.Profile.Render[0].VaultKVVersion) != 7 || got.Profile.Render[0].DatabaseBindingDigest != testManifest {
			t.Fatalf("delivery did not return the exact saved seal and metadata: %v", err)
		}
	}
	if checks.Load() != 1 {
		t.Fatalf("expected only publication to check material at the plan owner, got %d checks", checks.Load())
	}

	regular := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPath, true, reader)
	input, _, _ := makePlanInput(query)
	if result, err := regular.read(t.Context(), readProtectedPlan, input, true); err != nil ||
		bytes.Contains(result.Data, []byte(`"profile":`)) || bytes.Contains(result.Data, []byte("iori/data/database")) || bytes.Contains(result.Data, []byte("databaseBindingDigest")) {
		t.Fatalf("ordinary Job reader returned private delivery metadata: %v", err)
	}
	for _, peer := range []string{readerURI, publisherURI} {
		assertFailure(makeClient(peer, gate.Scope), jobledger.ErrUnavailable)
	}
	wrongReader := authorityHandlerClient(t, ownerPeer, brokerURI, ProtectedPlanPath, true, reader)
	if _, err := wrongReader.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("delivery reader acquired ordinary plan authority: %v", err)
	}
	wrongPublisher := authorityHandlerClient(t, ownerPeer, guardURI, ProtectedPlanPublishPath, true, publisher)
	if err := wrongPublisher.PublishProtectedPlan(t.Context(), query, profile); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("delivery reader acquired publication authority: %v", err)
	}
	before := target.reads.Load()
	wrongScope := gate.Scope
	wrongScope.TargetID = "other-jobs-target"
	assertFailure(makeClient(brokerURI, wrongScope), jobledger.ErrDenied)
	forged := struct {
		protectedJobDeliverySelection
		RunKey string `json:"runKey"`
	}{broker.selection, "other-run"}
	if _, err := broker.client.read(t.Context(), readProtectedJobDelivery, forged, true); !errors.Is(err, jobledger.ErrDenied) || target.reads.Load() != before {
		t.Fatalf("caller was able to select a run or a different target: %v", err)
	}

	plans.failRead.Store(true)
	assertFailure(guard, jobledger.ErrUnavailable)
	plans.failRead.Store(false)
	legacy := *saved
	legacy.DeliveryProfile = nil
	plans.saved.Store(&legacy)
	assertFailure(guard, jobledger.ErrDenied)
	plans.saved.Store(saved)
	changeAfterLookup.Store(true)
	assertFailure(guard, jobledger.ErrDenied)
}

type deliveryTargetFixture struct {
	gate    jobledger.Gate
	current atomic.Pointer[ioriv1.ControllerTarget]
	reads   atomic.Int64
}

func (f *deliveryTargetFixture) BoundController() (string, string) {
	return f.gate.ControllerID, f.gate.Scope.Address.AccountID
}

func (f *deliveryTargetFixture) GetTarget(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if environment != f.gate.Scope.Address.EnvironmentID {
		return nil, jobledger.ErrInvalid
	}
	f.reads.Add(1)
	return f.current.Load(), nil
}

type deliveryPlanFixture struct {
	saved     atomic.Pointer[workloadplans.ApprovedJobPlan]
	failRead  atomic.Bool
	afterRead func()
}

func (f *deliveryPlanFixture) FindApprovedJobPlan(_ context.Context, selection workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error) {
	if f.failRead.Load() {
		return nil, jobledger.ErrUnavailable
	}
	if record := f.saved.Load(); record != nil && record.Selection == selection {
		f.afterRead()
		return record, nil
	}
	return nil, nil
}

func (f *deliveryPlanFixture) PutApprovedJobPlan(_ context.Context, record workloadplans.ApprovedJobPlan) (workloadplans.ApprovedJobPlan, error) {
	f.saved.Store(&record)
	return record, nil
}

type deliveryImageFixture struct{ image registry.LaunchImage }

func (f deliveryImageFixture) ReadLaunchImage(context.Context, string, string) (registry.LaunchImage, error) {
	return f.image, nil
}

func jobDeliveryFixture(t *testing.T) (controllertarget.JobPlanQuery, *deploymentrender.JobRenderer, json.RawMessage) {
	t.Helper()
	query, _ := testQuery(t)
	component := query.Current.Spec.Components[0]
	component.Bindings = []*ioriv1.EnvBinding{{Kind: "database", EnvName: "DATABASE_URL", Key: "url",
		Ref: &ioriv1.ExternalRef{Id: "db-example", Version: "5"}}}
	normalized, err := spec.NormalizeV1(query.Current.Spec, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	query.Current.Spec, query.Current.SpecDigest = normalized.Spec, normalized.Digest
	query.DefinitionDigest = normalized.ComponentFingerprints[query.Key.ComponentID]
	query.Current.ComponentFingerprints[0].Fingerprint = query.DefinitionDigest
	image := registry.LaunchImage{Reference: jobImage, Platform: "linux/amd64", ManifestDigest: testManifest,
		Config: []byte(`{"config":{"Cmd":["<value>",""]}}`)}
	image.ConfigDigest = sha256Digest(image.Config)
	render := deploymentrender.JobRendererConfig{Scope: query.Gate.Scope, ControllerID: query.Gate.ControllerID,
		ComponentID: query.Key.ComponentID, ClusterID: "cluster", NamespaceUID: "namespace-uid", ServiceAccountUID: "service-account-uid",
		PodCreator: "system:serviceaccount:kube-system:job-controller", CarrierImage: "registry.example/team/carrier@" + jobDigest,
		RuntimeClassName: "protected", RunAsUser: 10001, RunAsGroup: 10001, Labels: map[string]string{"iori": "managed"},
		ImageSource: deliveryImageFixture{image}}
	renderer, err := deploymentrender.NewJobRenderer(render)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, component.Command, component.Args)
	if err != nil {
		t.Fatal(err)
	}
	bindings := []effectreadback.WorkloadRenderBinding{{Slot: "DATABASE_URL", EnvName: "DATABASE_URL", Key: "url", FileName: "database.json",
		VaultDataPath: "iori/data/database/db-example/5", VaultKVVersion: 7, DatabaseBindingDigest: testManifest}}
	direct := effectreadback.DirectDeliveryPlan{ConfigMap: "once-config", MaterialDigest: jobDigest,
		SubjectTokenAudience: "https://delivery.example/once", FederationTokenAudience: "https://iam.example"}
	vaultAudience := "https://vault.example"
	planDigest, err := deploymentrender.ProtectedJobLaunchPlanDigest(query, image, render.CarrierImage, bindings, argv, direct, vaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := json.Marshal(map[string]any{
		"profileId": "once", "profileDigest": jobDigest, "launchPlanDigest": planDigest, "aclDigest": jobDigest,
		"clusterId": render.ClusterID, "namespaceUid": render.NamespaceUID, "serviceAccountUid": render.ServiceAccountUID,
		"directDelivery": direct, "vaultAudience": vaultAudience, "render": bindings,
		"bindings": []map[string]string{{"kind": "database", "id": "db-example", "version": "5", "slot": "DATABASE_URL"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return query, renderer, profile
}
