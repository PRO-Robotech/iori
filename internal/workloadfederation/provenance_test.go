// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadApprovalRefusesAnotherVaultEndpoint(t *testing.T) {
	approval := brokerApproval()
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", Namespace: approval.Scope.VaultNamespace,
		KVMount: "apps", AuthMode: vaultkv.AuthProtectedOAuth}
	observer := &ApprovalObserver{cfg: ApprovalObserverConfig{Vault: endpoint}}
	request := workloadgrant.Request{Approval: approval, Endpoint: endpoint, AttemptID: brokerUID("8")}
	request.Endpoint.KVMount = "provider"
	allowed, err := observer.ConfirmWorkloadRead(t.Context(), request, approval.Query.MaterialDigest)
	if err != nil || allowed {
		t.Fatal("configuration for a different Vault mount was accepted")
	}
}

func TestWorkloadRouteUsesCanonicalObservationAndExactGuardMount(t *testing.T) {
	approval := brokerApproval()
	primary := vaultkv.Endpoint{Origin: "https://vault.test", Namespace: approval.Scope.VaultNamespace,
		KVMount: "apps", AuthMode: vaultkv.AuthProtectedOAuth}
	guard := primary
	guard.KVMount = "provider/db"
	ref := workloaddelivery.Reference{Path: "provider/db/data/tenant/ready", Version: "1"}
	pin := provenanceDigest("7")
	observation := &routeObservationFixture{ApprovalObserver: &ApprovalObserver{cfg: ApprovalObserverConfig{Vault: primary}},
		approval: DeliveryApproval{Approval: approval, Bindings: []workloaddelivery.Binding{
			{Reference: ref, Kind: "database", Key: "url", FileName: "url", DatabaseBindingDigest: pin},
			{Reference: workloaddelivery.Reference{Path: "apps/data/tenant/ready", Version: "1"}, Kind: "config", Key: "url", FileName: "other"},
		}}}
	route, err := NewWorkloadRouteObserver(guard, observation)
	if err != nil {
		t.Fatal(err)
	}
	request := workloadgrant.Request{Approval: approval, Endpoint: guard, AttemptID: brokerUID("8"), Reference: ref,
		Keys: []string{"url"}, DatabaseBindingDigests: []string{pin}}
	for _, tc := range []struct {
		name    string
		change  func(*workloadgrant.Request)
		allowed bool
		observe bool
	}{
		{name: "approved provider version", allowed: true, observe: true},
		{name: "proof for observation mount", change: func(r *workloadgrant.Request) { r.Endpoint = primary }},
		{name: "other mount in proof path", change: func(r *workloadgrant.Request) { r.Reference.Path = "apps/data/tenant/ready" }},
		{name: "other version on provider mount", change: func(r *workloadgrant.Request) { r.Reference.Version = "16" }, observe: true},
		{name: "unselected key", change: func(r *workloadgrant.Request) { r.Keys = []string{"password"} }, observe: true},
		{name: "missing database pin", change: func(r *workloadgrant.Request) { r.DatabaseBindingDigests = nil }, observe: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := request
			if tc.change != nil {
				tc.change(&attempt)
			}
			observation.observed = false
			allowed, err := route.ConfirmWorkloadRead(t.Context(), attempt, approval.Query.MaterialDigest)
			if err != nil || allowed != tc.allowed || observation.observed != tc.observe {
				t.Fatalf("guard allowed=%t observed=%t err=%v", allowed, observation.observed, err)
			}
		})
	}
	for _, foreign := range []vaultkv.Endpoint{
		{Origin: "https://foreign.test", Namespace: primary.Namespace, KVMount: guard.KVMount, AuthMode: primary.AuthMode},
		{Origin: primary.Origin, Namespace: "foreign", KVMount: guard.KVMount, AuthMode: primary.AuthMode},
	} {
		if _, err := NewWorkloadRouteObserver(foreign, observation); err == nil {
			t.Fatal("accepted a guard outside the canonical Vault trust boundary")
		}
	}
}

type routeObservationFixture struct {
	*ApprovalObserver
	approval DeliveryApproval
	observed bool
}

func (f *routeObservationFixture) ObserveDelivery(_ context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
	f.observed = true
	if query != f.approval.Query {
		return nil, nil
	}
	return &f.approval, nil
}

func TestApprovalObserverChecksExactPendingPodAndCurrentAccess(t *testing.T) {
	for _, tc := range []struct {
		name        string
		change      func(*provenanceFixture)
		unavailable bool
	}{
		{name: "approved pending Pod"},
		{name: "caller picks another profile", change: func(f *provenanceFixture) { f.query.ProfileID = "profile-older" }},
		{name: "caller picks another material", change: func(f *provenanceFixture) { f.query.MaterialDigest = provenanceDigest("8") }},
		{name: "legacy plan without federation audience", change: func(f *provenanceFixture) { f.plan.DirectDelivery.FederationTokenAudience = "" }},
		{name: "foreign sealed federation audience", change: func(f *provenanceFixture) {
			f.plan.DirectDelivery.FederationTokenAudience = "https://other-issuer.test"
		}},
		{name: "Pod name reused with another UID", change: func(f *provenanceFixture) { f.query.PodUID = brokerUID("9") }},
		{name: "SA recreated", change: func(f *provenanceFixture) { f.serviceAccountUID = brokerUID("9") }},
		{name: "namespace recreated", change: func(f *provenanceFixture) { f.namespaceUID = brokerUID("9") }},
		{name: "foreign ReplicaSet ancestry", change: func(f *provenanceFixture) { f.replicaSetParentUID = brokerUID("9") }},
		{name: "unscoped CREATE audit", change: func(f *provenanceFixture) { f.unscopedAudit = true }},
		{name: "audit outage", change: func(f *provenanceFixture) { f.auditUnavailable = true }, unavailable: true},
		{name: "audited but unapproved app image", change: func(f *provenanceFixture) { f.unapprovedImage = true }},
		{name: "opening fence unavailable", change: func(f *provenanceFixture) {
			f.beforeFence = func(context.Context) error { return errors.New("fence unavailable") }
		}, unavailable: true},
		{name: "applied ACL differs from approval", change: func(f *provenanceFixture) { f.projectionMismatch = true }},
		{name: "foreign applied ACL scope", change: func(f *provenanceFixture) { f.foreignProjection = true }},
		{name: "ACL projection advances during native proof", change: func(f *provenanceFixture) { f.projectionChanges = true }},
		{name: "fence inventory changes during native proof", change: func(f *provenanceFixture) { f.fenceChanges = true }},
		{name: "target handoff during native proof", change: func(f *provenanceFixture) { f.targetChanges = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newProvenanceFixture(t)
			if tc.change != nil {
				tc.change(fixture)
			}
			observer, err := NewApprovalObserver(fixture.config(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveDelivery(t.Context(), fixture.query)
			if tc.change != nil {
				if got != nil || tc.unavailable && !errors.Is(err, ErrApprovalUnavailable) || !tc.unavailable && err != nil {
					t.Fatalf("contradicted approval returned %#v, error = %v", got, err)
				}
				return
			}
			if err != nil || got == nil {
				t.Fatalf("pending Pod could not be approved: %v", err)
			}
			want := []workloaddelivery.Binding{{Reference: workloaddelivery.Reference{Path: "iori/data/config/mode/2", Version: "1"},
				Kind: "config", Key: "mode", FileName: "mode.json"}}
			if got.Scope.AccountID != fixture.key.Address.AccountID || got.Scope.ApplicationID != fixture.key.Address.ApplicationID ||
				got.Scope.ClusterID != "cluster-a" || got.Scope.NamespaceUID != brokerUID("2") || got.Scope.ServiceAccountUID != brokerUID("3") ||
				got.Query != fixture.query || got.PodOwnerUID != brokerUID("5") || got.RootControllerUID != brokerUID("8") ||
				got.AuditID != brokerUID("4") || got.Projection != fixture.projection || got.FenceInventoryDigest != provenanceDigest("7") ||
				got.ProtectedTargetsDigest != fixture.target.ProtectedTargetsDigest || !reflect.DeepEqual(got.Bindings, want) ||
				fixture.fenceReads != 2 || fixture.projectionReads != 2 {
				t.Fatalf("approved Pod did not return exact trusted evidence: %#v", got)
			}
			got.Bindings[0].Key = "tampered"
			again, err := observer.ObserveDelivery(t.Context(), fixture.query)
			if err != nil || again == nil || again.Approval != got.Approval || !reflect.DeepEqual(again.Bindings, want) ||
				fixture.fenceReads != 4 || fixture.projectionReads != 4 {
				t.Fatalf("approval did not re-read the plan and ACL: %#v, error = %v", again, err)
			}
		})
	}
}

func TestApprovalObserverOverlapsOpeningRenderAndFence(t *testing.T) {
	fixture := newProvenanceFixture(t)
	renderStarted, fenceStarted := make(chan struct{}), make(chan struct{})
	awaitOtherRead := func(started chan<- struct{}, other <-chan struct{}) func(context.Context) error {
		return func(ctx context.Context) error {
			close(started)
			select {
			case <-other:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	fixture.images.beforeRead = awaitOtherRead(renderStarted, fenceStarted)
	fixture.beforeFence = awaitOtherRead(fenceStarted, renderStarted)
	observer, err := NewApprovalObserver(fixture.config(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	approved, err := observer.ObserveDelivery(ctx, fixture.query)
	if err != nil || approved == nil || fixture.fenceReads != 2 || fixture.projectionReads != 2 {
		t.Fatalf("opening render and fence must overlap before both projection reads, got %v (fences: %d, projections: %d)",
			err, fixture.fenceReads, fixture.projectionReads)
	}
}

func TestApprovalObserverRequiresInstalledRootAndTrustedSources(t *testing.T) {
	fixture := newProvenanceFixture(t)
	cfg := fixture.config(t)
	cfg.Kubernetes.Deployment = nil
	if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("reader without pinned Deployment was accepted: %v", err)
	}
	cfg = fixture.config(t)
	cfg.Audit = (provenanceAuditRead)(nil)
	if _, err := NewApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("reader without audit source was accepted: %v", err)
	}
}

type provenanceFixture struct {
	key                                                                                   workloadfence.Key
	target                                                                                *ioriv1.ControllerTarget
	plan                                                                                  *effectreadback.WorkloadPlan
	query                                                                                 ApprovalQuery
	renderer                                                                              *deploymentrender.Renderer
	images                                                                                *provenanceImageSource
	beforeFence                                                                           func(context.Context) error
	onKubeRead                                                                            func(string)
	pod                                                                                   map[string]any
	labels                                                                                map[string]string
	projection                                                                            vaultgrant.AppliedProjection
	namespaceUID, serviceAccountUID                                                       string
	replicaSetParentUID                                                                   string
	unscopedAudit, unapprovedImage                                                        bool
	auditUnavailable                                                                      bool
	forbidPodList, podDeleting                                                            bool
	projectionMismatch, foreignProjection, projectionChanges, fenceChanges, targetChanges bool
	projectionReads, fenceReads                                                           int
}

func newProvenanceFixture(t *testing.T) *provenanceFixture {
	t.Helper()
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	key := workloadfence.Key{InstallationID: "install-a", OwnerID: "owner-a", Address: address, TargetID: "worker-blue"}
	slot := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	_, protected, _ := store.CanonicalFenceTargets([]store.FenceTarget{slot})
	image := registry.LaunchImage{Reference: "registry.test/apps/worker@" + provenanceDigest("1"), Platform: "linux/amd64",
		ManifestDigest: provenanceDigest("1"), Config: []byte(`{"config":{"Entrypoint":["/worker"]}}`)}
	image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config))
	images := &provenanceImageSource{image: image}
	labels := map[string]string{"component": "worker", "slot": "blue"}
	renderCfg := deploymentrender.Config{Key: key, ComponentID: "worker", RuntimeClassName: "guarded",
		ReadOnlyRootFilesystem: true, RunAsUser: 10001, RunAsGroup: 10002, ServiceAccountUID: brokerUID("3"),
		Object: workloadfence.Object{Namespace: address.AccountID, NamespaceUID: brokerUID("2"), ClusterID: "cluster-a", Name: "worker-blue", UID: brokerUID("8")},
		Labels: labels, CarrierImage: "registry.test/tools/launcher@" + provenanceDigest("2"), ImageSource: images}
	renderer, err := deploymentrender.New(renderCfg)
	if err != nil {
		t.Fatal(err)
	}
	application := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{ComponentId: "worker", Image: image.Reference,
		Kind: "worker", Replicas: proto.Int32(1), Bindings: []*ioriv1.EnvBinding{{Kind: "config", EnvName: "MODE",
			Ref: &ioriv1.ExternalRef{Id: "icf-0123456789abcdefg", Version: "2"}, Key: "mode"}}}}}
	normalized, err := spec.NormalizeV1(application, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	target := &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 7, Revision: proto.Int64(11),
		Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID,
			EnvironmentId: address.EnvironmentID}}, PlanState: "usable", ProtectedTargetsDigest: protected,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: slot.Kind, TargetId: slot.TargetID}},
		Current:          &ioriv1.SpecSnapshot{Revision: 11, NormalizationVersion: spec.Version3, Spec: application, SpecDigest: normalized.Digest}}
	plan := &effectreadback.WorkloadPlan{Scope: statusevidence.Scope{Address: address, AssignmentGeneration: 7, SpecRevision: 11, ProtectedTargetsDigest: protected},
		Target: slot, ComponentID: "worker", ProfileID: "profile-11", ClusterID: "cluster-a", NamespaceUID: brokerUID("2"),
		ServiceAccountUID: brokerUID("3"), VaultAudience: "urn:vault:workload", ACLDigest: provenanceDigest("3"), ProfileDigest: provenanceDigest("4"),
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "worker-delivery-11", MaterialDigest: provenanceDigest("5"),
			SubjectTokenAudience: "urn:iori:profile:11", FederationTokenAudience: provenanceFederationIssuer},
		Bindings: []statusevidence.Binding{{Kind: "config", ID: "icf-0123456789abcdefg", Version: "2", Slot: "MODE"}},
		Render: []effectreadback.WorkloadRenderBinding{{Slot: "MODE", EnvName: "MODE", VaultDataPath: "iori/data/config/mode/2", VaultKVVersion: 1,
			Key: "mode", FileName: "mode.json"}}}
	plan.LaunchPlanDigest, err = deploymentrender.FederatedLaunchPlanDigest(image, renderCfg.CarrierImage, plan.Render, []string{"/worker"}, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	query := ApprovalQuery{PodName: "worker-blue-b28f-xyz", PodUID: brokerUID("1"), ProfileID: plan.ProfileID,
		LaunchPlanDigest: plan.LaunchPlanDigest, MaterialDigest: plan.DirectDelivery.MaterialDigest}
	change, err := renderer.Render(t.Context(), key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	pod["kind"], pod["apiVersion"] = "Pod", "v1"
	metadata := pod["metadata"].(map[string]any)
	metadata["name"], metadata["namespace"], metadata["uid"], metadata["resourceVersion"] = query.PodName, address.AccountID, query.PodUID, "40"
	metadata["ownerReferences"] = []any{provenanceOwner("ReplicaSet", "worker-blue-b28f", brokerUID("5"))}
	provenanceAdmit(t, pod, renderCfg.CarrierImage, launchadmission.DirectApproval{Namespace: address.AccountID, ServiceAccount: address.ApplicationID,
		ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest, AssignmentGeneration: "7", Revision: "11",
		ConfigMap: plan.DirectDelivery.ConfigMap, MaterialDigest: query.MaterialDigest, SubjectTokenAudience: plan.DirectDelivery.SubjectTokenAudience,
		FederationTokenAudience: provenanceFederationIssuer, VaultAudience: plan.VaultAudience,
		ApplicationImage: image.Reference, ApplicationArgs: []string{"--value-file", "MODE=1:" + workloaddelivery.OutputDirectory + "/mode.json", "--", "/worker"},
		RuntimeClassName: "guarded", RunAsUser: 10001, RunAsGroup: 10002})
	pod["status"] = map[string]any{"phase": "Pending"}
	return &provenanceFixture{key: key, target: target, plan: plan, query: query, renderer: renderer, images: images, pod: pod, labels: labels,
		projection:   vaultgrant.AppliedProjection{Revision: "17", Digest: provenanceDigest("6")},
		namespaceUID: brokerUID("2"), serviceAccountUID: brokerUID("3"), replicaSetParentUID: brokerUID("8")}
}

const provenanceWebhook = "validate.launcher.iori.example"
const provenanceCreator = "system:serviceaccount:kube-system:replicaset-controller"
const provenanceFederationIssuer = "https://kaname.test"

func (f *provenanceFixture) config(t *testing.T) ApprovalObserverConfig {
	t.Helper()
	address := f.key.Address
	pod := f.pod
	if f.unapprovedImage {
		pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = "registry.test/apps/foreign@" + provenanceDigest("9")
	}
	podRaw, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	birth, err := podshape.FinalCreate(podRaw)
	if err != nil {
		t.Fatal(err)
	}
	metadata := pod["metadata"].(map[string]any)
	if f.podDeleting {
		metadata["deletionTimestamp"] = "2026-12-06T12:30:00Z"
	}
	podName := metadata["name"].(string)
	podList := "/api/v1/namespaces/" + address.AccountID + "/pods"
	apps := "/apis/apps/v1/namespaces/" + address.AccountID
	annotation := podshape.AuditAnnotationKeyForPod(brokerUID("1"))
	if f.unscopedAudit {
		annotation = podshape.AuditAnnotationKey
	}
	event := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","stage":"ResponseComplete","verb":"create",
		"auditID":%q,"requestURI":%q,"requestReceivedTimestamp":"2026-12-06T12:00:00Z","stageTimestamp":"2026-12-06T12:00:01Z",
		"user":{"username":%q},"objectRef":{"resource":"pods","namespace":%q},"responseStatus":{"code":201},"annotations":{%q:%q}}`,
		brokerUID("4"), podList, provenanceCreator, address.AccountID, provenanceWebhook+"/"+annotation, birth)
	resource := func(kind, version, name, namespace, uid string, owners ...any) map[string]any {
		metadata := map[string]any{"name": name, "uid": uid, "resourceVersion": "21"}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		if len(owners) != 0 {
			metadata["ownerReferences"] = owners
		}
		return map[string]any{"kind": kind, "apiVersion": version, "metadata": metadata}
	}
	deployment := resource("Deployment", "apps/v1", "worker-blue", address.AccountID, brokerUID("8"))
	deployment["spec"] = map[string]any{"selector": map[string]any{"matchLabels": f.labels}}
	responses := map[string]any{
		podList:                 map[string]any{"kind": "PodList", "apiVersion": "v1", "metadata": map[string]string{"resourceVersion": "90"}, "items": []any{pod}},
		podList + "/" + podName: pod,
		"/api/v1/namespaces/" + address.AccountID:                                               resource("Namespace", "v1", address.AccountID, "", f.namespaceUID),
		"/api/v1/namespaces/" + address.AccountID + "/serviceaccounts/" + address.ApplicationID: resource("ServiceAccount", "v1", address.ApplicationID, address.AccountID, f.serviceAccountUID),
		apps + "/deployments/worker-blue":                                                       deployment,
		apps + "/replicasets/worker-blue-b28f": resource("ReplicaSet", "apps/v1", "worker-blue-b28f", address.AccountID, brokerUID("5"),
			provenanceOwner("Deployment", "worker-blue", f.replicaSetParentUID)),
	}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.onKubeRead != nil {
			f.onKubeRead(r.URL.Path)
		}
		response, exists := responses[r.URL.Path]
		if !exists || (f.forbidPodList && r.URL.Path == podList) || r.Header.Get("Authorization") != "Bearer read-only-kube" {
			t.Errorf("unexpected Kubernetes request %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(api.Close)
	roots := x509.NewCertPool()
	roots.AddCert(api.Certificate())
	return ApprovalObserverConfig{
		Key: f.key, ClusterID: "cluster-a", ComponentID: "worker", ServiceAccountID: "sva-a", ClientID: "federation-key-a",
		FederationTokenAudience: provenanceFederationIssuer,
		Vault:                   vaultkv.Endpoint{Origin: "https://vault.test", Namespace: "site-a", KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth},
		Kubernetes: kubeobserve.PodProvenanceConfig{NamespaceUID: kubeobserve.UID(brokerUID("2")), Config: kubeobserve.Config{
			Origin: api.URL, RootCAs: roots, Namespace: address.AccountID, MatchLabels: f.labels, Timeout: 3 * time.Second,
			Credentials: func(context.Context) (string, error) { return "read-only-kube", nil }},
			Deployment: &kubeobserve.DeploymentProvenancePin{Name: "worker-blue", UID: kubeobserve.UID(brokerUID("8")),
				ServiceAccountName: address.ApplicationID, ServiceAccountUID: kubeobserve.UID(brokerUID("3"))}},
		Renderer: f.renderer, Authority: f, Targets: f, Fence: f, Projection: f, AuditWebhook: provenanceWebhook, PodCreator: provenanceCreator,
		Audit: provenanceAuditRead(func(_ context.Context, uid kubeobserve.UID) ([]byte, error) {
			if uid != kubeobserve.UID(brokerUID("1")) {
				t.Fatalf("audit received foreign Pod UID: %q", uid)
			}
			if f.auditUnavailable {
				return nil, errors.New("audit unavailable")
			}
			return []byte(event), nil
		}),
	}
}

func (f *provenanceFixture) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, componentID, hint string,
	observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	if key != f.key || componentID != "worker" || hint != "" {
		return errors.New("caller influenced active profile lookup")
	}
	return observe(ctx, f.target, f.plan)
}

func (f *provenanceFixture) GetTarget(_ context.Context, _ string) (*ioriv1.ControllerTarget, error) {
	if f.targetChanges {
		changed := proto.CloneOf(f.target)
		changed.Target.Generation++
		return changed, nil
	}
	return f.target, nil
}

func (f *provenanceFixture) ReadWorkloadFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	f.fenceReads++
	if query.Scope != f.plan.Scope || query.Target != f.plan.Target || query.InstallationID != f.key.InstallationID {
		return effectreadback.WorkloadFenceObservation{}, errors.New("foreign fence query")
	}
	if f.fenceReads == 1 && f.beforeFence != nil {
		if err := f.beforeFence(ctx); err != nil {
			return effectreadback.WorkloadFenceObservation{}, err
		}
	}
	digest := provenanceDigest("7")
	if f.fenceChanges && f.fenceReads == 2 {
		digest = provenanceDigest("8")
	}
	now := time.Now()
	return effectreadback.WorkloadFenceObservation{InventoryDigest: digest, SnapshotID: "read-a", MeasuredAt: now, ReadAt: now}, nil
}

func (f *provenanceFixture) ReadWorkloadProjection(_ context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
	f.projectionReads++
	if query.Scope.ApplicationID != f.key.Address.ApplicationID || query.Scope.AccountID != f.key.Address.AccountID ||
		query.ACLDigest != f.plan.ACLDigest || query.MaterialDigest != f.plan.DirectDelivery.MaterialDigest ||
		query.ProtectedTargetsDigest != f.plan.Scope.ProtectedTargetsDigest || query.FenceInventoryDigest != provenanceDigest("7") ||
		query.FenceTargetID != f.key.TargetID || query.Vault.Origin != "https://vault.test" || query.Vault.KVMount != "iori" ||
		query.Vault.Namespace != query.Scope.VaultNamespace || query.Vault.AuthMode != vaultkv.AuthProtectedOAuth {
		return nil, errors.New("foreign ACL query")
	}
	got := f.projection
	expected := got
	if f.projectionChanges && f.projectionReads == 2 {
		got.Revision, expected.Revision = "18", "18"
	}
	if f.projectionMismatch {
		expected.Revision = "18"
	}
	if f.foreignProjection {
		query.Scope.EnvironmentID = "ien-0123456789abcdefh"
	}
	return &WorkloadProjection{Query: query, Expected: expected, Applied: got}, nil
}

type provenanceAuditRead func(context.Context, kubeobserve.UID) ([]byte, error)

func (a provenanceAuditRead) ReadPodCreateAudit(ctx context.Context, uid kubeobserve.UID) ([]byte, error) {
	return a(ctx, uid)
}

type provenanceImageSource struct {
	image      registry.LaunchImage
	beforeRead func(context.Context) error
}

func (source *provenanceImageSource) ReadLaunchImage(ctx context.Context, _, _ string) (registry.LaunchImage, error) {
	if source.beforeRead != nil {
		if err := source.beforeRead(ctx); err != nil {
			return registry.LaunchImage{}, err
		}
	}
	return source.image, nil
}

func provenanceOwner(kind, name, uid string) map[string]any {
	return map[string]any{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": true}
}

func provenanceDigest(char string) string { return "sha256:" + strings.Repeat(char, 64) }

func provenanceAdmit(t *testing.T, pod map[string]any, carrier string, approval launchadmission.DirectApproval) {
	t.Helper()
	admission, err := launchadmission.New(launchadmission.Config{Namespaces: []string{approval.Namespace}, CarrierImage: carrier,
		DirectApprovals: []launchadmission.DirectApproval{approval}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"uid": "fixture", "kind": map[string]any{"version": "v1", "kind": "Pod"}, "resource": map[string]any{"version": "v1", "resource": "pods"},
		"operation": "CREATE", "namespace": approval.Namespace, "object": pod, "userInfo": provenanceAdmissionUser(approval)}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	admission.ServeHTTP(response, req)
	var review struct {
		Response struct {
			Allowed bool
			Patch   []byte
		}
	}
	var patches []struct {
		Op, Path string
		Value    any
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &review) != nil || !review.Response.Allowed ||
		json.Unmarshal(review.Response.Patch, &patches) != nil || len(patches) != 7 {
		t.Fatalf("native fixture mutation failed: %s", response.Body.String())
	}
	spec := pod["spec"].(map[string]any)
	app := spec["containers"].([]any)[0].(map[string]any)
	installer := spec["initContainers"].([]any)[0].(map[string]any)
	for _, patch := range patches {
		switch patch.Path {
		case "/spec/initContainers/0/command":
			installer["command"] = patch.Value
		case "/spec/initContainers/0/args":
			installer["args"] = patch.Value
		case "/spec/initContainers/0/volumeMounts/-":
			installer["volumeMounts"] = append(installer["volumeMounts"].([]any), patch.Value)
		case "/spec/volumes/-":
			spec["volumes"] = append(spec["volumes"].([]any), patch.Value)
		case "/spec/containers/0/volumeMounts/-":
			app["volumeMounts"] = append(app["volumeMounts"].([]any), patch.Value)
		default:
			t.Fatalf("unexpected mutation path: %s", patch.Path)
		}
	}
}

func provenanceAdmissionUser(approval launchadmission.DirectApproval) map[string]string {
	if approval.Job != nil {
		return map[string]string{"username": approval.Job.Creator, "uid": approval.Job.CreatorUID}
	}
	return map[string]string{"username": provenanceCreator}
}
