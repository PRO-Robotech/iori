// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestMaterialFactorySealsAndReadsExactNativeScope(t *testing.T) {
	f, factory, target := materialFixture(t)
	plan, object, err := factory.Prepare(t.Context(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.counts() != [3]int{} || !object.Immutable || object.APIVersion != "v1" || object.Kind != "ConfigMap" ||
		object.Metadata.Name != plan.DirectDelivery.ConfigMap || object.Metadata.Namespace != factory.config.Key.Address.AccountID ||
		len(object.Data) != 2 || plan.ACLDigest != "" {
		t.Fatalf("preparation produced an unexpected object or network request: %v", f.counts())
	}
	data := object.Data[workloaddelivery.ConfigFileName]
	file, err := workloaddelivery.DecodeFileConfig([]byte(data))
	if err != nil || !file.ApprovedPaths() || file.Delivery.Validate() != nil ||
		file.Delivery.Scope.Revision != "11" || file.Delivery.Scope.AssignmentGeneration != "7" ||
		file.Delivery.Scope.LaunchPlanDigest != plan.LaunchPlanDigest || file.Delivery.SubjectID != factory.config.SubjectID ||
		file.Delivery.KeyID != factory.config.ClientID || len(file.Delivery.Bindings) != 2 {
		t.Fatalf("invalid prepared protected schema: %v", err)
	}
	for i, binding := range []struct{ kind, id, revision, file string }{
		{"config", "icf-0123456789abcdefg", "2", "binding-mode.json"},
		{"secret", "ise-0123456789abcdefg", "3", "binding-secret_key.json"},
	} {
		address := factory.config.Key.Address
		wantPath := strings.Join([]string{"managed/data", address.AccountID, address.ProjectID, address.EnvironmentID,
			binding.kind, binding.id, binding.revision}, "/")
		got := file.Delivery.Bindings[i]
		if got.Kind != binding.kind || got.Path != wantPath || got.Version != "1" || got.FileName != binding.file {
			t.Fatalf("binding %d = %+v", i, got)
		}
	}
	reordered := proto.CloneOf(target)
	slices.Reverse(reordered.Current.Spec.Components[0].Bindings)
	again, repeated, err := factory.Prepare(t.Context(), reordered, nil)
	if err != nil || *again.DirectDelivery != *plan.DirectDelivery || repeated.Data[workloaddelivery.ConfigFileName] != data {
		t.Fatalf("identical accepted inputs changed the immutable material: %v", err)
	}
	reordered.Target.Revision, reordered.Current.Revision = proto.Int64(12), 12
	next, _, err := factory.Prepare(t.Context(), reordered, nil)
	if err != nil || next.DirectDelivery.ConfigMap == plan.DirectDelivery.ConfigMap {
		t.Fatalf("a separate spec revision reused the material name: %v", err)
	}
	foreign := proto.CloneOf(target)
	foreign.Current.Spec.Components[0].Bindings[0].Ref.Version = "4"
	if _, _, err := factory.Prepare(t.Context(), foreign, nil); err == nil {
		t.Fatal("an edited specification was accepted under the old digest")
	}

	if matched, err := factory.Verify(t.Context(), &plan); matched || err != nil {
		t.Fatalf("absent immutable material matches=%t error=%v", matched, err)
	}
	f.install(object)
	if matched, err := factory.Verify(t.Context(), &plan); !matched || err != nil {
		t.Fatalf("exact material matches=%t error=%v", matched, err)
	}
	if got := f.counts(); got != [3]int{2, 2, 1} {
		t.Fatalf("native reads did not enclose the ConfigMap with both identities: %v", got)
	}
	swapped := plan
	direct := *plan.DirectDelivery
	direct.ConfigMap = "some-other-config-map"
	swapped.DirectDelivery = &direct
	if matched, err := factory.Verify(t.Context(), &swapped); matched || err != nil || f.counts() != [3]int{2, 2, 1} {
		t.Fatalf("a stale material pointer reached Kubernetes: %t, %v, %v", matched, err, f.counts())
	}
	for _, test := range []struct {
		name, mode string
		wantError  bool
	}{
		{"mutable object", "mutable", false},
		{"changed projected bytes", "different-data", false},
		{"changed owner trust bytes", "different-trust", false},
		{"replaced closing ServiceAccount", "replaced-account", false},
		{"unavailable API", "unavailable", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.mode(test.mode)
			if matched, err := factory.Verify(t.Context(), &plan); matched || (err != nil) != test.wantError {
				t.Fatalf("unexpected verification result matches=%t error=%v", matched, err)
			}
		})
	}
}

func TestMaterialFactoryPinsExactDatabaseMetadataAndPublicTrust(t *testing.T) {
	_, factory, target := materialFixture(t)
	component := target.Current.Spec.Components[0]
	component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{
		Kind: "database", EnvName: "DATABASE_URL", Ref: &ioriv1.ExternalRef{Id: "order-db", Version: "published-v2"}, Key: "url",
	})
	materialSpecDigest(t, target)
	if _, _, err := factory.Prepare(t.Context(), target, nil); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("missing database authority yielded %v", err)
	}
	dbVault := factory.config.Vault
	dbVault.KVMount = "orders"
	address := factory.config.Key.Address
	dbVault.Namespace = databaseidentity.OpenBaoNamespace(factory.config.Key.InstallationID, address.AccountID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID)
	db := referencemeta.DatabaseWorkloadBinding{
		Selector: referencemeta.DatabaseWorkloadSelector{Slot: "DATABASE_URL", SourceID: "order-db", Version: "published-v2", Key: "url"},
		Vault:    dbVault, Reference: workloaddelivery.Reference{Path: "orders/data/bindings/runtime", Version: "9007199254740993"},
		SourceRevision: "18", SourceDigest: materialDigest("9"),
		Enrollment: databaseidentity.OpenBaoEnrollment{
			Generation: "2ec0a4cf-e884-4398-8aaf-b88f4694094f", NamespaceID: "existing-ns", MountAccessor: "kv_existing",
		},
	}
	plan, object, err := factory.Prepare(t.Context(), target, []referencemeta.DatabaseWorkloadBinding{db})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(object.Data[workloaddelivery.ConfigFileName])
	file, err := workloaddelivery.DecodeFileConfig(raw)
	digest, digestErr := db.BindingDigest()
	if err != nil || digestErr != nil || file.Delivery.Validate() != nil || file.Delivery.Bindings[0].Reference != db.Reference ||
		file.Delivery.Bindings[0].DatabaseBindingDigest != digest || plan.Render[0].DatabaseBindingDigest != digest ||
		int64(plan.Render[0].VaultKVVersion) != 9007199254740993 {
		t.Fatalf("database binding lost its digest or exact physical version: %v / %v", err, digestErr)
	}
	for _, private := range []string{db.SourceDigest, db.Enrollment.Generation, db.Enrollment.NamespaceID, db.Enrollment.MountAccessor} {
		if strings.Contains(string(raw), private) {
			t.Fatal("delivery material exposed the provider witness")
		}
	}

	replaced := db
	replaced.Enrollment.MountAccessor = "kv_recreated"
	newPlan, newObject, err := factory.Prepare(t.Context(), target, []referencemeta.DatabaseWorkloadBinding{replaced})
	if err != nil || newPlan.Render[0].VaultDataPath != plan.Render[0].VaultDataPath ||
		newPlan.Render[0].VaultKVVersion != plan.Render[0].VaultKVVersion ||
		newPlan.Render[0].DatabaseBindingDigest == digest || newPlan.LaunchPlanDigest == plan.LaunchPlanDigest ||
		newPlan.DirectDelivery.MaterialDigest == plan.DirectDelivery.MaterialDigest || newObject.Metadata.Name == object.Metadata.Name {
		t.Fatalf("recreated mount reused an approved plan or material: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*referencemeta.DatabaseWorkloadBinding)
	}{
		{"foreign logical order", func(f *referencemeta.DatabaseWorkloadBinding) { f.Selector.SourceID = "other-order" }},
		{"foreign namespace", func(f *referencemeta.DatabaseWorkloadBinding) { f.Vault.Namespace += "-other" }},
		{"missing enrollment", func(f *referencemeta.DatabaseWorkloadBinding) { f.Enrollment = databaseidentity.OpenBaoEnrollment{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fact := db
			test.change(&fact)
			if _, _, err := factory.Prepare(t.Context(), target, []referencemeta.DatabaseWorkloadBinding{fact}); !errors.Is(err, workloadfence.ErrDenied) {
				t.Fatalf("unapproved database metadata yielded %v", err)
			}
		})
	}
	cfg := factory.config
	cfg.OwnerCA = append(slices.Clone(cfg.OwnerCA), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid test fixture")})...)
	cfg.OwnerCADigest = fmt.Sprintf("sha256:%x", sha256.Sum256(cfg.OwnerCA))
	if _, err := NewMaterialFactory(cfg); !errors.Is(err, workloadfence.ErrInvalid) {
		t.Fatalf("ConfigMap would carry non-certificate trust data: %v", err)
	}
}

type materialKubernetesFixture struct {
	mu           sync.Mutex
	identity     kubeobserve.ProfileIdentityQuery
	object       DeliveryConfigMap
	requests     [3]int
	verification string
}

func (f *materialKubernetesFixture) install(object DeliveryConfigMap) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.object = object
	f.requests = [3]int{}
}

func (f *materialKubernetesFixture) mode(value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verification = value
	f.requests = [3]int{}
}

func (f *materialKubernetesFixture) counts() [3]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *materialKubernetesFixture) serve(t *testing.T, w http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if request.Method != http.MethodGet || request.Header.Get("Authorization") != "Bearer material-reader-fixture" {
		t.Errorf("verification used unexpected HTTP method or reader identity")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ns := "/api/v1/namespaces/" + f.identity.AccountID
	apiResource := func(kind, name, namespace, uid string) map[string]any {
		metadata := map[string]any{"name": name, "uid": uid, "resourceVersion": "6"}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		return map[string]any{"apiVersion": "v1", "kind": kind, "metadata": metadata}
	}
	w.Header().Set("Content-Type", "application/json")
	var body map[string]any
	switch request.URL.Path {
	case ns:
		f.requests[0]++
		body = apiResource("Namespace", f.identity.AccountID, "", string(f.identity.NamespaceUID))
		body["status"] = map[string]string{"phase": "Active"}
	case ns + "/serviceaccounts/" + f.identity.ApplicationID:
		f.requests[1]++
		uid := string(f.identity.ServiceAccountUID)
		if f.verification == "replaced-account" && f.requests[1] == 2 {
			uid = "5109bf52-d02b-4af5-be60-bf6cefe901bf"
		}
		body = apiResource("ServiceAccount", f.identity.ApplicationID, f.identity.AccountID, uid)
	default:
		name, found := strings.CutPrefix(request.URL.Path, ns+"/configmaps/")
		if !found || name == "" || strings.Contains(name, "/") {
			t.Errorf("unexpected Kubernetes read path %q", request.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.requests[2]++
		if name != f.object.Metadata.Name {
			w.WriteHeader(http.StatusNotFound)
			body = map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404,
				"details": map[string]string{"kind": "configmaps", "name": name}}
			break
		}
		if f.verification == "unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body = apiResource("ConfigMap", name, f.object.Metadata.Namespace, "material-configmap-uid")
		body["immutable"] = f.object.Immutable && f.verification != "mutable"
		data := f.object.Data[workloaddelivery.ConfigFileName]
		ca := f.object.Data[workloaddelivery.OwnerCAFileName]
		if f.verification == "different-data" {
			data += "\n"
		}
		if f.verification == "different-trust" {
			ca += "\n"
		}
		body["data"] = map[string]string{workloaddelivery.ConfigFileName: data, workloaddelivery.OwnerCAFileName: ca}
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Error(err)
	}
}

type materialImageSource struct{ image registry.LaunchImage }

func (s materialImageSource) ReadLaunchImage(context.Context, string, string) (registry.LaunchImage, error) {
	return s.image, nil
}

func materialFixture(t *testing.T) (*materialKubernetesFixture, *MaterialFactory, *ioriv1.ControllerTarget) {
	t.Helper()
	address, identity := materialFixtureIdentity()
	f := &materialKubernetesFixture{identity: identity}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	reader, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{ClusterID: identity.ClusterID, Origin: server.URL,
		RootCAs: roots, Credentials: func(context.Context) (string, error) { return "material-reader-fixture", nil }, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	factory, target := materialFactoryFixture(t, address, identity, reader, ca)
	return f, factory, target
}

func materialFixtureIdentity() (store.Address, kubeobserve.ProfileIdentityQuery) {
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	return address, kubeobserve.ProfileIdentityQuery{ClusterID: "cluster", AccountID: address.AccountID, ApplicationID: address.ApplicationID,
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4"}
}

func materialFactoryFixture(t *testing.T, address store.Address, identity kubeobserve.ProfileIdentityQuery,
	reader *kubeobserve.ProfileIdentityReader, ca []byte,
) (*MaterialFactory, *ioriv1.ControllerTarget) {
	t.Helper()
	image := registry.LaunchImage{Reference: "registry.test/apps/worker@" + materialDigest("2"),
		ManifestDigest: materialDigest("2"), Platform: "linux/amd64", Config: []byte(`{"config":{"Entrypoint":["/app"]}}`)}
	image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config))
	key := workloadfence.Key{InstallationID: "installation", OwnerID: "owner", Address: address, TargetID: "worker-slot"}
	renderer, err := deploymentrender.New(deploymentrender.Config{Key: key, ComponentID: "worker", ServiceAccountUID: string(identity.ServiceAccountUID),
		Object: workloadfence.Object{Namespace: address.AccountID, NamespaceUID: string(identity.NamespaceUID), ClusterID: identity.ClusterID,
			Name: "worker", UID: "deployment-uid"}, ImageSource: materialImageSource{image}, RuntimeClassName: "restricted",
		ReadOnlyRootFilesystem: true, CarrierImage: "registry.test/platform/carrier@" + materialDigest("3"), RunAsUser: 10001, RunAsGroup: 10002,
		Labels: map[string]string{"app": "worker"},
	})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := NewMaterialFactory(MaterialConfig{
		Key: key, Identity: identity, ComponentID: "worker", ProfileID: "workload-profile", ProfileDigest: materialDigest("6"),
		SubjectID: "service_account:workload-sa", ClientID: "workload-client", KanameOrigin: "https://kaname.test",
		SubjectTokenAudience: "urn:iori:subject:workload", FederationTokenAudience: "https://kaname.test", VaultAudience: "urn:iori:vault:workload",
		Vault:          vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "managed", Namespace: "tenant", AuthMode: vaultkv.AuthProtectedOAuth},
		DatabaseMounts: []string{"orders"}, OwnerOrigin: "https://delivery.test", OwnerCA: ca, OwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(ca)),
		Renderer: renderer, Reader: reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 7, Revision: proto.Int64(11), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}},
		Current: &ioriv1.SpecSnapshot{Revision: 11, NormalizationVersion: spec.Version3, Spec: &ioriv1.ApplicationSpec{SchemaVersion: "1",
			Components: []*ioriv1.ComponentSpec{{ComponentId: "worker", Kind: "worker", Image: image.Reference, Replicas: proto.Int32(1),
				Bindings: []*ioriv1.EnvBinding{
					{Kind: "secret", EnvName: "SECRET_KEY", Ref: &ioriv1.ExternalRef{Id: "ise-0123456789abcdefg", Version: "3"}, Key: "secret"},
					{Kind: "config", EnvName: "MODE", Ref: &ioriv1.ExternalRef{Id: "icf-0123456789abcdefg", Version: "2"}, Key: "mode"},
				},
			}},
		}},
	}
	_, target.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{factory.target})
	materialSpecDigest(t, target)
	var _ effectreadback.WorkloadProfileVerifier = factory.Verify
	return factory, target
}

func materialSpecDigest(t *testing.T, target *ioriv1.ControllerTarget) {
	t.Helper()
	normalized, err := spec.NormalizeV1(target.Current.Spec, target.Current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	target.Current.SpecDigest = normalized.Digest
}

func materialDigest(char string) string { return "sha256:" + strings.Repeat(char, 64) }
