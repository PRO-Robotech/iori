// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	policyTestNodePath      = "/api/v1/nodes/node-1"
	policyTestNamespacePath = "/api/v1/namespaces/account"
	policyTestPodPath       = policyTestNamespacePath + "/pods/workload-pod"
	policyTestAuxManifest   = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	policyTestAuxImage      = "registry.example/vault@" + policyTestAuxManifest
)

func TestKubernetesPolicyResolvesManagedCreateFromPinnedLivePod(t *testing.T) {
	fixture := newPolicyTestFixture(t)
	fixture.mu.Lock()
	fixture.pod.Spec.RuntimeClassName = guardExecClass
	fixture.mu.Unlock()
	decision, err := fixture.policy.ResolveCreate(t.Context(), fixture.request, fixture.sandbox)
	if err != nil || decision.Exempt || decision.NamespaceUID != "namespace-uid" ||
		decision.Pod.UID != "pod-uid" || decision.Pod.NodeName != "node-1" || decision.Pod.Name != "workload-pod" ||
		decision.Pod.Namespace != "account" || decision.Pod.ResourceVersion != "42" || decision.Pod.ServiceAccountName != "workload-sa" ||
		decision.RuntimeClassName != guardExecClass {
		t.Fatalf("ResolveCreate = %+v, %v", decision, err)
	}
	want := kubeobserve.ExpectedImageConfig{
		Repository: "registry.example/app/workload", ManifestDigest: fixture.manifestDigest, ConfigDigest: fixture.configDigest,
	}
	if decision.Expected != want {
		t.Fatalf("expected image = %+v, want %+v", decision.Expected, want)
	}
	if got := fixture.paths(); !slices.Equal(got, []string{
		policyTestNodePath, policyTestNamespacePath, policyTestPodPath, policyTestNamespacePath, policyTestNodePath,
	}) {
		t.Fatalf("trusted GET paths = %v", got)
	}
}

func TestKubernetesPolicyRejectsMismatchedCreate(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*policyTestFixture)
	}{
		{"caller supplied another sandbox pod", func(f *policyTestFixture) { f.request.SandboxConfig.Metadata.Uid = "different-pod" }},
		{"caller supplied another sandbox attempt", func(f *policyTestFixture) { f.request.SandboxConfig.Metadata.Attempt++ }},
		{"unconfigured namespace", func(f *policyTestFixture) {
			f.sandbox.Namespace, f.request.SandboxConfig.Metadata.Namespace = "other", "other"
		}},
		{"recreated namespace", func(f *policyTestFixture) { f.namespaceUID = "other-namespace" }},
		{"namespace replaced during the bracket", func(f *policyTestFixture) { f.lastNamespaceUID = "other-namespace" }},
		{"terminating namespace", func(f *policyTestFixture) { f.namespacePhase = "Terminating" }},
		{"recreated pod", func(f *policyTestFixture) { f.pod.Metadata.UID = "other-pod" }},
		{"other pod name", func(f *policyTestFixture) { f.pod.Metadata.Name = "other-pod" }},
		{"other pod namespace", func(f *policyTestFixture) { f.pod.Metadata.Namespace = "other" }},
		{"other node", func(f *policyTestFixture) { f.pod.Spec.NodeName = "node-2" }},
		{"node name reused", func(f *policyTestFixture) { f.nodeUID = "replacement-node" }},
		{"node replaced during the bracket", func(f *policyTestFixture) { f.lastNodeUID = "replacement-node" }},
		{"deleting node", func(f *policyTestFixture) { now := time.Now(); f.nodeDeleting = &now }},
		{"deleting pod", func(f *policyTestFixture) { now := time.Now(); f.pod.Metadata.DeletionTimestamp = &now }},
		{"different requested repository", func(f *policyTestFixture) {
			f.request.Config.Image.UserSpecifiedImage = "registry.example/other/workload@" + f.manifestDigest
		}},
		{"invalid config digest", func(f *policyTestFixture) { f.request.Config.Image.Image = "registry.example/workload:latest" }},
		{"manifest supplied as config", func(f *policyTestFixture) { f.request.Config.Image.Image = f.manifestDigest }},
		{"managed image uses a tag", func(f *policyTestFixture) {
			f.pod.Spec.Containers[0].Image = "registry.example/app/workload:latest"
			f.request.Config.Image.UserSpecifiedImage = f.pod.Spec.Containers[0].Image
		}},
		{"managed name in init list", func(f *policyTestFixture) {
			f.pod.Spec.InitContainers = append(f.pod.Spec.InitContainers, f.pod.Spec.Containers[0])
			f.pod.Spec.Containers = nil
		}},
		{"ephemeral replacement", func(f *policyTestFixture) {
			f.pod.Spec.EphemeralContainers, f.pod.Spec.Containers = f.pod.Spec.Containers, nil
		}},
		{"duplicate app", func(f *policyTestFixture) {
			f.pod.Spec.InitContainers = append(f.pod.Spec.InitContainers, f.pod.Spec.Containers[0])
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPolicyTestFixture(t)
			fixture.mu.Lock()
			test.mutate(fixture)
			fixture.mu.Unlock()
			decision, err := fixture.policy.ResolveCreate(t.Context(), fixture.request, fixture.sandbox)
			if !errors.Is(err, ErrCreateDenied) || decision.Pod.UID != "" || decision.Exempt {
				t.Fatalf("ResolveCreate = %+v, %v", decision, err)
			}
		})
	}
}

func TestKubernetesPolicyRequiresInstalledNodeUID(t *testing.T) {
	config := newPolicyTestFixture(t).config
	config.NodeUID = ""
	if policy, err := NewKubernetesPolicy(config); policy != nil || !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("unbound node configuration accepted: %v, %v", policy, err)
	}
}

func TestKubernetesPolicyExemptsOnlyThePinnedAuxiliary(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*policyTestFixture)
		want bool
	}{
		{"pinned auxiliary", func(*policyTestFixture) {}, true},
		{"replacement pod with same service account", func(f *policyTestFixture) {
			f.pod.Metadata.UID, f.sandbox.Uid, f.request.SandboxConfig.Metadata.Uid = "new-pod", "new-pod", "new-pod"
		}, true},
		{"another service account", func(f *policyTestFixture) { f.pod.Spec.ServiceAccountName = "other-sa" }, false},
		{"different config digest", func(f *policyTestFixture) { f.request.Config.Image.Image = f.manifestDigest }, false},
		{"container in the regular list", func(f *policyTestFixture) {
			f.pod.Spec.Containers = append(f.pod.Spec.Containers, f.pod.Spec.InitContainers[0])
			f.pod.Spec.InitContainers = nil
		}, false},
		{"unprofiled init", func(f *policyTestFixture) {
			f.request.Config.Metadata.Name, f.pod.Spec.InitContainers[0].Name = "unprofiled", "unprofiled"
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPolicyTestFixture(t)
			fixture.request.Config.Metadata.Name = "vault-agent-init"
			fixture.request.Config.Image.UserSpecifiedImage = policyTestAuxImage
			fixture.mu.Lock()
			test.edit(fixture)
			fixture.mu.Unlock()
			decision, err := fixture.policy.ResolveCreate(t.Context(), fixture.request, fixture.sandbox)
			if test.want {
				wantImage := kubeobserve.ExpectedImageConfig{Repository: "registry.example/vault", ManifestDigest: policyTestAuxManifest, ConfigDigest: fixture.configDigest}
				if err != nil || !decision.Exempt || decision.Pod.UID != fixture.pod.Metadata.UID ||
					decision.Expected != wantImage {
					t.Fatalf("auxiliary CREATE = %+v, %v", decision, err)
				}
			} else if !errors.Is(err, ErrCreateDenied) || decision.Exempt {
				t.Fatalf("unbound auxiliary CREATE = %+v, %v", decision, err)
			}
		})
	}
}

func TestKubernetesPolicyExemptsSystemContainerForOnlyPinnedPodUID(t *testing.T) {
	fixture := newPolicyTestFixture(t)
	config := fixture.config
	pin := ContainerPin{PodName: "workload-pod", PodUID: "pod-uid", ContainerName: "app",
		Image: fixture.request.Config.Image.UserSpecifiedImage, ConfigDigest: fixture.configDigest}
	config.Namespaces = map[string]NamespacePolicy{"account": {UID: "namespace-uid", Exemptions: []ContainerPin{pin}}}
	policy, err := NewKubernetesPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	if decision, err := policy.ResolveCreate(t.Context(), fixture.request, fixture.sandbox); err != nil || !decision.Exempt {
		t.Fatalf("system CREATE = %+v, %v", decision, err)
	}
	fixture.mu.Lock()
	fixture.pod.Metadata.UID, fixture.sandbox.Uid, fixture.request.SandboxConfig.Metadata.Uid = "new-pod", "new-pod", "new-pod"
	fixture.mu.Unlock()
	if decision, err := policy.ResolveCreate(t.Context(), fixture.request, fixture.sandbox); !errors.Is(err, ErrCreateDenied) || decision.Exempt {
		t.Fatalf("unpinned replacement CREATE = %+v, %v", decision, err)
	}
}

func TestKubernetesPolicyRejectsBroadAndManagedAppExemptions(t *testing.T) {
	fixture := newPolicyTestFixture(t)
	for _, test := range []struct {
		name string
		edit func(*ContainerPin)
	}{
		{"no pod or service account pin", func(pin *ContainerPin) { pin.ServiceAccountName = "" }},
		{"incomplete pod pin", func(pin *ContainerPin) { pin.PodName = "workload-pod" }},
		{"wildcard service account", func(pin *ContainerPin) { pin.ServiceAccountName = "*" }},
		{"managed app name", func(pin *ContainerPin) { pin.ContainerName = "app" }},
		{"regular managed container", func(pin *ContainerPin) { pin.Init = false }},
		{"unpinned auxiliary image", func(pin *ContainerPin) { pin.Image = "registry.example/vault:1.20" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fixture.config
			pin := config.Namespaces["account"].Exemptions[0]
			test.edit(&pin)
			config.Namespaces = map[string]NamespacePolicy{
				"account": {UID: "namespace-uid", Managed: true, Exemptions: []ContainerPin{pin}},
			}
			policy, err := NewKubernetesPolicy(config)
			if policy != nil || !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("invalid exemption accepted: %v, %v", policy, err)
			}
		})
	}
}

type policyTestFixture struct {
	policy           *KubernetesPolicy
	config           KubernetesPolicyConfig
	request          *cri.CreateContainerRequest
	sandbox          *cri.PodSandboxMetadata
	pod              policyPod
	jobPath          string
	job              map[string]any
	jobStatus        int
	configDigest     string
	manifestDigest   string
	nodeUID          kubeobserve.UID
	lastNodeUID      kubeobserve.UID
	nodeDeleting     *time.Time
	namespaceUID     kubeobserve.UID
	lastNamespaceUID kubeobserve.UID
	namespacePhase   string
	mu               sync.Mutex
	requests         []string
	nodeReads        int
	namespaceReads   int
}

func newPolicyTestFixture(t *testing.T) *policyTestFixture {
	t.Helper()
	f := &policyTestFixture{
		configDigest: "sha256:" + strings.Repeat("b", 64), manifestDigest: "sha256:" + strings.Repeat("a", 64),
		nodeUID: "node-uid", namespaceUID: "namespace-uid", namespacePhase: "Active",
	}
	f.sandbox = &cri.PodSandboxMetadata{Name: "workload-pod", Namespace: "account", Uid: "pod-uid", Attempt: 2}
	appImage := "registry.example/app/workload@" + f.manifestDigest
	f.request = &cri.CreateContainerRequest{
		PodSandboxId: strings.Repeat("9", 64), SandboxConfig: &cri.PodSandboxConfig{Metadata: proto.CloneOf(f.sandbox)},
		Config: &cri.ContainerConfig{
			Metadata: &cri.ContainerMetadata{Name: "app", Attempt: 3},
			Image:    &cri.ImageSpec{Image: f.configDigest, UserSpecifiedImage: appImage},
		},
	}
	f.pod.APIVersion, f.pod.Kind = "v1", "Pod"
	f.pod.Metadata.policyMetadata = policyMetadata{Name: "workload-pod", Namespace: "account", UID: "pod-uid", ResourceVersion: "42"}
	f.pod.Spec.NodeName, f.pod.Spec.ServiceAccountName = "node-1", "workload-sa"
	f.pod.Spec.Containers = []policyContainer{{Name: "app", Image: appImage}}
	f.pod.Spec.InitContainers = []policyContainer{{Name: "vault-agent-init", Image: policyTestAuxImage}}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	f.config = KubernetesPolicyConfig{
		Origin: server.URL, RootCAs: roots, Credentials: func(context.Context) (string, error) { return "read-token", nil },
		Timeout: 2 * time.Second, NodeName: "node-1", NodeUID: "node-uid",
		Namespaces: map[string]NamespacePolicy{"account": {
			UID: "namespace-uid", Managed: true, Exemptions: []ContainerPin{{
				ServiceAccountName: "workload-sa", ContainerName: "vault-agent-init", Image: policyTestAuxImage,
				ConfigDigest: f.configDigest, Init: true,
			}},
		}},
	}
	var err error
	f.policy, err = NewKubernetesPolicy(f.config)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *policyTestFixture) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func (f *policyTestFixture) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer read-token" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case policyTestNodePath:
		f.nodeReads++
		uid := f.nodeUID
		if f.nodeReads > 1 && f.lastNodeUID != "" {
			uid = f.lastNodeUID
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1", "kind": "Node",
			"metadata": policyMetadata{Name: "node-1", UID: uid, DeletionTimestamp: f.nodeDeleting},
		})
	case policyTestNamespacePath:
		f.namespaceReads++
		uid := f.namespaceUID
		if f.namespaceReads > 1 && f.lastNamespaceUID != "" {
			uid = f.lastNamespaceUID
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "account", "uid": uid},
			"status": map[string]string{"phase": f.namespacePhase},
		})
	case policyTestPodPath:
		_ = json.NewEncoder(w).Encode(f.pod)
	case f.jobPath:
		if f.jobStatus != 0 {
			w.WriteHeader(f.jobStatus)
			return
		}
		if f.job == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(f.job)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
