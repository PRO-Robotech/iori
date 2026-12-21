// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestFixedDeploymentInventory(t *testing.T) {
	cfg := fixedDeploymentFixtureConfig()
	cfg.InstallationID = "another-installation"
	bindings, err := cfg.fixedDeploymentBindings()
	if err != nil || !cfg.needsInfrastructureController() || cfg.needsKindInfrastructure() || len(bindings) != 3 {
		t.Fatalf("fixed-only inventory: %d, %v", len(bindings), err)
	}
	if _, err := cfg.loadKubernetesStatusReadback(nil, nil); err == nil {
		t.Fatal("accepted fixed slots without a controller queue")
	}
	if err := decodeStrictJSON([]byte(`{"kubernetesOwner":{}}`), &kubernetesStatusReadbackConfig{}, "slot"); err == nil {
		t.Fatal("accepted legacy Kubernetes owner")
	}
	for name, change := range map[string]func(*EvidenceConfig){
		"duplicate slot":    func(e *EvidenceConfig) { e.KubernetesReadback[1] = e.KubernetesReadback[2] },
		"unprotected route": func(e *EvidenceConfig) { e.KubernetesReadback[1].RouteTargetID = "other" },
		"missing workload":  func(e *EvidenceConfig) { e.KubernetesReadback[1].WorkloadTargetID = "other" },
		"missing evidence":  func(e *EvidenceConfig) { e.KubernetesReadback[0].EvidenceTargetID = "other" },
		"no SA pin":         func(e *EvidenceConfig) { e.KubernetesReadback[0].Slot.ServiceAccountUID = "" },
		"no selector":       func(e *EvidenceConfig) { e.KubernetesReadback[0].Slot.SelectorLabels = nil },
		"two clusters":      func(e *EvidenceConfig) { e.KubernetesReadback[0].Slot.ClusterID = "other" },
		"foreign placement": func(e *EvidenceConfig) {
			e.InitialWorkloadReadback = &initialWorkloadStatusReadbackConfig{ClusterID: "other"}
		},
		"mixed authorities": func(e *EvidenceConfig) {
			e.KubernetesReadback[1].WorkloadCommandOwner = e.KubernetesReadback[0].WorkloadCommandOwner
		},
		"missing command owner": func(e *EvidenceConfig) { e.KubernetesReadback[0].WorkloadCommandOwner = nil },
		"timeout":               func(e *EvidenceConfig) { e.KubernetesReadback[1].Timeout = Duration(4 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fixedDeploymentFixtureConfig()
			change(&cfg.Platform.Evidence)
			if _, err := cfg.fixedDeploymentBindings(); err == nil {
				t.Fatal("accepted invalid inventory")
			}
		})
	}
	for name, change := range map[string]func(*kubernetesStatusReadbackConfig){
		"workload identity": func(b *kubernetesStatusReadbackConfig) { b.WorkloadOwnerID = "other" },
		"deployed name":     func(b *kubernetesStatusReadbackConfig) { b.Slot.DeploymentName = "other" },
		"service account":   func(b *kubernetesStatusReadbackConfig) { b.Slot.ServiceAccountUID = "new-uid" },
		"selector":          func(b *kubernetesStatusReadbackConfig) { b.Slot.SelectorLabels["app"] = "next" },
		"route":             func(b *kubernetesStatusReadbackConfig) { b.RouteVersion = "v2" },
		"owner":             func(b *kubernetesStatusReadbackConfig) { b.RouteOwner.PeerURI = "spiffe://test/other" },
	} {
		t.Run("pin/"+name, func(t *testing.T) {
			changed := fixedDeploymentFixtureConfig()
			changed.InstallationID = cfg.InstallationID
			change(&changed.Platform.Evidence.KubernetesReadback[1])
			updated, err := changed.fixedDeploymentBindings()
			if err != nil || updated[1].pin == bindings[1].pin || updated[2].pin != bindings[2].pin {
				t.Fatalf("slot change did not affect exactly one pin: %v", err)
			}
		})
	}
}

func fixedDeploymentTaskFixture(t *testing.T) (fixedDeploymentBinding, fixedDeploymentTask) {
	t.Helper()
	bindings, err := fixedDeploymentFixtureConfig().fixedDeploymentBindings()
	if err != nil {
		t.Fatal(err)
	}
	b := bindings[1]
	digest := "sha256:" + strings.Repeat("a", 64)
	return b, fixedDeploymentTask{
		Pin: b.pin, Nonce: "c4a97184-4806-4751-a227-cc2f1ad6cacf", ExpiresAt: time.Now().UTC().Add(2 * time.Second),
		Query: deploymentReadbackRequest{
			Version: 1, Scope: b.scope, Generation: 2, Revision: 3, Replicas: 1, CommandMarker: "cmd-" + strings.Repeat("c", 64),
			LaunchPlanDigest: digest, ProfileDigest: digest, ManifestReference: "registry.test/app@" + digest,
		},
	}
}

func TestFixedDeploymentRejectsMisboundTasksBeforeObservation(t *testing.T) {
	b, base := fixedDeploymentTaskFixture(t)
	reader := deploymentObserverFunc(func(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
		t.Fatal("invalid task reached Kubernetes")
		return kubeobserve.RoutedDeploymentObservation{}, nil
	})
	controller := infrastructureReconciler{deployments: fixedDeploymentReaders{b.pin: {binding: b, reader: reader}}}
	for name, change := range map[string]func(*infrastructureRequest){
		"missing task":       func(r *infrastructureRequest) { r.Deployment = nil },
		"wrong operation":    func(r *infrastructureRequest) { r.Operation = controlTenant },
		"mixed profile":      func(r *infrastructureRequest) { r.Profile = &cnpgProfileRequest{} },
		"mixed pins":         func(r *infrastructureRequest) { r.ServingPin[0] = 42 },
		"mixed account":      func(r *infrastructureRequest) { r.Account = "another-account" },
		"wrong slot":         func(r *infrastructureRequest) { r.Deployment.Pin[0] ^= 1 },
		"foreign scope":      func(r *infrastructureRequest) { r.Deployment.Query.Scope.EnvironmentID = "other" },
		"ordinary on routed": func(r *infrastructureRequest) { r.Deployment.Query.Ordinary = true },
		"expired":            func(r *infrastructureRequest) { r.Deployment.ExpiresAt = time.Now().Add(-time.Second) },
		"excess lifetime":    func(r *infrastructureRequest) { r.Deployment.ExpiresAt = time.Now().Add(4 * time.Second) },
		"empty nonce":        func(r *infrastructureRequest) { r.Deployment.Nonce = "" },
		"over budget":        func(r *infrastructureRequest) { r.Deployment.Query.CommandMarker = strings.Repeat("a", 8192) },
	} {
		t.Run(name, func(t *testing.T) {
			task := base
			q := infrastructureRequest{Operation: controlDeployment, Deployment: &task}
			change(&q)
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := controller.reconcile(t.Context(), raw, nil); !errors.Is(err, dborderowner.ErrDenied) || len(result) != 0 {
				t.Fatalf("unexpected outcome: %v %s", err, result)
			}
		})
	}
}

func TestFixedDeploymentRejectsReusedOrMixedPublication(t *testing.T) {
	b, task := fixedDeploymentTaskFixture(t)
	for name, change := range map[string]func(*infrastructureResult){
		"nonce from previous exchange": func(r *infrastructureResult) { r.Deployment.RequestSHA256 = task.digest() },
		"wrong service account":        func(r *infrastructureResult) { r.Deployment.Observation.ServiceAccountUID = "other" },
		"wrong namespace":              func(r *infrastructureResult) { r.Deployment.Observation.NamespaceUID = "other" },
		"wrong physical slot":          func(r *infrastructureResult) { r.Deployment.Observation.DeploymentUID = "other" },
		"mismatched scope":             func(r *infrastructureResult) { r.Deployment.Observation.Scope.TargetID = "other" },
		"mixed receipt":                func(r *infrastructureResult) { r.Workload = &workloadFactPublication{} },
		"mixed tenant":                 func(r *infrastructureResult) { r.Found = true },
		"operation":                    func(r *infrastructureResult) { r.Operation = controlTenant },
		"missing receipt":              func(r *infrastructureResult) { r.Deployment = nil },
	} {
		t.Run(name, func(t *testing.T) {
			tasks := startInfrastructureAPI(t, func(_ context.Context, raw []byte, _ controlpull.Confirm) ([]byte, error) {
				var q infrastructureRequest
				if !decodeDatabaseOwnerPacket(raw, &q) || q.Deployment == nil {
					return nil, dborderowner.ErrDenied
				}
				r := infrastructureResult{Operation: controlDeployment, Deployment: &fixedDeploymentPublication{
					RequestSHA256: q.Deployment.digest(),
					Observation: deploymentReadbackResponse{
						Scope: b.scope, DeploymentUID: kubeobserve.UID(b.object.UID),
						NamespaceUID: kubeobserve.UID(b.object.NamespaceUID), ServiceAccountUID: kubeobserve.UID(b.cfg.Slot.ServiceAccountUID),
					},
				}}
				change(&r)
				return json.Marshal(r)
			})
			if _, err := b.client(tasks).Observe(t.Context(), task.Query); !errors.Is(err, errUnavailableDeploymentObservation) {
				t.Fatalf("accepted unrelated result: %v", err)
			}
		})
	}
}

func TestFixedDeploymentNoWorkerHasNoFallback(t *testing.T) {
	b, task := fixedDeploymentTaskFixture(t)
	dir, err := os.MkdirTemp("", "iori-slot-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	queue, err := controlpull.Listen(t.Context(), filepath.Join(dir, "control", "queue"))
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := b.client(queue).Observe(ctx, task.Query); !errors.Is(err, errUnavailableDeploymentObservation) || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("missing controller: %v, context %v", err, ctx.Err())
	}
}
