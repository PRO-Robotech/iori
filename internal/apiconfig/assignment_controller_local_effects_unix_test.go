//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func TestAssignmentControllerRejectsRemoteEffectsBeforeOpeningEndpoints(t *testing.T) {
	var connections atomic.Int32
	endpoint := httptest.NewUnstartedServer(http.NotFoundHandler())
	endpoint.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)

	control := ReadOwner{Origin: endpoint.URL, PeerURI: "spiffe://fixture.test/owners/effects"}
	write := func(t *testing.T, cfg map[string]any) string {
		t.Helper()
		directory := protectedFixtureDir(t)
		// Central API and owner TLS material are deliberately absent. The
		// enrollment rejection must precede even loading those endpoints.
		cfg["stateDirectory"] = filepath.Join(directory, "journal")
		cfg["version"], cfg["installationId"], cfg["pollInterval"], cfg["timeout"] = 1, "fixture-install", "1s", "2s"
		cfg["iori"] = map[string]any{"accountId": "account-a", "connection": control, "enrolledCredential": map[string]any{}}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, directory, "controller.json", raw, 0400)
	}

	reject := func(t *testing.T, cfg map[string]any, want string) {
		t.Helper()
		runtime, err := OpenAssignmentController(t.Context(), write(t, cfg), false)
		if runtime != nil {
			runtime.Close()
		}
		if runtime != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected early effect-owner rejection %q, got %v", want, err)
		}
		if got := connections.Load(); got != 0 {
			t.Fatalf("invalid effect enrollment opened %d connections", got)
		}
	}

	environments := func(owner map[string]any) map[string]any {
		address := fenceproof.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
		return map[string]any{"environments": []map[string]any{{"address": address, "owners": []map[string]any{owner}}}}
	}
	projects := func(owner map[string]any) map[string]any {
		return map[string]any{"projectTemplates": []map[string]any{{
			"accountId": "account-a", "projectId": "project-a", "owners": []map[string]any{owner},
		}}}
	}
	account := func(owner map[string]any) map[string]any {
		return map[string]any{"accountTemplate": map[string]any{"owners": []map[string]any{owner}}}
	}

	for _, profile := range []struct {
		name  string
		build func(map[string]any) map[string]any
	}{{"environment", environments}, {"project", projects}, {"account", account}} {
		for _, test := range []struct {
			name, want string
			owner      map[string]any
		}{
			{"deployment", "Deployment effect owners require embeddedWorkload",
				map[string]any{"kind": "workloads", "targetId": "deployment", "workloadComponentId": "app", "control": control}},
			{"deployment without component", "Deployment effect owners require embeddedWorkload",
				map[string]any{"kind": "workloads", "targetId": "deployment", "control": control}},
			{"embedded deployment with control", "Deployment effect owners require embeddedWorkload",
				map[string]any{"kind": "workloads", "targetId": "deployment", "workloadComponentId": "app", "embeddedWorkload": map[string]any{}, "control": control}},
			{"job", "Job effect owners require accountTemplate.installationWorkload.job.native",
				map[string]any{"kind": "jobs", "targetId": "batch", "jobComponentId": "migrate", "control": control}},
			{"job without component", "Job effect owners require accountTemplate.installationWorkload.job.native",
				map[string]any{"kind": "jobs", "targetId": "batch", "control": control}},
		} {
			t.Run(profile.name+"/"+test.name, func(t *testing.T) {
				reject(t, profile.build(test.owner), test.want)
			})
		}
	}

	for _, test := range []struct {
		name   string
		native *assignmentInstallationNativeJob
	}{{name: "remote job"}, {name: "native job with control", native: &assignmentInstallationNativeJob{}}} {
		t.Run("installation/"+test.name, func(t *testing.T) {
			reject(t, map[string]any{"accountTemplate": map[string]any{
				"installationProjects": true,
				"owners": []map[string]any{{"kind": "workloads", "targetId": "deployment", "workloadComponentId": "app",
					"embeddedWorkload": map[string]any{}}},
				"installationWorkload": assignmentControllerInstallationWorkload{ClusterID: "iori-kind",
					Job: &assignmentInstallationJob{TargetID: "native-jobs", Native: test.native, Control: control}},
			}}, "installation Job effect owner requires native configuration with no control endpoint")
		})
	}
}

func TestAssignmentControllerStartsWithExactEmbeddedWorkload(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	wire := installationWorkloadConfigWire(t, cfg)
	template := wire["accountTemplate"].(map[string]any)
	delete(wire, "accountTemplate")
	address := fenceproof.Address{AccountID: cfg.Iori.AccountID, ProjectID: "project-a",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	profile := cfg.AccountTemplate.InstallationWorkload
	wire["environments"] = []map[string]any{{
		"address": address, "owners": template["owners"],
		"initialWorkloadSlot": assignmentControllerInitialSlot{
			TargetID: cfg.AccountTemplate.Owners[0].TargetID, ClusterID: profile.ClusterID,
			NamespaceUID: "namespace-uid", ServiceAccountUID: "service-account-uid", DeploymentName: address.EnvironmentID,
			SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID}, DormantImage: profile.DormantImage,
		},
	}}
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, cfg.StateDirectory, "exact-controller.json", raw, 0400)
	runtime, err := OpenAssignmentController(t.Context(), path, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	if runtime.Poll == nil || runtime.Interval != cfg.PollInterval.Value() {
		t.Fatal("the exact embedded Deployment did not initialize its controller poll")
	}
}

func TestAssignmentControllerAcceptsInstallationNativeJobOwner(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	const target = "native-jobs"
	profile := cfg.AccountTemplate.InstallationWorkload
	profile.ClusterID = "iori-kind"
	profile.Job = &assignmentInstallationJob{TargetID: target, Native: &assignmentInstallationNativeJob{}}
	cfg.Proofs.Keys = append(cfg.Proofs.Keys, ProofKey[FenceScope]{
		Issuer: "iori-job-owner", KeyID: "v1", PublicKey: "dedicated-job-key",
		Scopes: []FenceScope{{Kind: "jobs", TargetID: target, Mechanism: "fenced_at_owner"}},
	})
	if err := cfg.validateEffectOwnerControls(); err != nil {
		t.Fatalf("native Job was rejected at the transport boundary: %v", err)
	}
	cfg.Proofs.Keys[1].Scopes = append(cfg.Proofs.Keys[1].Scopes, cfg.Proofs.Keys[0].Scopes[0])
	if err := cfg.validateEffectOwnerControls(); err == nil || !strings.Contains(err.Error(), "dedicated proof keys") {
		t.Fatalf("native Job accepted a shared fence key: %v", err)
	}
}
