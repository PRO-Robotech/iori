// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/podshape"
)

func TestDeploymentPodObserverChecksTransportedApproval(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*provenanceFixture)
		noAudit bool
		want    error
	}{
		{name: "approved Pending Pod"},
		{name: "Pod name reused", change: func(f *provenanceFixture) { f.query.PodUID = brokerUID("9") }},
		{name: "deleting Pod", change: func(f *provenanceFixture) { f.podDeleting = true }},
		{name: "recreated namespace", change: func(f *provenanceFixture) { f.namespaceUID = brokerUID("9") }},
		{name: "recreated service account", change: func(f *provenanceFixture) { f.serviceAccountUID = brokerUID("9") }},
		{name: "wrong owner kind", change: func(f *provenanceFixture) {
			f.pod["metadata"].(map[string]any)["ownerReferences"] = []any{provenanceOwner("StatefulSet", "wrong-parent", brokerUID("5"))}
		}},
		{name: "wrong Deployment UID", change: func(f *provenanceFixture) { f.replicaSetParentUID = brokerUID("9") }},
		{name: "no CREATE audit", noAudit: true},
		{name: "unscoped CREATE audit", change: func(f *provenanceFixture) { f.unscopedAudit = true }},
		{name: "audit unavailable", change: func(f *provenanceFixture) { f.auditUnavailable = true }, want: ErrApprovalUnavailable},
		{name: "audited but unapproved image", change: func(f *provenanceFixture) { f.unapprovedImage = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			wire := deploymentPodApprovalWire(t, f)
			var approval deploymentrender.PodObservationApproval
			if err := json.Unmarshal([]byte(wire), &approval); err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(f)
			}
			cfg := f.config(t)
			if tc.noAudit {
				cfg.Audit = provenanceAuditRead(func(context.Context, kubeobserve.UID) ([]byte, error) { return nil, nil })
			}
			observer := deploymentPodObserverForTest(t, cfg)
			got, err := observer.ObserveApproved(t.Context(), f.query.PodName, f.query.PodUID, f.images.image.Reference, approval)
			if tc.change != nil || tc.noAudit {
				if got != nil || err != tc.want {
					t.Fatalf("contradicted or unavailable Pod approval returned %+v, error = %v", got, err)
				}
				return
			}
			raw, errMarshal := json.Marshal(f.pod)
			if errMarshal != nil {
				t.Fatal(errMarshal)
			}
			digest, errDigest := podshape.FinalCreate(raw)
			if errDigest != nil {
				t.Fatal(errDigest)
			}
			pin := cfg.Kubernetes.Deployment
			owner := kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "worker-blue-b28f", UID: kubeobserve.UID(brokerUID("5")), Controller: true}
			if err != nil || got == nil || got.Pod.Name != f.query.PodName || string(got.Pod.UID) != f.query.PodUID ||
				got.Pod.Namespace != f.key.Address.AccountID || got.NamespaceUID != cfg.Kubernetes.NamespaceUID ||
				got.Pod.ServiceAccountName != f.key.Address.ApplicationID || got.ServiceAccountUID != pin.ServiceAccountUID ||
				got.Controller != owner || got.Deployment.Name != pin.Name || got.Deployment.UID != pin.UID ||
				got.AuditID != brokerUID("4") || got.TemplateDigest != digest || got.CompletedAt.IsZero() {
				t.Fatalf("expected exact Pending Pod provenance, got %+v, error = %v", got, err)
			}
		})
	}
}

func TestDeploymentPodObserverRejectsApprovalOutsideInstalledSlot(t *testing.T) {
	f := newProvenanceFixture(t)
	wire := deploymentPodApprovalWire(t, f)
	f.onKubeRead = func(path string) { t.Errorf("invalid approval reached Kubernetes: %s", path) }
	cfg := f.config(t)
	observer := deploymentPodObserverForTest(t, cfg)
	for _, tc := range []struct{ name, before, after string }{
		{"wrong namespace", f.key.Address.AccountID, "other"},
		{"wrong service account", f.key.Address.ApplicationID, "iap-00000000000000001"},
		{"wrong application image", f.images.image.Reference, "registry.test/apps/foreign@" + provenanceDigest("9")},
		{"Job approval", `"version":1`, `"version":1,"job":{"name":"iori-job-` + strings.Repeat("a", 52) + `","creator":"system:serviceaccount:kube-system:job-controller","labels":["slot"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var approval deploymentrender.PodObservationApproval
			if err := json.Unmarshal([]byte(strings.Replace(wire, tc.before, tc.after, 1)), &approval); err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveApproved(t.Context(), f.query.PodName, f.query.PodUID, f.images.image.Reference, approval)
			if got != nil || err != ErrApprovalUnavailable {
				t.Fatalf("foreign approval returned %+v, error = %v", got, err)
			}
		})
	}
}

func deploymentPodApprovalWire(t *testing.T, f *provenanceFixture) string {
	t.Helper()
	launch, err := f.renderer.RenderApprovedLaunch(t.Context(), f.key, f.target, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := launch.PodObservationApproval()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	return string(wire)
}

func deploymentPodObserverForTest(t *testing.T, cfg ApprovalObserverConfig) *DeploymentPodObserver {
	t.Helper()
	observer, err := NewDeploymentPodObserver(cfg.Kubernetes, cfg.Audit, cfg.AuditWebhook, cfg.PodCreator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.pods.CloseIdleConnections)
	return observer
}
