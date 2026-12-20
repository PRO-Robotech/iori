// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDirectDeploymentDatabaseNetworkLabel(t *testing.T) {
	approval := testDirectApproval()
	approval.Namespace = "acc0123456789abcdefg"
	approval.FederationTokenAudience, approval.VaultAudience = "https://kaname.test", "https://vault.test"
	approval.DatabaseNetworkLabel = strings.Repeat("a", 48)
	p := directPodFixture(approval)
	p.Metadata.Namespace, p.Metadata.Name = approval.Namespace, "worker-5ff5d-cf5b9"
	p.Metadata.Labels = map[string]string{deploymentEnvironmentLabel: "ien-0123456789abcdefg",
		workloaddelivery.DatabaseNetworkLabel: approval.DatabaseNetworkLabel}
	p.Metadata.Owners = []podOwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "worker-5ff5d", UID: "ab0d28de-91a7-4ed6-8bf8-132ff9dc772a", Controller: true}}
	p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = approval.FederationTokenAudience
	p.Spec.RestartPolicy = "Always"
	h, err := New(Config{Namespaces: []string{approval.Namespace}, CarrierImage: testCarrier,
		ResolveDirectDeployment: func(context.Context, DirectDeploymentApprovalQuery) (*DirectApproval, error) { return &approval, nil }})
	if err != nil {
		t.Fatal(err)
	}
	requestFor := func(pod pod) request {
		req := testRequest(pod)
		req.Namespace, req.Name = pod.Metadata.Namespace, pod.Metadata.Name
		return req
	}
	change := call(t, h, "/mutate", requestFor(p))
	if !change.Allowed {
		t.Fatalf("approved application revision denied: %+v", change.Status)
	}
	final := applyDirectPatch(t, p, change.Patch)
	old := requestFor(final)
	for _, name := range []string{"worker-5ff5d-cf5b9", "worker-5ff5d-mk3d7"} {
		final.Metadata.Name = name
		if result := call(t, h, "/validate", requestFor(final)); !result.Allowed {
			t.Fatal("another replica of the same revision was denied the common label")
		}
	}
	final.Metadata.Name = p.Metadata.Name
	final.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel] = strings.Repeat("b", 48)
	assertDeniedDirect(t, h, "/validate", requestFor(final))
	assertDeniedDirect(t, h, "/validate", directUpdate(requestFor(final), old))
	final.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel] = approval.DatabaseNetworkLabel
	final.Metadata.Annotations = nil
	assertDeniedDirect(t, h, "/validate", requestFor(final))
}

func TestResolveDirectDeploymentApproval(t *testing.T) {
	approval := testDirectApproval()
	approval.Namespace = "acc0123456789abcdefg"
	approval.FederationTokenAudience, approval.VaultAudience = "https://kaname.test", "https://vault.test"
	p := directPodFixture(approval)
	p.Metadata.Namespace, p.Metadata.Name = approval.Namespace, "worker-5ff5d-cf5b9"
	p.Metadata.Labels = map[string]string{deploymentEnvironmentLabel: "ien-0123456789abcdefg"}
	p.Metadata.Owners = []podOwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "worker-5ff5d", UID: "ab0d28de-91a7-4ed6-8bf8-132ff9dc772a", Controller: true}}
	p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = approval.FederationTokenAudience
	p.Spec.RestartPolicy = "Always"
	patch, err := p.checkDirect(testCarrier, approval, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	final := applyDirectPatch(t, p, raw)
	requestFor := func(p pod) request {
		req := testRequest(p)
		req.Namespace, req.Name = p.Metadata.Namespace, p.Metadata.Name
		return req
	}
	req := requestFor(final)
	expected := DirectDeploymentApprovalQuery{
		Namespace: approval.Namespace, ServiceAccount: approval.ServiceAccount, EnvironmentID: "ien-0123456789abcdefg",
		ReplicaSetName: "worker-5ff5d", ReplicaSetUID: "ab0d28de-91a7-4ed6-8bf8-132ff9dc772a",
		ProfileID: approval.ProfileID, ProfileDigest: approval.ProfileDigest, LaunchPlanDigest: approval.LaunchPlanDigest,
		AssignmentGeneration: approval.AssignmentGeneration, Revision: approval.Revision,
	}
	var calls int
	var dependencyError error
	selected := approval
	h, err := New(Config{Namespaces: []string{approval.Namespace}, CarrierImage: testCarrier,
		ResolveDirectDeployment: func(ctx context.Context, q DirectDeploymentApprovalQuery) (*DirectApproval, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("approval lookup has no admission deadline")
			}
			if q != expected {
				return nil, errors.New("lookup scope disagrees with the live controller chain")
			}
			return &selected, dependencyError
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := call(t, h, "/validate", req); !got.Allowed || len(got.Patch) != 0 {
		t.Fatalf("approved final Pod was rejected: %+v", got)
	}
	dryRun := req
	dryRun.DryRun = true
	if got := call(t, h, "/validate", dryRun); !got.Allowed || len(got.AuditAnnotations) != 0 || calls != 2 {
		t.Fatalf("dry-run omitted its read-only lookup or produced evidence: %+v, lookups %d", got, calls)
	}

	final.Metadata.Owners[0].UID = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772c"
	changedOwner := requestFor(final)
	assertDeniedDirect(t, h, "/validate", changedOwner)
	if calls != 3 {
		t.Fatalf("validly shaped replacement ReplicaSet did not reach the live lookup: %d", calls)
	}
	assertDeniedDirect(t, h, "/validate", directUpdate(changedOwner, req))
	final.Metadata.Namespace = "acc1123456789abcdefg"
	assertDeniedDirect(t, h, "/validate", requestFor(final))
	if calls != 3 {
		t.Fatalf("a changed UPDATE or unmanaged namespace reached the lookup: %d", calls)
	}

	dependencyError = errors.New("approval service unavailable")
	assertDeniedDirect(t, h, "/validate", req)
	dependencyError = nil
	selected.Revision = "8"
	assertDeniedDirect(t, h, "/validate", req)
	if calls != 5 {
		t.Fatalf("the validator reused a prior approval: %d lookups", calls)
	}

	selected = approval
	creator := podCreator{Username: "system:serviceaccount:kube-system:replicaset-controller",
		UID: "9387e4cc-1667-4e84-ab3d-2b03256ce8a3"}
	requestForCreator := func(p pod) request {
		req := requestFor(p)
		req.User = creator
		req.UID = "d99ebe59-e07c-46bb-a81f-fcfcba262856"
		return req
	}
	var recorded []DeploymentPodCandidate
	var writeErr error
	installed, err := New(Config{CarrierImage: testCarrier,
		RegisterDeploymentPod: func(_ context.Context, candidate DeploymentPodCandidate) error {
			if writeErr != nil {
				return writeErr
			}
			recorded = append(recorded, candidate)
			return nil
		},
		AuthorizeDeploymentCreate: func(_ context.Context, username, uid string) error {
			if username != creator.Username || uid != creator.UID {
				return errors.New("different ReplicaSet creator")
			}
			return nil
		},
		ResolveDirectDeployment: func(_ context.Context, q DirectDeploymentApprovalQuery) (*DirectApproval, error) {
			calls++
			if q != expected {
				return nil, errors.New("unexpected deployment lookup")
			}
			return &selected, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mutated := call(t, installed, "/mutate", requestForCreator(p))
	if !mutated.Allowed || len(mutated.Patch) == 0 || len(mutated.AuditAnnotations) != 0 || len(recorded) != 0 {
		t.Fatalf("approved base Pod was not mutated: %+v, status %+v", mutated, mutated.Status)
	}
	admitted := requestForCreator(applyDirectPatch(t, p, mutated.Patch))
	if got := call(t, installed, "/validate", admitted); !got.Allowed {
		t.Fatalf("the installed validator rejected the mutation: %+v", got)
	}
	if len(recorded) != 1 || recorded[0].Query != expected || recorded[0].AdmissionUID != admitted.UID ||
		recorded[0].PodName != admitted.Name || recorded[0].CreatorUID != creator.UID {
		t.Fatalf("the final CREATE did not record the exact candidate: %+v", recorded)
	}
	verifySignedDeploymentWitness(t, recorded[0])
	admitted.User.UID = "22d25752-6aa1-463c-85cc-97ce2f6c53d6"
	assertDeniedDirect(t, installed, "/validate", admitted)
	admitted.User = creator
	admitted.User.Username = "system:serviceaccount:kube-system:job-controller"
	assertDeniedDirect(t, installed, "/validate", admitted)
	outside := p
	outside.Metadata.Namespace = "kube-system"
	assertDeniedDirect(t, installed, "/mutate", requestForCreator(outside))
	if calls != 7 {
		t.Fatalf("an untrusted actor or infrastructure namespace reached the account lookup: %d", calls)
	}
	admitted.User = creator
	admitted.DryRun = true
	if got := call(t, installed, "/validate", admitted); !got.Allowed || len(recorded) != 1 {
		t.Fatalf("dry-run wrote final CREATE evidence: %+v", got)
	}
	admitted.DryRun = false
	writeErr = errors.New("witness journal unavailable")
	if got := call(t, installed, "/validate", admitted); got.Allowed || got.Status == nil || got.Status.Code != 503 || len(got.AuditAnnotations) != 0 {
		t.Fatalf("final CREATE was allowed without a durable witness: %+v", got)
	}
}

func verifySignedDeploymentWitness(t *testing.T, candidate DeploymentPodCandidate) {
	t.Helper()
	w := DeploymentPodWitness{Candidate: candidate, InstallationID: "fixture", ClusterID: "kind", ProjectID: "prj0123456789abcdefg",
		TargetID: "workload", ComponentID: "worker", ProtectedTargetsDigest: candidate.Query.LaunchPlanDigest,
		NamespaceUID: "56eef552-17bc-48b1-9161-5c6f04ec2df5", ServiceAccountUID: "56eef552-17bc-48b1-9161-5c6f04ec2df6",
		DeploymentUID: "56eef552-17bc-48b1-9161-5c6f04ec2df7", KanameServiceAccountID: "sva0123456789abcdefg",
		KanameClientID: "soc0123456789abcdefg"}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignDeploymentPodWitness(w, private)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyDeploymentPodWitness(signed, public); got != w || err != nil {
		t.Fatalf("final CREATE witness did not round-trip: %v", err)
	}
	foreign := bytes.Replace(signed, []byte(w.ProjectID), []byte("prj1123456789abcdefg"), 1)
	if bytes.Equal(foreign, signed) {
		t.Fatal("fixture did not replace the signed project")
	}
	if _, err := VerifyDeploymentPodWitness(foreign, public); err == nil {
		t.Fatal("foreign project retained a valid CREATE signature")
	}
}
