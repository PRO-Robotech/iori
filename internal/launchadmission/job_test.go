// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const testJobUID = "313d102a-a27e-48d7-8a5d-707b928e0a6e"

func TestProtectedJobAdmissionBindsAuthenticatedCreator(t *testing.T) {
	approval := testProtectedJobApproval()
	h := newDirectHandler(t, "", approval)
	base := protectedJobPod(approval)
	final := injectProtectedJobPod(t, h, approval, base)
	req := namedDirectRequest(final)
	if err := CheckFinalPodWithDirectApproval(req.Object, approval.Namespace, testCarrier, "", &approval); err != nil {
		t.Fatalf("read-back rejected the installed Job Pod: %v", err)
	}
	for _, user := range []podCreator{
		{},
		{Username: "system:kube-controller-manager", UID: approval.Job.CreatorUID},
		{Username: approval.Job.Creator},
		{Username: approval.Job.Creator, UID: "other-uid"},
	} {
		mutation, validation := testRequest(base), req
		mutation.User, validation.User = user, user
		assertDeniedDirect(t, h, "/mutate", mutation)
		assertDeniedDirect(t, h, "/validate", validation)
	}
	req.User = installedJobCreator(approval)
	digest, err := podshape.FinalCreate(req.Object)
	if err != nil {
		t.Fatal(err)
	}
	if out := call(t, h, "/validate", req); !out.Allowed || out.AuditAnnotations[podshape.AuditAnnotationKeyForPod(final.Metadata.UID)] != digest {
		t.Fatalf("Job CREATE was not authenticated and attested: %+v", out)
	}
	req.DryRun = true
	if out := call(t, h, "/validate", req); !out.Allowed || len(out.AuditAnnotations) != 0 {
		t.Fatalf("Job dry run returned unexpected audit evidence: %+v", out)
	}
}

func TestProtectedJobAdmissionRequiresExactControllingReference(t *testing.T) {
	approval := testProtectedJobApproval()
	h := newDirectHandler(t, "", approval)
	for _, test := range []struct {
		name string
		edit func(*pod)
	}{
		{"missing owner", func(p *pod) { p.Metadata.Owners = nil }},
		{"noncontrolling Job", func(p *pod) { p.Metadata.Owners[0].Controller = false }},
		{"different API version", func(p *pod) { p.Metadata.Owners[0].APIVersion = "batch/v1beta1" }},
		{"different kind", func(p *pod) { p.Metadata.Owners[0].Kind = "Deployment" }},
		{"different name", func(p *pod) { p.Metadata.Owners[0].Name = "iori-job-" + strings.Repeat("b", 52) }},
		{"malformed UID", func(p *pod) { p.Metadata.Owners[0].UID = "wrong-job-uid" }},
		{"same UID as Pod", func(p *pod) { p.Metadata.Owners[0].UID = p.Metadata.UID }},
		{"multiple controlling references", func(p *pod) { p.Metadata.Owners = append(p.Metadata.Owners, p.Metadata.Owners[0]) }},
		{"restarting Pod", func(p *pod) { p.Spec.RestartPolicy = "Always" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := protectedJobPod(approval)
			final := injectProtectedJobPod(t, h, approval, protectedJobPod(approval))
			test.edit(&base)
			test.edit(&final)
			mutation, validation := testRequest(base), namedDirectRequest(final)
			mutation.User, validation.User = installedJobCreator(approval), installedJobCreator(approval)
			assertDeniedDirect(t, h, "/mutate", mutation)
			assertDeniedDirect(t, h, "/validate", validation)
			if err := CheckFinalPodWithDirectApproval(validation.Object, approval.Namespace, testCarrier, "", &approval); err == nil {
				t.Fatal("read-back accepted wrong Job ownership")
			}
		})
	}
}

func TestProtectedJobPodUpdatesKeepControllingReference(t *testing.T) {
	approval := testProtectedJobApproval()
	h := newDirectHandler(t, "", approval)
	p := injectProtectedJobPod(t, h, approval, protectedJobPod(approval))
	old := namedDirectRequest(p)
	p.Spec.NodeName = "scheduled-worker"
	update := directUpdate(namedDirectRequest(p), old)
	update.User = podCreator{Username: "system:kube-scheduler"}
	if out := call(t, h, "/validate", update); !out.Allowed || len(out.AuditAnnotations) != 0 {
		t.Fatalf("ordinary Job Pod update returned unexpected result: %+v", out)
	}
	p.Spec.Ephemeral = []json.RawMessage{json.RawMessage(`{"name":"debugger"}`)}
	ephemeral := directUpdate(namedDirectRequest(p), old)
	ephemeral.SubResource = "ephemeralcontainers"
	assertDeniedDirect(t, h, "/validate", ephemeral)
	p.Spec.Ephemeral = nil
	p.Metadata.Owners[0].UID = "1a0ce384-95d6-4845-976e-73749ebf8985"
	changed := directUpdate(namedDirectRequest(p), old)
	changed.User = installedJobCreator(approval)
	assertDeniedDirect(t, h, "/validate", changed)
}

func TestDeploymentApprovalRejectsProtectedJobOwner(t *testing.T) {
	job := testProtectedJobApproval()
	h := newDirectHandler(t, "", job)
	final := injectProtectedJobPod(t, h, job, protectedJobPod(job))
	approval := job
	approval.Job = nil
	deploymentHandler := newDirectHandler(t, "", approval)
	req := namedDirectRequest(final)
	assertDeniedDirect(t, deploymentHandler, "/validate", req)
	assertDeniedDirect(t, deploymentHandler, "/mutate", testRequest(protectedJobPod(job)))
	if err := CheckFinalPodWithDirectApproval(req.Object, approval.Namespace, testCarrier, "", &approval); err == nil {
		t.Fatal("Deployment read-back accepted a controlling Job reference")
	}
	final.Metadata.Owners[0].APIVersion, final.Metadata.Owners[0].Kind = "apps/v1", "ReplicaSet"
	final.Spec.RestartPolicy = "Always"
	delete(final.Metadata.Annotations, workloaddelivery.DurableJobPrepareAnnotation)
	installer := &final.Spec.InitContainers[0]
	installer.Args = installer.Args[:len(installer.Args)-1]
	if out := call(t, deploymentHandler, "/validate", namedDirectRequest(final)); !out.Allowed {
		t.Fatalf("existing Deployment profile rejected its ReplicaSet Pod: %+v", out)
	}
}

func TestProtectedJobApprovalRequiresInstalledIdentity(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*DirectApproval)
	}{
		{"missing name", func(a *DirectApproval) { a.Job.Name = "" }},
		{"noncanonical name", func(a *DirectApproval) { a.Job.Name = "regular-job" }},
		{"missing creator", func(a *DirectApproval) { a.Job.Creator = "" }},
		{"anonymous creator", func(a *DirectApproval) { a.Job.Creator = "system:anonymous" }},
		{"invalid creator UID", func(a *DirectApproval) { a.Job.CreatorUID = "x y" }},
		{"without federation", func(a *DirectApproval) { a.FederationTokenAudience = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			approval := testProtectedJobApproval()
			test.edit(&approval)
			if _, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{approval}}); err == nil {
				t.Fatal("accepted an invalid Job approval installation")
			}
		})
	}
	approval := testProtectedJobApproval()
	approval.Job.CreatorUID = ""
	h := newDirectHandler(t, "", approval)
	base := protectedJobPod(approval)
	creator := installedJobCreator(approval)
	approval.Job.Creator = "system:serviceaccount:kube-system:other-controller"
	req := testRequest(base)
	req.User = creator
	if out := call(t, h, "/mutate", req); !out.Allowed {
		t.Fatalf("admission lost the installed creator without an optional UID: %+v", out)
	}
	req.User = installedJobCreator(approval)
	assertDeniedDirect(t, h, "/mutate", req)
}

func testProtectedJobApproval() DirectApproval {
	approval := testDirectApproval()
	approval.FederationTokenAudience, approval.VaultAudience = "https://kaname.test/federation", "https://vault.test"
	approval.Job = &DirectJobApproval{Name: "iori-job-" + strings.Repeat("a", 52),
		Creator: "system:serviceaccount:kube-system:job-controller", CreatorUID: "native-controller-uid"}
	return approval
}

func protectedJobPod(approval DirectApproval) pod {
	p := directPodFixture(approval)
	p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = approval.FederationTokenAudience
	p.Metadata.Annotations[workloaddelivery.DurableJobPrepareAnnotation] = workloaddelivery.DurableJobPrepareProfile
	p.Metadata.Owners = []podOwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: approval.Job.Name, UID: testJobUID, Controller: true}}
	p.Spec.RestartPolicy = "Never"
	return p
}

func installedJobCreator(approval DirectApproval) podCreator {
	return podCreator{Username: approval.Job.Creator, UID: approval.Job.CreatorUID}
}

func injectProtectedJobPod(t *testing.T, h http.Handler, approval DirectApproval, p pod) pod {
	t.Helper()
	req := testRequest(p)
	req.User = installedJobCreator(approval)
	out := call(t, h, "/mutate", req)
	if !out.Allowed || out.PatchType != "JSONPatch" || len(out.AuditAnnotations) != 0 {
		t.Fatalf("could not inject the approved Job Pod: %+v", out)
	}
	return applyDirectPatch(t, p, out.Patch)
}

func TestProtectedJobAdmissionRequiresDurablePrepare(t *testing.T) {
	approval := testProtectedJobApproval()
	handler := newDirectHandler(t, "", approval)
	creator := installedJobCreator(approval)
	base := protectedJobPod(approval)
	admitted := injectProtectedJobPod(t, handler, approval, base)
	wantArgs := []string{"--install", "--prepare-values", workloaddelivery.ConfigFile, approval.MaterialDigest, workloaddelivery.DurableJobPrepareArg}
	if len(admitted.Spec.InitContainers) != 1 || !slices.Equal(admitted.Spec.InitContainers[0].Args, wantArgs) {
		t.Fatalf("expected one Job init with durable Prepare: %+v", admitted.Spec.InitContainers)
	}
	for _, test := range []struct {
		name string
		edit func(*pod)
		hook string
	}{
		{name: "missing durable annotation at mutation", hook: "/mutate", edit: func(p *pod) {
			delete(p.Metadata.Annotations, workloaddelivery.DurableJobPrepareAnnotation)
		}},
		{name: "missing durable annotation at validation", hook: "/validate", edit: func(p *pod) {
			delete(p.Metadata.Annotations, workloaddelivery.DurableJobPrepareAnnotation)
		}},
		{name: "unsupported sealed version", hook: "/validate", edit: func(p *pod) {
			p.Metadata.Annotations[workloaddelivery.DurableJobPrepareAnnotation] = "v2"
		}},
		{name: "missing durable argument at mutation", hook: "/mutate", edit: func(p *pod) {
			p.Spec.InitContainers[0].Args = p.Spec.InitContainers[0].Args[:4]
		}},
		{name: "missing durable argument at validation", hook: "/validate", edit: func(p *pod) {
			p.Spec.InitContainers[0].Args = p.Spec.InitContainers[0].Args[:4]
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := injectProtectedJobPod(t, handler, approval, protectedJobPod(approval))
			test.edit(&p)
			req := namedDirectRequest(p)
			req.User = creator
			assertDeniedDirect(t, handler, test.hook, req)
			if err := CheckFinalPodWithDirectApproval(req.Object, approval.Namespace, testCarrier, "", &approval); err == nil {
				t.Fatal("delivery observation accepted a Pod without the approved durable Prepare requirement")
			}
		})
	}
	unmutated := namedDirectRequest(protectedJobPod(approval))
	unmutated.User = creator
	assertDeniedDirect(t, handler, "/validate", unmutated)
}
