// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	testNamespace    = "account-a"
	testUID          = "namespace-uid"
	testJobUID       = "job-uid"
	testDigest       = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testImage        = "registry.example.com/iori/fence@" + testDigest
	testRunImage     = "registry.example.com/app/migration@" + testDigest
	testFenceAuditID = "239e6b3d-35c7-42fb-8255-32d17fea9240"
)

type document = map[string]any

type evidence struct {
	reservation   *jobledger.Entry
	namespaceErr  error
	ticketErr     error
	templateErr   error
	retainedJob   jobledger.Physical
	retainedErr   error
	activation    string
	activationErr error
	reservations  int
	namespaces    int
	templates     int
	retainedReads int
}

func (e *evidence) ReadOpenActivation(_ context.Context, gate jobledger.Gate) (string, error) {
	if e.reservation == nil || e.reservation.Admission.Gate != gate {
		return "", jobledger.ErrStale
	}
	return e.activation, e.activationErr
}

func (e *evidence) ReadSlot(_ context.Context, s jobledger.Slot) (*jobledger.Entry, error) {
	e.reservations++
	if e.reservation != nil && e.reservation.Ticket.Slot != s {
		return nil, nil
	}
	return e.reservation, e.ticketErr
}

func (e *evidence) VerifyNamespace(_ context.Context, slot jobledger.Slot) error {
	e.namespaces++
	if slot.ClusterID != "cluster-a" || slot.Namespace != testNamespace || slot.NamespaceUID != testUID {
		return jobledger.ErrDenied
	}
	return e.namespaceErr
}

func (e *evidence) Read(_ context.Context, ticket jobledger.Ticket) (jobledger.Physical, error) {
	e.retainedReads++
	if e.reservation == nil || ticket != e.reservation.Ticket {
		return jobledger.Physical{}, jobledger.ErrDenied
	}
	return e.retainedJob, e.retainedErr
}

func (e *evidence) VerifyRunTemplate(_ context.Context, ticket jobledger.Ticket, template json.RawMessage) error {
	e.templates++
	if e.reservation == nil || ticket != e.reservation.Ticket || !strings.Contains(string(template), testRunImage) {
		return jobledger.ErrDenied
	}
	return e.templateErr
}

func testTicket() jobledger.Ticket {
	address := store.Address{AccountID: testNamespace, ProjectID: "project", ApplicationID: "migration", EnvironmentID: "prod"}
	key := jobledger.Key{InstallationID: "installation", Address: address, ComponentID: "schema", RunKey: "initial"}
	return jobledger.Ticket{
		Key: key, Scope: jobledger.Scope{InstallationID: key.InstallationID, OwnerID: "owner", TargetID: "jobs", Address: address},
		Pair: jobledger.Pair{Generation: 3, Revision: 4, TargetsDigest: testDigest}, ControllerID: "controller",
		DefinitionDigest: testDigest, ChangeDigest: testDigest, ImageDigest: testDigest,
		Slot:      jobledger.Slot{ClusterID: "cluster-a", Namespace: testNamespace, NamespaceUID: testUID, Name: jobledger.JobName(key)},
		RunMarker: "run-" + strings.Repeat("a", 64), FenceMarker: "fence-" + strings.Repeat("b", 64),
	}
}

func startEvidence() *evidence {
	ticket := testTicket()
	gate := jobledger.Gate{Scope: ticket.Scope, Pair: ticket.Pair, ControllerID: ticket.ControllerID, Open: true}
	return &evidence{reservation: &jobledger.Entry{State: jobledger.Reserved, Ticket: ticket,
		Admission: jobledger.PolicyAdmission{Gate: gate}}}
}

func startFenceEvidence() *evidence {
	e := startEvidence()
	e.reservation.FenceClaimed = true
	gate := e.reservation.Admission.Gate
	gate.Open = false
	gate.Pair.Generation++
	e.reservation.FenceDispatch = jobledger.FenceDispatch{Gate: gate, AuditID: testFenceAuditID}
	return e
}

func testConfig(e *evidence) Config {
	return Config{
		InstallationID: "installation", ClusterID: "cluster-a", Namespace: testNamespace, NamespaceUID: testUID,
		SentinelImage: testImage, MatchLabels: map[string]string{"scope": "migration"},
		Writer:       Identity{Username: "system:serviceaccount:owner:jobs", UID: "writer-uid"},
		StatusWriter: Identity{Username: "system:serviceaccount:kube-system:job-controller", UID: "executor-uid"},
		Reservations: e, NamespaceVerifier: e, RunTemplates: e,
	}
}

func newTestHandler(t *testing.T, cfg Config) http.Handler {
	t.Helper()
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func nativeJob(fence bool) document {
	ticket := testTicket()
	kind, marker, parallelism := kubeobserve.JobKindRun, ticket.RunMarker, 1
	podSpec := document{
		"restartPolicy": "Never", "serviceAccountName": "migration", "serviceAccount": "migration",
		"automountServiceAccountToken": false, "containers": []any{document{"name": "app", "image": testRunImage}},
	}
	if fence {
		kind, marker, parallelism = kubeobserve.JobKindFence, ticket.FenceMarker, 0
		podSpec = document{
			"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false,
			"dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler", "securityContext": document{},
			"terminationGracePeriodSeconds": 30,
			"containers": []any{document{
				"name": "fence", "image": testImage, "command": []string{"/bin/false"}, "resources": document{},
				"imagePullPolicy": "IfNotPresent", "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
			}},
		}
	}
	return document{
		"apiVersion": "batch/v1", "kind": "Job",
		"metadata": document{
			"name": ticket.Slot.Name, "namespace": testNamespace, "uid": testJobUID, "generation": 1,
			"creationTimestamp": "2026-12-05T14:05:00Z", "labels": document{"scope": "migration"},
			"annotations": document{
				kubeobserve.JobCommandAnnotation: marker, kubeobserve.JobKindAnnotation: kind,
				kubeobserve.JobNamespaceUIDAnnotation: testUID,
			},
			"finalizers": []string{kubeobserve.JobRetentionFinalizer},
		},
		"spec": document{
			"suspend": fence, "parallelism": parallelism, "completions": 1, "backoffLimit": 0,
			"completionMode": "NonIndexed", "manualSelector": false, "podReplacementPolicy": "Failed",
			"selector": document{"matchLabels": document{"batch.kubernetes.io/controller-uid": testJobUID}},
			"template": document{
				"metadata": document{"creationTimestamp": nil, "labels": document{
					"batch.kubernetes.io/job-name": ticket.Slot.Name, "batch.kubernetes.io/controller-uid": testJobUID,
					"job-name": ticket.Slot.Name, "controller-uid": testJobUID,
				}},
				"spec": podSpec,
			},
		},
		"status": document{},
	}
}

func nativeNamespace(name string) document {
	return document{
		"apiVersion": "v1", "kind": "Namespace",
		"metadata": document{"name": name, "uid": testUID, "labels": document{"kubernetes.io/metadata.name": name}},
		"spec":     document{"finalizers": []string{"kubernetes"}},
		"status":   document{"phase": "Active"},
	}
}

func jobRequest(operation, sub string, user Identity, object, old document) document {
	return document{
		"uid": "review-101", "name": testTicket().Slot.Name, "namespace": testNamespace,
		"operation": operation, "subResource": sub, "userInfo": user,
		"kind":     document{"group": "batch", "version": "v1", "kind": "Job"},
		"resource": document{"group": "batch", "version": "v1", "resource": "jobs"},
		"object":   object, "oldObject": old,
	}
}

func namespaceRequest(name, operation, sub string, object, old document) document {
	return document{
		"uid": "review-101", "name": name, "namespace": name, "operation": operation, "subResource": sub,
		"kind":     document{"version": "v1", "kind": "Namespace"},
		"resource": document{"version": "v1", "resource": "namespaces"},
		"object":   object, "oldObject": old,
	}
}

func checkReview(t *testing.T, h http.Handler, req document, allowed bool, status int) map[string]string {
	t.Helper()
	body, err := json.Marshal(document{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": req})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	var review struct {
		APIVersion string
		Kind       string
		Response   struct {
			UID     string
			Allowed bool
			Status  struct {
				Code    int
				Reason  string
				Message string
			}
			AuditAnnotations map[string]string
		}
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &review) != nil ||
		review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" ||
		review.Response.UID != "review-101" || review.Response.Allowed != allowed || review.Response.Status.Code != status {
		t.Fatalf("want allowed=%v status=%d, HTTP status %d, body %s", allowed, status, recorder.Code, recorder.Body.String())
	}
	if review.Response.AuditAnnotations[kubeobserve.JobFenceCreateDenialAuditAnnotation] != "" &&
		(review.Response.Status.Reason != "Forbidden" || review.Response.Status.Message != kubeobserve.JobFenceCreateRetainedRunDenialMessage) {
		t.Fatalf("unexpected audit-bearing denial: %s", recorder.Body.String())
	}
	return review.Response.AuditAnnotations
}

func objectAt(o document, path ...string) document {
	for _, key := range path {
		o = o[key].(document)
	}
	return o
}

func TestReservedJobCreate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(document, *evidence)
		status int
	}{
		{"native approved run", nil, 0},
		{"in-flight run can win after fence claim", func(_ document, e *evidence) { e.reservation.FenceClaimed = true }, 0},
		{"untrusted writer", func(r document, _ *evidence) { r["userInfo"] = Identity{Username: "someone", UID: "writer-uid"} }, 403},
		{"recreated writer identity", func(r document, _ *evidence) {
			r["userInfo"] = Identity{Username: testConfig(nil).Writer.Username, UID: "later-uid"}
		}, 403},
		{"unreserved name", func(_ document, e *evidence) { e.reservation = nil }, 403},
		{"legacy reservation cannot authorize a new real Job", func(_ document, e *evidence) {
			e.reservation.Admission = jobledger.PolicyAdmission{}
		}, 403},
		{"admission from a different epoch", func(_ document, e *evidence) { e.reservation.Admission.Gate.Pair.Generation++ }, 403},
		{"resolved reservation", func(_ document, e *evidence) { e.reservation.State = jobledger.Created }, 403},
		{"unexpected pre-bound UID", func(_ document, e *evidence) { e.reservation.Object.UID = testJobUID }, 403},
		{"wrong run marker", func(r document, _ *evidence) {
			objectAt(r, "object", "metadata", "annotations")[kubeobserve.JobCommandAnnotation] = testTicket().FenceMarker
		}, 403},
		{"different valid run marker", func(r document, _ *evidence) {
			objectAt(r, "object", "metadata", "annotations")[kubeobserve.JobCommandAnnotation] = "run-" + strings.Repeat("b", 64)
		}, 403},
		{"wrong namespace UID annotation", func(r document, _ *evidence) {
			objectAt(r, "object", "metadata", "annotations")[kubeobserve.JobNamespaceUIDAnnotation] = "replacement"
		}, 403},
		{"missing scope label", func(r document, _ *evidence) { delete(objectAt(r, "object", "metadata", "labels"), "scope") }, 403},
		{"unexpected Job routing label", func(r document, _ *evidence) { objectAt(r, "object", "metadata", "labels")["route"] = "other" }, 403},
		{"live namespace UID or phase mismatch", func(_ document, e *evidence) { e.namespaceErr = jobledger.ErrDenied }, 403},
		{"namespace read unavailable", func(_ document, e *evidence) { e.namespaceErr = errors.New("transport failure") }, 503},
		{"journal unavailable", func(_ document, e *evidence) { e.ticketErr = errors.New("remote WAL gate failed") }, 503},
		{"approved render mismatch", func(_ document, e *evidence) { e.templateErr = jobledger.ErrDenied }, 403},
		{"approved render unavailable", func(_ document, e *evidence) { e.templateErr = errors.New("renderer offline") }, 503},
		{"wrong application identity", func(r document, _ *evidence) {
			objectAt(r, "object", "spec", "template", "spec")["serviceAccountName"] = "other"
		}, 403},
		{"token automount", func(r document, _ *evidence) {
			objectAt(r, "object", "spec", "template", "spec")["automountServiceAccountToken"] = true
		}, 403},
		{"preexisting owner reference", func(r document, _ *evidence) {
			objectAt(r, "object", "metadata")["ownerReferences"] = []any{document{"uid": "owner"}}
		}, 403},
		{"wrong native Job selector", func(r document, _ *evidence) {
			objectAt(r, "object", "spec", "selector", "matchLabels")["batch.kubernetes.io/controller-uid"] = "previous-uid"
		}, 403},
		{"non-native selector expression", func(r document, _ *evidence) {
			objectAt(r, "object", "spec", "selector")["matchExpressions"] = []any{document{"key": "fake"}}
		}, 403},
		{"missing retention", func(r document, _ *evidence) { delete(objectAt(r, "object", "metadata"), "finalizers") }, 403},
		{"early TTL", func(r document, _ *evidence) { objectAt(r, "object", "spec")["ttlSecondsAfterFinished"] = 0 }, 403},
		{"different Job controller", func(r document, _ *evidence) { objectAt(r, "object", "spec")["managedBy"] = "example.com/controller" }, 403},
		{"native dry run is not dispatch", func(r document, _ *evidence) { r["dryRun"] = true }, 403},
		{"converted resource rejected", func(r document, _ *evidence) {
			r["requestResource"] = document{"group": "batch", "version": "v1beta1", "resource": "jobs"}
		}, 400},
		{"forged target name rejected", func(r document, _ *evidence) { r["name"] = "ordinary-job" }, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startEvidence()
			cfg := testConfig(e)
			r := jobRequest("CREATE", "", cfg.Writer, nativeJob(false), nil)
			if tc.change != nil {
				tc.change(r, e)
			}
			checkReview(t, newTestHandler(t, cfg), r, tc.status == 0, tc.status)
			if tc.status == 0 && (e.reservations != 1 || e.namespaces != 1 || e.templates != 1) {
				t.Fatalf("expected independent reservation, namespace and render checks, got %#v", e)
			}
		})
	}
}

func TestJobAdmissionPinsInstallationWhileSharingTheNamespace(t *testing.T) {
	e := startEvidence()
	cfg := testConfig(e)
	for _, fence := range []bool{false, true} {
		e.reservation.FenceClaimed = fence
		foreign := cfg
		foreign.InstallationID = "other-installation"
		checkReview(t, newTestHandler(t, foreign), jobRequest("CREATE", "", cfg.Writer, nativeJob(fence), nil), false, 403)
	}
	job := nativeJob(false)
	address := e.reservation.Ticket.Key.Address
	address.EnvironmentID = "staging"
	e.reservation.Ticket.Key.Address, e.reservation.Ticket.Scope.Address = address, address
	e.reservation.Admission.Gate.Scope.Address = address
	name := jobledger.JobName(e.reservation.Ticket.Key)
	e.reservation.Ticket.Slot.Name = name
	objectAt(job, "metadata")["name"] = name
	labels := objectAt(job, "spec", "template", "metadata", "labels")
	labels["job-name"], labels["batch.kubernetes.io/job-name"] = name, name
	request := jobRequest("CREATE", "", cfg.Writer, job, nil)
	request["name"] = name
	checkReview(t, newTestHandler(t, cfg), request, true, 0)
}

func TestLegacyReservationCanStillCreateItsFenceWithoutAuditProof(t *testing.T) {
	e := startEvidence()
	e.reservation.Admission = jobledger.PolicyAdmission{}
	e.reservation.FenceClaimed = true
	cfg := testConfig(e)
	if audit := checkReview(t, newTestHandler(t, cfg), jobRequest("CREATE", "", cfg.Writer, nativeJob(true), nil), true, 0); len(audit) != 0 {
		t.Fatalf("historical claim produced audit annotations: %v", audit)
	}
}

func TestFenceJobCreateAndStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		alter  func(document, *evidence)
		status int
	}{
		{"defaulted native sentinel", nil, 0},
		{"fence claim absent", func(_ document, e *evidence) { e.reservation.FenceClaimed = false }, 403},
		{"run marker on fence", func(j document, _ *evidence) {
			objectAt(j, "metadata", "annotations")[kubeobserve.JobCommandAnnotation] = testTicket().RunMarker
		}, 403},
		{"fence marker from another ticket", func(j document, _ *evidence) {
			objectAt(j, "metadata", "annotations")[kubeobserve.JobCommandAnnotation] = "fence-" + strings.Repeat("c", 64)
		}, 403},
		{"running sentinel", func(j document, _ *evidence) { objectAt(j, "spec")["suspend"] = false }, 403},
		{"nonzero sentinel parallelism", func(j document, _ *evidence) { objectAt(j, "spec")["parallelism"] = 1 }, 403},
		{"extra sentinel service account", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "spec")["serviceAccountName"] = "migration"
		}, 403},
		{"extra init container", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "spec")["initContainers"] = []any{document{"name": "init", "image": testImage}}
		}, 403},
		{"wrong sentinel command", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "spec")["containers"].([]any)[0].(document)["command"] = []string{"/bin/true"}
		}, 403},
		{"wrong sentinel image", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "spec")["containers"].([]any)[0].(document)["image"] = testRunImage
		}, 403},
		{"unapproved Pod label", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "metadata", "labels")["workload"] = "extra"
		}, 403},
		{"injector annotation", func(j document, _ *evidence) {
			objectAt(j, "spec", "template", "metadata")["annotations"] = document{"example.com/inject": "yes"}
		}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startFenceEvidence()
			cfg := testConfig(e)
			fence := nativeJob(true)
			if tc.alter != nil {
				tc.alter(fence, e)
			}
			audit := checkReview(t, newTestHandler(t, cfg), jobRequest("CREATE", "", cfg.Writer, fence, nil), tc.status == 0, tc.status)
			if tc.status == 0 {
				assertFenceAudit(t, audit, kubeobserve.JobFenceCreateAuditAnnotation, e.reservation.Ticket, "")
			} else if len(audit) != 0 {
				t.Fatalf("denied sentinel produced audit annotations: %v", audit)
			}
			if e.templates != 0 {
				t.Fatal("fence must use the fixed sentinel template")
			}
		})
	}
	e := startFenceEvidence()
	cfg := testConfig(e)
	h := newTestHandler(t, cfg)
	fence := nativeJob(true)
	fence["status"] = document{"ready": 0, "terminating": 0, "uncountedTerminatedPods": document{},
		"conditions": []any{document{"type": "Suspended", "status": "True", "reason": "JobSuspended"}}}
	if audit := checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, fence, nativeJob(true)), true, 0); len(audit) != 0 {
		t.Fatalf("status update produced audit annotations: %v", audit)
	}
	status := objectAt(fence, "status")
	condition := status["conditions"].([]any)[0]
	status["conditions"] = []any{condition, condition}
	checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, fence, nativeJob(true)), false, 403)
	status["conditions"] = []any{condition}
	status["active"] = 1
	checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, fence, nativeJob(true)), false, 403)
}

func assertFenceAudit(t *testing.T, audit map[string]string, key string, ticket jobledger.Ticket, retainedUID string) {
	t.Helper()
	want := document{
		"namespace": testNamespace, "namespaceUID": testUID, "name": ticket.Slot.Name,
		"fenceMarker": ticket.FenceMarker, "candidateUID": testJobUID,
		"sentinelImage": testImage, "matchLabels": document{"scope": "migration"},
	}
	if retainedUID != "" {
		want["retainedRunUID"] = retainedUID
	}
	var got document
	if len(audit) != 1 || json.Unmarshal([]byte(audit[key]), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("expected exact sentinel and API server object UID in audit proof, got %v", audit)
	}
}

func TestFenceCreateAuditRequiresExactLiveContext(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(document, *Config, *evidence)
		status int
	}{
		{"dry run", func(r document, _ *Config, _ *evidence) { r["dryRun"] = true }, 403},
		{"writer name differs", func(r document, cfg *Config, _ *evidence) {
			r["userInfo"] = Identity{Username: "other", UID: cfg.Writer.UID}
		}, 403},
		{"writer UID differs", func(r document, cfg *Config, _ *evidence) {
			r["userInfo"] = Identity{Username: cfg.Writer.Username, UID: "other-uid"}
		}, 403},
		{"writer UID not issued by authenticator", func(r document, cfg *Config, _ *evidence) {
			cfg.Writer.UID = ""
			r["userInfo"] = cfg.Writer
		}, 0},
		{"incoming writer UID without configured UID pin", func(_ document, cfg *Config, _ *evidence) {
			cfg.Writer.UID = ""
		}, 403},
		{"missing request name", func(r document, _ *Config, _ *evidence) { delete(r, "name") }, 0},
		{"generated name", func(r document, _ *Config, _ *evidence) {
			objectAt(r, "object", "metadata")["generateName"] = "iori-job-"
		}, 403},
		{"missing candidate UID", func(r document, _ *Config, _ *evidence) {
			delete(objectAt(r, "object", "metadata"), "uid")
		}, 403},
		{"converted resource", func(r document, _ *Config, _ *evidence) {
			r["requestResource"] = document{"group": "batch", "version": "v1beta1", "resource": "jobs"}
		}, 400},
		{"wrong namespace lifetime", func(_ document, _ *Config, e *evidence) { e.namespaceErr = jobledger.ErrDenied }, 403},
		{"WAL unavailable", func(_ document, _ *Config, e *evidence) { e.ticketErr = jobledger.ErrUnavailable }, 503},
		{"absent dispatch ID", func(_ document, _ *Config, e *evidence) { e.reservation.FenceDispatch.AuditID = "" }, 503},
		{"open dispatch gate", func(_ document, _ *Config, e *evidence) { e.reservation.FenceDispatch.Gate.Open = true }, 503},
		{"foreign dispatch scope", func(_ document, _ *Config, e *evidence) {
			e.reservation.FenceDispatch.Gate.Scope.OwnerID = "other-owner"
		}, 503},
		{"stale dispatch gate", func(_ document, _ *Config, e *evidence) {
			e.reservation.FenceDispatch.Gate.Pair = e.reservation.Ticket.Pair
		}, 503},
		{"reservation already carries a physical object", func(_ document, _ *Config, e *evidence) {
			e.reservation.Object = jobledger.Physical{UID: "occupied", Kind: jobledger.PhysicalRun}
		}, 403},
		{"run CREATE can still win", func(r document, _ *Config, _ *evidence) { r["object"] = nativeJob(false) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startFenceEvidence()
			cfg := testConfig(e)
			r := jobRequest("CREATE", "", cfg.Writer, nativeJob(true), nil)
			tc.change(r, &cfg, e)
			if audit := checkReview(t, newTestHandler(t, cfg), r, tc.status == 0, tc.status); len(audit) != 0 {
				t.Fatalf("unexpected audit annotations: %v", audit)
			}
		})
	}
}

func TestFenceCreateDenialAuditRequiresTheExactRetainedRun(t *testing.T) {
	const retainedUID = "retained-run-uid"
	for _, tc := range []struct {
		name   string
		change func(document, *Config, *evidence)
		status int
		reads  int
		proof  bool
	}{
		{name: "run bound before the fence reached admission", status: 403, reads: 1, proof: true},
		{name: "historical Boolean claim", change: func(_ document, _ *Config, e *evidence) {
			e.reservation.FenceDispatch = jobledger.FenceDispatch{}
		}, status: 403},
		{name: "unpinned writer UID", change: func(r document, cfg *Config, _ *evidence) {
			cfg.Writer.UID = ""
			r["userInfo"] = cfg.Writer
		}, status: 403},
		{name: "different writer UID", change: func(r document, cfg *Config, _ *evidence) {
			r["userInfo"] = Identity{Username: cfg.Writer.Username, UID: "other-writer-uid"}
		}, status: 403},
		{name: "run contender", change: func(r document, _ *Config, _ *evidence) {
			r["object"] = nativeJob(false)
		}, status: 403},
		{name: "missing retained UID in ledger", change: func(_ document, _ *Config, e *evidence) {
			e.reservation.Object.UID = ""
		}, status: 403},
		{name: "candidate UID equals retained UID", change: func(_ document, _ *Config, e *evidence) {
			e.reservation.Object.UID = testJobUID
			e.retainedJob = e.reservation.Object
		}, status: 403},
		{name: "live Job unavailable", change: func(_ document, _ *Config, e *evidence) {
			e.retainedErr = jobledger.ErrUnavailable
		}, status: 503, reads: 1},
		{name: "live retained Job missing", change: func(_ document, _ *Config, e *evidence) {
			e.retainedErr = jobledger.ErrSlotEmpty
		}, status: 503, reads: 1},
		{name: "live Job UID changed", change: func(_ document, _ *Config, e *evidence) {
			e.retainedJob.UID = "replacement"
		}, status: 403, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startFenceEvidence()
			e.reservation.State = jobledger.Created
			e.reservation.Object = jobledger.Physical{UID: retainedUID, Kind: jobledger.PhysicalRun}
			e.retainedJob = e.reservation.Object
			cfg := testConfig(e)
			r := jobRequest("CREATE", "", cfg.Writer, nativeJob(true), nil)
			if tc.change != nil {
				tc.change(r, &cfg, e)
			}
			audit := checkReview(t, newTestHandler(t, cfg), r, false, tc.status)
			if tc.proof {
				assertFenceAudit(t, audit, kubeobserve.JobFenceCreateDenialAuditAnnotation, e.reservation.Ticket, retainedUID)
			} else if len(audit) != 0 {
				t.Fatalf("unexpected fence denial audit annotations: %v", audit)
			}
			if e.retainedReads != tc.reads {
				t.Fatalf("read retained Job %d times, want %d", e.retainedReads, tc.reads)
			}
		})
	}
}

func TestJobRetentionAndNativeStatus(t *testing.T) {
	e := startEvidence()
	e.ticketErr = errors.New("status must not depend on the journal")
	cfg := testConfig(e)
	h := newTestHandler(t, cfg)
	old := nativeJob(false)
	updated := nativeJob(false)
	objectAt(updated, "metadata")["resourceVersion"] = "43"
	objectAt(updated, "metadata")["managedFields"] = []any{document{"manager": "kube-controller-manager", "subresource": "status"}}
	updated["status"] = document{"succeeded": 1, "conditions": []any{document{"type": "Complete", "status": "True"}}}
	checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, updated, old), true, 0)
	checkReview(t, h, jobRequest("UPDATE", "status", cfg.Writer, updated, old), false, 403)
	checkReview(t, h, jobRequest("UPDATE", "", cfg.Writer, updated, old), false, 403)
	for _, sub := range []string{"", "status"} {
		remove := nativeJob(false)
		delete(objectAt(remove, "metadata"), "finalizers")
		checkReview(t, h, jobRequest("UPDATE", sub, cfg.StatusWriter, remove, old), false, 403)
	}
	for _, field := range []string{"labels", "annotations", "uid", "deletionTimestamp", "ownerReferences"} {
		t.Run(field, func(t *testing.T) {
			mutated := nativeJob(false)
			metadata := objectAt(mutated, "metadata")
			if _, exists := metadata[field]; exists {
				delete(metadata, field)
			} else {
				metadata[field] = objectAt(nativeJob(false), "metadata")["creationTimestamp"]
				if field == "ownerReferences" {
					metadata[field] = []any{document{"uid": "owner"}}
				}
			}
			checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, mutated, old), false, 403)
		})
	}
	for _, field := range []string{"suspend", "ttlSecondsAfterFinished", "template"} {
		t.Run(field, func(t *testing.T) {
			mutated := nativeJob(false)
			objectAt(mutated, "spec")[field] = nil
			checkReview(t, h, jobRequest("UPDATE", "status", cfg.StatusWriter, mutated, old), false, 403)
		})
	}
	checkReview(t, h, jobRequest("DELETE", "", cfg.Writer, nil, old), false, 403)
	collection := jobRequest("DELETE", "", cfg.StatusWriter, nil, old)
	collection["name"] = ""
	checkReview(t, h, collection, false, 403)
	checkReview(t, h, jobRequest("DELETE", "", cfg.StatusWriter, nil, nil), false, 400)
}

func TestNamespaceLifetimeAndOrdinaryObjects(t *testing.T) {
	cfg := testConfig(startEvidence())
	h := newTestHandler(t, cfg)
	ns := nativeNamespace(testNamespace)
	checkReview(t, h, namespaceRequest(testNamespace, "DELETE", "", nil, ns), false, 403)
	checkReview(t, h, namespaceRequest(testNamespace, "UPDATE", "finalize", ns, ns), false, 403)
	checkReview(t, h, namespaceRequest(testNamespace, "UPDATE", "", ns, ns), true, 0)
	collection := namespaceRequest("", "DELETE", "", nil, ns)
	checkReview(t, h, collection, false, 403)
	forged := namespaceRequest(testNamespace, "UPDATE", "status", ns, ns)
	forged["namespace"] = "elsewhere"
	checkReview(t, h, forged, false, 400)
	for _, sub := range []string{"", "status"} {
		terminating := nativeNamespace(testNamespace)
		objectAt(terminating, "status")["phase"] = "Terminating"
		checkReview(t, h, namespaceRequest(testNamespace, "UPDATE", sub, terminating, ns), false, 403)
	}
	recreated := nativeNamespace(testNamespace)
	objectAt(recreated, "metadata")["uid"] = "replacement"
	checkReview(t, h, namespaceRequest(testNamespace, "UPDATE", "", recreated, recreated), false, 403)
	checkReview(t, h, namespaceRequest("elsewhere", "DELETE", "", nil, nativeNamespace("elsewhere")), true, 0)

	job := nativeJob(false)
	objectAt(job, "metadata")["name"] = "daily"
	for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
		r := jobRequest(op, "", Identity{Username: "ordinary-actor"}, job, job)
		r["name"] = "daily"
		if op == "CREATE" {
			r["oldObject"] = nil
		} else if op == "DELETE" {
			r["object"] = nil
		}
		checkReview(t, h, r, true, 0)
	}
	r := jobRequest("CREATE", "", cfg.Writer, job, nil)
	r["name"] = "daily"
	checkReview(t, h, r, false, 403)
	r["userInfo"] = Identity{Username: cfg.Writer.Username, UID: "replacement-writer"}
	checkReview(t, h, r, false, 403)
	r = jobRequest("DELETE", "", Identity{Username: "elsewhere"}, nil, nativeJob(false))
	r["namespace"] = "elsewhere"
	objectAt(r, "oldObject", "metadata")["namespace"] = "elsewhere"
	checkReview(t, h, r, true, 0)
}
