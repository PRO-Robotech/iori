//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInitialWorkloadSlotWaitsForRevisionAndTheExactOwnerUID(t *testing.T) {
	f := newSlotControllerFixture(t, slotControllerOptions{})
	f.setRevision(0)
	f.controller.Poll(t.Context(), func(event Event) { t.Errorf("unexpected event for an empty declaration: %+v", event) })
	if f.posts.Load() != 0 || f.ownerReads != 0 {
		t.Fatal("pending assignment without a revision reached the slot or owner")
	}
	f.setRevision(1)
	f.ownerUID = "foreign-uid"
	f.poll(errOwnerResponse)
	record := f.record()
	if record.Object == nil || record.Object.UID != "deployment-a" || f.posts.Load() != 1 || len(f.reports) != 0 ||
		len(f.owners[0].actions) != 0 {
		t.Fatalf("foreign owner reached the barrier, or receipt was unavailable: %#v", record.Object)
	}
	f.ownerUID = record.Object.UID
	f.restartController()
	f.poll(nil)
	if f.posts.Load() != 1 || len(f.reports) != 1 || !f.owners[0].open {
		t.Fatalf("expected one native create and one ordinary barrier, got %d/%d", f.posts.Load(), len(f.reports))
	}
}

func TestInitialWorkloadSlotPublishesOnlyConfirmedReceipt(t *testing.T) {
	f := newSlotControllerFixture(t, slotControllerOptions{})
	f.enrollment.InitialWorkloadSlot.PublishBinding = true
	f.restartController()
	scope := f.enrollment.Owners[0].Scope
	component := f.enrollment.Owners[0].OrdinaryWorkloadComponentID
	pair := workloadfence.Pair{Generation: 1, Revision: 1, TargetsDigest: f.live.GetProtectedTargetsDigest()}
	receiptPath := initialSlotReceiptPath(f.directory, scope)
	read := func() (kubeobserve.WorkloadCreationReceipt, error) {
		return ReadInitialSlotReceipt(f.directory, scope, component, pair)
	}
	if _, err := read(); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("receipt existed before CREATE: %v", err)
	}

	f.ownerUID = "foreign-uid"
	f.poll(errOwnerResponse)
	receipt, err := read()
	if err != nil || receipt.Object.UID != "deployment-a" || receipt.Object.NamespaceUID != "namespace-a" ||
		receipt.ServiceAccountUID != "sa-a" || !digestPattern.MatchString(receipt.Marker) || receipt.AuditID != f.record().Intent.AuditID {
		t.Fatalf("completed receipt = %+v, %v", receipt, err)
	}
	raw, err := os.ReadFile(receiptPath)
	if err != nil || bytes.Contains(raw, []byte(f.record().Intent.Secret)) {
		t.Fatalf("published receipt is unreadable or contains the private creation secret: %v", err)
	}
	wrong := scope
	wrong.Address.ProjectID = "different-project"
	if _, err := ReadInitialSlotReceipt(f.directory, wrong, component, pair); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("receipt for a neighboring Project: %v", err)
	}
	if err := os.WriteFile(receiptPath, bytes.Replace(raw, []byte("deployment-a"), []byte("tampered-uid"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	ownerReads := f.ownerReads
	f.ownerUID = "deployment-a"
	f.poll(errRecoveryRequired)
	if f.ownerReads != ownerReads || len(f.reports) != 0 || f.posts.Load() != 1 {
		t.Fatal("changed receipt reached the owner, barrier or Kubernetes CREATE")
	}
	if err := os.WriteFile(receiptPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f.restartController()
	f.poll(nil)
	if !f.owners[0].open || len(f.reports) != 1 || f.posts.Load() != 1 {
		t.Fatal("restoring the exact receipt did not open its original slot")
	}
}

func TestInitialWorkloadSlotRechecksPendingRevisionImmediatelyBeforePOST(t *testing.T) {
	for _, test := range []struct {
		name    string
		options slotControllerOptions
	}{
		{name: "after checking vacancy", options: slotControllerOptions{advanceAfterVacancy: true}},
		{name: "after persisting dispatch", options: slotControllerOptions{advanceAfterCursor: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newSlotControllerFixture(t, test.options)
			f.poll(errTargetChanged)
			if f.posts.Load() != 0 || f.record().Dispatched || f.ownerReads != 0 || len(f.reports) != 0 {
				t.Fatal("stale pending revision reached the native POST or owner")
			}
		})
	}
}

func TestInitialWorkloadSlotRetainsUIDWhenRevisionAdvancesDuringCreate(t *testing.T) {
	f := newSlotControllerFixture(t, slotControllerOptions{advanceAfterPOST: true})
	f.poll(errTargetChanged)
	record := f.record()
	if record.Object == nil || record.Object.UID != "deployment-a" || len(f.reports) != 0 {
		t.Fatal("accepted native creation was lost or advanced a stale barrier")
	}
	f.restartController()
	f.poll(nil)
	if f.posts.Load() != 1 || len(f.reports) != 1 || f.owners[0].pair.Revision != 2 {
		t.Fatal("new exact revision did not resume the same proven object")
	}
}

func TestInitialWorkloadSlotLostReplyNeverRepeatsCreate(t *testing.T) {
	f := newSlotControllerFixture(t, slotControllerOptions{loseResponse: true})
	f.enrollment.InitialWorkloadSlot.PublishBinding = true
	f.restartController()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	previous := f.record()
	f.restartController()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	record := f.record()
	if !record.Dispatched || record.Object != nil || record.Intent != previous.Intent ||
		f.posts.Load() != 1 || f.ownerReads != 0 || len(f.reports) != 0 {
		t.Fatal("unproven slot escaped the attempted record")
	}
	if _, err := os.Stat(initialSlotReceiptPath(f.directory, f.enrollment.Owners[0].Scope)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unconfirmed CREATE published a receipt: %v", err)
	}
}

type slotControllerOptions struct {
	advanceAfterVacancy bool
	advanceAfterCursor  bool
	advanceAfterPOST    bool
	loseResponse        bool
	installationName    bool
	deploymentUID       string
	createStatus        func(context.Context, *slotControllerFixture, kubeobserve.PreparedWorkloadCreate) int
}

type slotControllerFixture struct {
	*fixture
	creator              *kubeobserve.WorkloadSlotCreator
	deploymentName       string
	credential           string
	ownerUID             string
	ownerReads           int
	posts                atomic.Int32
	advanced             atomic.Bool
	options              slotControllerOptions
	stored               atomic.Pointer[string]
	controllerEnrollment atomic.Pointer[Enrollment]
}

func newSlotControllerFixture(t *testing.T, options slotControllerOptions) *slotControllerFixture {
	t.Helper()
	if options.deploymentUID == "" {
		options.deploymentUID = "deployment-a"
	}
	f := &slotControllerFixture{fixture: newFixture(t), ownerUID: options.deploymentUID, options: options}
	f.owners, f.enrollment.Owners = f.owners[2:3], f.enrollment.Owners[2:3]
	f.owners[0].targetCount = 1
	f.enrollment.Owners[0].OrdinaryWorkloadComponentID = "worker"
	f.enrollment.Owners[0].Transport = slotOwnerFixture{fixture: f}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveKubernetes))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	address := f.enrollment.Address
	f.deploymentName, f.credential = "worker", "creator-token"
	if options.installationName {
		f.deploymentName = address.EnvironmentID
		f.credential = preparedCreateCredentialFixture(t)
	}
	creator, err := kubeobserve.NewWorkloadSlotCreator(kubeobserve.WorkloadSlotCreatorConfig{
		Config: kubeobserve.Config{Origin: server.URL, RootCAs: roots, Namespace: address.AccountID,
			MatchLabels: map[string]string{"app": "worker"}, Timeout: 3 * time.Second,
			Credentials: func(context.Context) (string, error) { return f.credential, nil }},
		ClusterID: "cluster", AccountID: address.AccountID, NamespaceUID: "namespace-a", ApplicationID: address.ApplicationID,
		ServiceAccountUID: "sa-a", DeploymentName: f.deploymentName, DormantImage: "registry.example/dormant@" + testWorkloadDigest("c"),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.creator = creator
	f.enrollment.InitialWorkloadSlot = &InitialWorkloadSlot{TargetID: f.owners[0].target.TargetID, Creator: creator}
	f.setRevision(1)
	f.restartController()
	return f
}

func (f *slotControllerFixture) restartController() {
	f.restart()
	f.controller.reader, f.controller.reporter = f, f
	f.controllerEnrollment.Store(&f.controller.enrollments[0])
}

func (f *slotControllerFixture) setRevision(revision int64) {
	f.t.Helper()
	f.setTarget(pendingMode, 1, revision)
	if revision == 0 {
		f.live.Target.Revision, f.live.Current = nil, nil
		return
	}
	worker := &ioriv1.ComponentSpec{ComponentId: "worker", Kind: "worker", Image: "registry.example/worker@" + testWorkloadDigest("b")}
	ordinary := &ordinaryWorkloadFixture{t: f.t, target: f.live}
	ordinary.setDeclaration(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{worker}})
}

func (f *slotControllerFixture) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	target, err := f.fixture.GetTarget(ctx, environment)
	if f.options.advanceAfterCursor {
		if record, readErr := f.readRecord(); readErr == nil && record.Dispatched {
			f.advanced.Store(true)
		}
	}
	if err == nil && f.advanced.Load() {
		target.Target.Revision = proto.Int64(2)
		target.Current.Revision = 2
	}
	return target, err
}

func (f *slotControllerFixture) ReportAssignmentBarrier(_ context.Context, request *ioriv1.ReportAssignmentBarrierRequest, _ string) (*operation.Operation, error) {
	if record := f.record(); record.Object == nil || record.Object.UID != f.ownerUID {
		f.t.Fatal("barrier reached API before durable UID matched owner")
	}
	f.reports = append(f.reports, nil)
	f.live.Target.Mode = activeMode
	reply, err := anypb.New(&ioriv1.BarrierReceipt{Address: f.live.Target.Address, AssignmentGeneration: request.GetBarrier().GetAssignmentGeneration(),
		Result: "activated"})
	if err != nil {
		return nil, err
	}
	return &operation.Operation{Done: true, Result: &operation.Operation_Response{Response: reply}}, nil
}

func (f *slotControllerFixture) record() initialSlotRecord {
	f.t.Helper()
	record, err := f.readRecord()
	if err != nil {
		f.t.Fatalf("missing initial workload receipt: %v", err)
	}
	return record
}

func (f *slotControllerFixture) readRecord() (initialSlotRecord, error) {
	path := filepath.Join(f.directory, f.enrollment.Address.EnvironmentID+"-initial-workload-slot.json")
	var record initialSlotRecord
	raw, err := os.ReadFile(path)
	if err != nil {
		return record, err
	}
	err = json.Unmarshal(raw, &record)
	return record, err
}

func (f *slotControllerFixture) serveKubernetes(w http.ResponseWriter, r *http.Request) {
	address := f.controllerEnrollment.Load().Address
	namespacePath := "/api/v1/namespaces/" + address.AccountID
	collectionPath := "/apis/apps/v1/namespaces/" + address.AccountID + "/deployments"
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == namespacePath:
		fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":"namespace-a","resourceVersion":"1"}}`, address.AccountID)
	case r.Method == http.MethodGet && r.URL.Path == namespacePath+"/serviceaccounts/"+address.ApplicationID:
		fmt.Fprintf(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":%q,"namespace":%q,"uid":"sa-a","resourceVersion":"1"}}`,
			address.ApplicationID, address.AccountID)
	case r.Method == http.MethodGet && r.URL.Path == collectionPath+"/"+f.deploymentName:
		if existing := f.stored.Load(); existing != nil {
			fmt.Fprint(w, *existing)
			return
		}
		if f.options.advanceAfterVacancy {
			f.advanced.Store(true)
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"details":{"name":%q,"group":"apps","kind":"deployments"}}`, f.deploymentName)
	case r.Method == http.MethodPost && r.URL.Path == collectionPath:
		f.posts.Add(1)
		record, err := f.readRecord()
		if err != nil || !record.Dispatched || record.Object != nil || record.Basis.Pair.Revision != 1 ||
			record.Intent.AuditID != r.Header.Get("Audit-ID") {
			f.t.Error("POST preceded its durable dispatch cursor")
		}
		if r.Header.Get("Authorization") != "Bearer "+f.credential {
			f.t.Error("POST used an unexpected credential")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			f.t.Error(err)
		}
		if f.options.installationName {
			key := record.Prepared.Key
			prepared, err := ReadPreparedWorkloadCreate(r.Context(), f.directory, key)
			gotDigest, digestErr := nativecreate.Digest(raw)
			if err != nil || digestErr != nil || prepared != record.Prepared || prepared.ObjectDigest != gotDigest ||
				prepared.Actor.PodUID != preparedFixturePodUID || key.Name != f.deploymentName || key.Namespace != address.AccountID ||
				r.UserAgent() != nativecreate.FieldManager {
				f.t.Errorf("CREATE lacked the independently readable exact receipt: digest %v, receipt %v", digestErr, err)
			}
		}
		if respond := f.options.createStatus; respond != nil {
			if code := respond(r.Context(), f, record.Prepared); code != 0 {
				w.WriteHeader(code)
				return
			}
		}
		metadata := fmt.Sprintf(`"metadata":{"uid":%q,"resourceVersion":"41",`, f.options.deploymentUID)
		body := strings.Replace(string(raw), `"metadata":{`, metadata, 1)
		f.stored.Store(&body)
		if f.options.advanceAfterPOST {
			f.advanced.Store(true)
		}
		if f.options.loseResponse {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, body)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

type slotOwnerFixture struct{ fixture *slotControllerFixture }

func (s slotOwnerFixture) PostStatus(ctx context.Context, body []byte) ([]byte, int, error) {
	f := s.fixture
	owner := f.owners[0]
	raw, err := ownercontrol.Unwrap(body, owner.scope)
	if err != nil {
		return nil, 0, err
	}
	var request ownerRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		return nil, 0, err
	}
	if request.Action != "read-slot" {
		return owner.PostStatus(ctx, body)
	}
	f.ownerReads++
	identity := ownercontrol.WorkloadSlotIdentity{ClusterID: "cluster", Namespace: owner.addr.AccountID,
		NamespaceUID: "namespace-a", Name: f.deploymentName, UID: f.ownerUID}
	reply, err := ownercontrol.Wrap(owner.scope, map[string]any{"version": 1, "action": request.Action,
		"slot": identity, "pair": request.Pair, "componentId": request.ComponentID})
	return reply, http.StatusOK, err
}

const preparedFixturePodUID = "0941802d-ac89-4ff9-a69b-18e6f697e313"

func preparedCreateCredentialFixture(t *testing.T) string {
	t.Helper()
	// Only the synthetic Kubernetes endpoint in these tests receives the
	// token. Production authenticates the projected JWT at the API server.
	payload, err := json.Marshal(map[string]any{
		"sub": "system:serviceaccount:prt-iori:iori-controller",
		"jti": "aa565e63-9126-4576-9a05-11de62c1547c",
		"kubernetes.io": map[string]any{
			"namespace":      "prt-iori",
			"serviceaccount": map[string]string{"name": "iori-controller", "uid": "a8cefd84-0d6f-4c81-a340-e53c4059838c"},
			"pod":            map[string]string{"name": "iori-controller-pod", "uid": preparedFixturePodUID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJFZERTQSJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".fixture"
}
