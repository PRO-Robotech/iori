//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const httpsWriterName = "system:serviceaccount:prt-iori:iori-controller"

type managedHTTPSWriterFixture struct {
	t              *testing.T
	fixture        *managedHTTPSFixture
	mu             sync.Mutex
	resources      map[string]httpsFixtureObject
	audits         map[string][]byte
	attempts       map[string]ManagedHTTPSCreateAttempt
	update         *ManagedHTTPSUpdateAttempt
	candidates     map[string]UID
	events         []string
	version        int
	checks         int
	lastWrite      int
	failCheck      bool
	loseCreate     bool
	loseCreateKind string
	losePatch      bool
	delayed        func()
	auditReady     bool
}

func newManagedHTTPSWriterFixture(t *testing.T) (*managedHTTPSWriterFixture, *ManagedHTTPSWriter) {
	t.Helper()
	fixture := newManagedHTTPSFixture(t)
	f := &managedHTTPSWriterFixture{
		t: t, fixture: fixture, resources: map[string]httpsFixtureObject{}, audits: map[string][]byte{},
		attempts: map[string]ManagedHTTPSCreateAttempt{}, candidates: map[string]UID{}, auditReady: true, version: 30,
	}
	for path, obj := range fixture.kube {
		if obj["kind"] == "Issuer" || obj["kind"] == "Namespace" {
			f.resources[path] = obj
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenManagedHTTPSReceipts(dir)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := NewManagedHTTPSWriter(ManagedHTTPSWriterConfig{
		ClusterID: fixture.route.profile.ClusterID, Receipts: journal,
		Kubernetes: RouteReferenceReaderConfig{Origin: server.URL, RootCAs: roots, Timeout: 2 * time.Second,
			Credentials: func(context.Context) (string, error) { return "fixture-token", nil }},
		BeginCreate: func(_ context.Context, attempt ManagedHTTPSCreateAttempt) (func(), error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.attempts[attempt.AuditID] = attempt
			return func() {}, nil
		},
		BeginUpdate: func(_ context.Context, attempt ManagedHTTPSUpdateAttempt) (func(), error) {
			f.mu.Lock()
			f.update = &attempt
			f.mu.Unlock()
			return func() {
				f.mu.Lock()
				f.update = nil
				f.mu.Unlock()
			}, nil
		},
		Audit: WorkloadIdentityCreateAudit{
			Writer: httpsWriterName, WriterUID: routeReferenceTestUID(16),
			Read: func(_ context.Context, id, writer, uid string) ([]byte, error) {
				f.mu.Lock()
				defer f.mu.Unlock()
				if writer != httpsWriterName || uid != routeReferenceTestUID(16) || !f.auditReady {
					return nil, ErrUnavailable
				}
				return f.audits[id], nil
			},
		},
		ReadCreateCandidate: func(_ context.Context, attempt ManagedHTTPSCreateAttempt) (UID, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.attempts[attempt.AuditID] != attempt || f.candidates[attempt.AuditID] == "" {
				return "", ErrManagedHTTPSPending
			}
			return f.candidates[attempt.AuditID], nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	return f, writer
}

func (f *managedHTTPSWriterFixture) check(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	if f.failCheck {
		return ErrManagedHTTPSMismatch
	}
	return nil
}

func (f *managedHTTPSWriterFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if (r.Method != http.MethodPost && r.Method != http.MethodPatch && r.URL.RawQuery != "") || r.Header.Get("Authorization") != "Bearer fixture-token" {
		f.t.Error("writer changed the Kubernetes authority")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	resource := f.resource(r.URL.Path)
	if resource.kind == "" {
		f.t.Errorf("unplanned API resource written or read: %s %s", r.Method, r.URL)
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if obj := f.resources[r.URL.Path]; obj != nil {
			_ = json.NewEncoder(w).Encode(obj)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(httpsFixtureObject{"apiVersion": "v1", "kind": "Status", "status": "Failure",
			"reason": "NotFound", "code": 404, "details": httpsFixtureObject{"group": resource.group, "name": resource.name, "kind": resource.plural}})
		return
	}
	if f.checks <= f.lastWrite {
		f.t.Errorf("Kubernetes %s did not recheck the assignment", r.Method)
	}
	f.lastWrite = f.checks
	f.events = append(f.events, r.Method+" "+resource.kind)
	switch r.Method {
	case http.MethodPost:
		f.create(w, r, resource)
	case http.MethodPatch:
		f.patch(w, r, resource)
	case http.MethodDelete:
		f.delete(w, r, resource)
	default:
		f.t.Errorf("unexpected Kubernetes method %s", r.Method)
		http.NotFound(w, r)
	}
}

func (f *managedHTTPSWriterFixture) resource(path string) routeReferenceResource {
	for _, object := range f.fixture.route.objects {
		if path == object.resource.path() || path == managedHTTPSCollection(object.resource) {
			return object.resource
		}
	}
	for _, ref := range []routeReferenceResource{
		f.fixture.route.issuer(f.fixture.uids.Issuer).resource,
		{"", "v1", "Namespace", "namespaces", "", f.fixture.route.target.Address.AccountID},
	} {
		if ref.path() == path {
			return ref
		}
	}
	return routeReferenceResource{}
}

func (f *managedHTTPSWriterFixture) create(w http.ResponseWriter, r *http.Request, ref routeReferenceResource) {
	body, err := io.ReadAll(r.Body)
	var request, obj httpsFixtureObject
	if err != nil || json.Unmarshal(body, &request) != nil || json.Unmarshal(body, &obj) != nil {
		f.t.Error("invalid CREATE body")
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := r.Header.Get("Audit-ID")
	attempt, found := f.attempts[id]
	if !found || !time.Now().Before(attempt.DispatchBefore) || attempt.BodySHA256 != managedHTTPSSHA256(body) ||
		attempt.Name != ref.name || attempt.Namespace != ref.namespace ||
		attempt.Resource != ref.plural || attempt.DeploymentUID != f.fixture.route.target.Deployment.UID {
		f.t.Error("CREATE did not bind its durable native attempt")
		http.Error(w, "bad create intent", http.StatusForbidden)
		return
	}
	manager := attempt.CreateFieldManager()
	query := ""
	if manager != "" {
		query = "fieldManager=" + manager
	}
	if r.URL.RawQuery != query {
		f.t.Error("CREATE field manager did not identify the exact attempt")
		http.Error(w, "bad create manager", http.StatusForbidden)
		return
	}
	if f.resources[ref.path()] != nil {
		f.t.Error("CREATE replayed an occupied name")
		http.Error(w, "already exists", http.StatusConflict)
		return
	}
	f.version++
	meta := obj["metadata"].(map[string]any)
	uid := routeReferenceTestUID(f.version)
	meta["uid"], meta["resourceVersion"], meta["generation"] = uid, strconv.Itoa(f.version), 1
	f.candidates[id] = UID(uid)
	if manager != "" {
		now := time.Now().UTC().Format(time.RFC3339)
		specFields := make(map[string]any)
		for key := range obj["spec"].(map[string]any) {
			specFields["f:"+key] = map[string]any{}
		}
		meta["managedFields"] = []map[string]any{{"apiVersion": ref.version, "manager": manager, "operation": "Update", "time": now,
			"fieldsType": "FieldsV1", "fieldsV1": map[string]any{
				"f:metadata": map[string]any{
					"f:annotations":     map[string]any{"f:" + managedHTTPSRouteAnnotation: map[string]any{}},
					"f:ownerReferences": map[string]any{".": map[string]any{}},
				},
				"f:spec": specFields,
			}}}
	}
	f.resources[ref.path()] = obj
	version := ref.version
	if first, rest, grouped := strings.Cut(version, "/"); grouped && first == ref.group {
		version = rest
	}
	now := time.Now().UTC()
	f.audits[id], _ = json.Marshal(httpsFixtureObject{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete", "level": "RequestResponse",
		"verb": "create", "auditID": id, "requestURI": r.URL.Path, "requestReceivedTimestamp": now, "stageTimestamp": now,
		"user": httpsFixtureObject{"username": httpsWriterName, "uid": routeReferenceTestUID(16)},
		"objectRef": httpsFixtureObject{"apiGroup": ref.group, "apiVersion": version, "resource": ref.plural,
			"namespace": ref.namespace, "name": ref.name, "uid": meta["uid"]},
		"responseStatus": httpsFixtureObject{"code": 201}, "requestObject": request, "responseObject": obj,
	})
	if f.loseCreate || f.loseCreateKind == ref.kind {
		f.loseCreate, f.loseCreateKind = false, ""
		http.Error(w, "lost create reply", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(obj)
}

func (f *managedHTTPSWriterFixture) patch(w http.ResponseWriter, r *http.Request, ref routeReferenceResource) {
	if f.delayed != nil {
		f.delayed()
		f.delayed = nil
	}
	var changes []struct {
		Op, Path string
		Value    any
	}
	obj := f.resources[ref.path()]
	meta := obj["metadata"].(map[string]any)
	count := 3
	if ref.kind == "Service" {
		count++
	}
	if err := json.NewDecoder(r.Body).Decode(&changes); err != nil || len(changes) != count ||
		changes[0].Op != "test" || changes[0].Path != "/metadata/uid" || changes[0].Value != meta["uid"] ||
		changes[1].Op != "test" || changes[1].Path != "/metadata/resourceVersion" {
		f.t.Error("PATCH omitted UID and resourceVersion tests")
		http.Error(w, "bad patch preconditions", http.StatusBadRequest)
		return
	}
	if changes[1].Value != meta["resourceVersion"] {
		http.Error(w, "stale revision", http.StatusConflict)
		return
	}
	a := f.update
	raw, _ := json.Marshal(obj)
	canonical, _ := canonicalManagedHTTPSJSON(raw)
	port := managedHTTPSPort(ref.kind, obj["spec"].(map[string]any))
	if a == nil || !a.Valid() || a.UID != meta["uid"] || a.ResourceVersion != ResourceVersion(meta["resourceVersion"].(string)) ||
		a.Name != ref.name || a.Kind != ref.kind || a.OldObjectSHA256 != managedHTTPSSHA256(canonical) ||
		r.URL.Query().Get("fieldManager") != ManagedHTTPSUpdateFieldManager || r.URL.Query().Get("fieldValidation") != "Strict" ||
		port.values["port"] != float64(a.BeforePort) {
		f.t.Error("PATCH did not bind the prepared update")
		http.Error(w, "bad update preparation", http.StatusForbidden)
		return
	}
	for i, change := range changes[2:] {
		field := "port"
		if i == 1 {
			field = "targetPort"
		}
		if change.Op != "replace" || change.Path != port.path+"/"+field || change.Value != float64(a.AfterPort) {
			f.t.Error("PATCH changed a field outside the prepared port change")
			http.Error(w, "bad update fields", http.StatusForbidden)
			return
		}
	}
	apply := func() {
		f.version++
		meta["resourceVersion"] = strconv.Itoa(f.version)
		port.values["port"] = float64(a.AfterPort)
		if ref.kind == "Service" {
			port.values["targetPort"] = float64(a.AfterPort)
		}
	}
	if f.losePatch {
		f.losePatch = false
		f.delayed = apply
		http.Error(w, "delayed patch reply", http.StatusBadGateway)
		return
	}
	apply()
	_ = json.NewEncoder(w).Encode(obj)
}

func (f *managedHTTPSWriterFixture) delete(w http.ResponseWriter, r *http.Request, ref routeReferenceResource) {
	var options struct {
		Kind          string
		Preconditions struct{ UID, ResourceVersion string }
	}
	if err := json.NewDecoder(r.Body).Decode(&options); err != nil {
		f.t.Error(err)
		http.Error(w, "invalid delete", http.StatusBadRequest)
		return
	}
	obj := f.resources[ref.path()]
	meta := obj["metadata"].(map[string]any)
	if options.Kind != "DeleteOptions" || options.Preconditions.UID != meta["uid"] || options.Preconditions.ResourceVersion != meta["resourceVersion"] {
		f.t.Error("DELETE omitted UID and resourceVersion preconditions")
		http.Error(w, "bad delete preconditions", http.StatusBadRequest)
		return
	}
	delete(f.resources, ref.path())
	_ = json.NewEncoder(w).Encode(httpsFixtureObject{"apiVersion": "v1", "kind": "Status", "status": "Success"})
}

func managedHTTPSFixtureVersion(revision int64) ManagedHTTPSRevision {
	return ManagedHTTPSRevision{Generation: 1, Revision: revision, TargetsDigest: "sha256:" + strings.Repeat("a", 64)}
}

func (f *managedHTTPSWriterFixture) plan(t *testing.T, port uint16) *ManagedHTTPSRoute {
	t.Helper()
	p, target := f.fixture.route.profile, f.fixture.route.target
	target.Port = port
	updated, err := PlanManagedHTTPSRoute(p, target)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func TestManagedHTTPSWriterCreatesReusesUpdatesAndRetires(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	p, version := f.fixture.route, managedHTTPSFixtureVersion(1)
	provision := writer.Provision(version, f.fixture.uids.Issuer)
	initial, err := provision(t.Context(), p, f.check)
	if err != nil || !routeReferenceUID(initial.HTTPRoute) || initial.httpRouteCreateID == "" {
		t.Fatalf("create: %v, %v", initial, err)
	}
	routeRef := p.objects[len(p.objects)-1].resource
	initialAnnotations := f.resources[routeRef.path()]["metadata"].(map[string]any)["annotations"].(map[string]any)
	digest := initialAnnotations[managedHTTPSAccessLogAnnotation]
	if digest != p.accessLogBinding("HTTPRoute", initial.httpRouteCreateID) {
		t.Fatalf("HTTPRoute digest differs from the trusted CREATE: %v", digest)
	}
	restarted, err := NewManagedHTTPSWriter(writer.config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if repeat, err := restarted.Provision(version, f.fixture.uids.Issuer)(t.Context(), p, f.check); err != nil || repeat != initial || len(f.events) != 6 {
		t.Fatalf("same assignment dispatched another write: %v, %v, %v", repeat, err, f.events)
	}

	newVersion, updated := managedHTTPSFixtureVersion(2), f.plan(t, 8081)
	if _, err := provision(t.Context(), updated, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) {
		t.Fatalf("changed spec accepted under old version: %v", err)
	}
	if next, err := writer.Provision(newVersion, f.fixture.uids.Issuer)(t.Context(), updated, f.check); err != nil || next != initial ||
		!slices.Equal(f.events[6:], []string{"PATCH NetworkPolicy", "PATCH Service", "PATCH HTTPRoute"}) {
		t.Fatalf("update did not preserve exact resource UIDs: %v, %v, %v", next, err, f.events)
	}
	if initialAnnotations[managedHTTPSAccessLogAnnotation] != digest {
		t.Fatal("port update changed the HTTPRoute lifetime digest")
	}
	replacementTarget := updated.target
	replacementTarget.Deployment.UID = routeReferenceTestUID(98)
	replacement, err := PlanManagedHTTPSRoute(updated.profile, replacementTarget)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := writer.Provision(managedHTTPSFixtureVersion(3), f.fixture.uids.Issuer)(t.Context(), replacement, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) ||
		got != (ManagedHTTPSUIDs{}) || len(f.events) != 9 {
		t.Fatalf("adopted a route across Deployment lifetimes: %v, %v, %v", got, err, f.events)
	}
	if _, err := provision(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) {
		t.Fatalf("stale version wrote after the new version: %v", err)
	}

	retire := managedHTTPSFixtureVersion(3)
	if err := writer.Delete(t.Context(), updated, retire, f.check); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.events[9:], []string{"DELETE HTTPRoute", "DELETE Gateway", "DELETE EnvoyProxy", "DELETE Certificate", "DELETE Service", "DELETE NetworkPolicy"}) {
		t.Fatalf("unexpected removal writes: %v", f.events)
	}
	if err := writer.Delete(t.Context(), updated, retire, f.check); err != nil || len(f.events) != 15 {
		t.Fatalf("repeat retirement changed Kubernetes state: %v %v", err, f.events)
	}
	if _, err := writer.Provision(retire, f.fixture.uids.Issuer)(t.Context(), updated, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) {
		t.Fatalf("retired version opened a new route: %v", err)
	}
	recreated, err := writer.Provision(managedHTTPSFixtureVersion(4), f.fixture.uids.Issuer)(t.Context(), updated, f.check)
	if err != nil || recreated.HTTPRoute == initial.HTTPRoute || recreated.httpRouteCreateID == initial.httpRouteCreateID ||
		f.resources[routeRef.path()]["metadata"].(map[string]any)["annotations"].(map[string]any)[managedHTTPSAccessLogAnnotation] == digest {
		t.Fatalf("new route lifetime recycled the UID or binding: %v, %v", recreated, err)
	}
}

func TestManagedHTTPSWriterRecoversTheRouteBindingFromItsCreate(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	f.loseCreateKind = "HTTPRoute"
	version, plan := managedHTTPSFixtureVersion(1), f.fixture.route
	provision := writer.Provision(version, f.fixture.uids.Issuer)
	if got, err := provision(t.Context(), plan, f.check); !errors.Is(err, ErrManagedHTTPSPending) || got != (ManagedHTTPSUIDs{}) {
		t.Fatalf("a lost CREATE published the route binding: %v, %v", got, err)
	}
	routeRef := plan.objects[len(plan.objects)-1].resource
	annotations := f.resources[routeRef.path()]["metadata"].(map[string]any)["annotations"].(map[string]any)
	reserved := annotations[managedHTTPSAccessLogAnnotation]
	annotations[managedHTTPSAccessLogAnnotation] = plan.accessLogBinding("HTTPRoute", routeReferenceTestUID(98))
	if got, err := provision(t.Context(), plan, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) || got != (ManagedHTTPSUIDs{}) || len(f.events) != 6 {
		t.Fatalf("recovered a foreign route binding: %v, %v, %v", got, err, f.events)
	}
	annotations[managedHTTPSAccessLogAnnotation] = reserved
	restarted, err := NewManagedHTTPSWriter(writer.config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got, err := restarted.Provision(version, f.fixture.uids.Issuer)(t.Context(), plan, f.check); err != nil ||
		got.httpRouteCreateID == "" || plan.accessLogBinding("HTTPRoute", got.httpRouteCreateID) != reserved || len(f.events) != 6 {
		t.Fatalf("recovery did not retain the prepared digest: %v, %v, %v", got, err, f.events)
	}
}

func TestManagedHTTPSWriterLostCreateRecoversOnlyFromExactAudit(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	f.loseCreate, f.auditReady = true, false
	provision := writer.Provision(managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer)
	p := f.fixture.route
	for i := 0; i < 2; i++ {
		if _, err := provision(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSPending) || len(f.events) != 1 {
			t.Fatalf("missing audit led to replay or adoption: %v, %v", err, f.events)
		}
	}
	f.auditReady = true
	if got, err := provision(t.Context(), p, f.check); err != nil || got.NetworkPolicy != routeReferenceTestUID(31) || len(f.events) != 6 {
		t.Fatalf("lost CREATE could not recover exact UID: %v, %v, %v", got, err, f.events)
	}
}

func TestManagedHTTPSWriterRecoversLostCreateFromPrivateDecisionAndReadback(t *testing.T) {
	for _, test := range []struct {
		name  string
		edits func(*managedHTTPSWriterFixture, routeReferenceResource)
		want  error
	}{
		{"exact", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			meta := f.resources[ref.path()]["metadata"].(map[string]any)
			meta["managedFields"] = append(meta["managedFields"].([]map[string]any), map[string]any{
				"subresource": "status", "manager": "related-controller", "operation": "Update", "fieldsType": "FieldsV1",
				"fieldsV1": map[string]any{"f:status": map[string]any{}},
			})
		}, nil},
		{"witness missing", func(f *managedHTTPSWriterFixture, _ routeReferenceResource) {
			clear(f.candidates)
		}, ErrManagedHTTPSPending},
		{"object missing", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			delete(f.resources, ref.path())
		}, ErrManagedHTTPSPending},
		{"different UID with copied manager", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			f.resources[ref.path()]["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(99)
		}, ErrManagedHTTPSMismatch},
		{"different scope annotations", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			f.resources[ref.path()]["metadata"].(map[string]any)["annotations"].(map[string]any)[managedHTTPSNamespaceUID] = routeReferenceTestUID(99)
		}, ErrManagedHTTPSMismatch},
		{"different spec", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			f.resources[ref.path()]["spec"] = map[string]any{}
		}, ErrManagedHTTPSMismatch},
		{"wrong manager", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			meta := f.resources[ref.path()]["metadata"].(map[string]any)
			meta["managedFields"].([]map[string]any)[0]["manager"] = "iori-managed-https-" + routeReferenceTestUID(99)
		}, ErrManagedHTTPSMismatch},
		{"wrong manager operation", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			meta := f.resources[ref.path()]["metadata"].(map[string]any)
			meta["managedFields"].([]map[string]any)[0]["operation"] = "Apply"
		}, ErrManagedHTTPSMismatch},
		{"extra manager of spec", func(f *managedHTTPSWriterFixture, ref routeReferenceResource) {
			meta := f.resources[ref.path()]["metadata"].(map[string]any)
			meta["managedFields"] = append(meta["managedFields"].([]map[string]any), map[string]any{
				"manager": "unrelated", "operation": "Update", "fieldsType": "FieldsV1", "fieldsV1": map[string]any{"f:spec": map[string]any{}},
			})
		}, ErrManagedHTTPSMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, auditWriter := newManagedHTTPSWriterFixture(t)
			config := auditWriter.config
			config.Audit = WorkloadIdentityCreateAudit{}
			writer, err := NewManagedHTTPSWriter(config)
			if err != nil {
				t.Fatal(err)
			}
			p, version, issuer := f.fixture.route, managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer
			f.loseCreate = true
			first := writer.Provision(version, issuer)
			if _, err := first(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSPending) || len(f.events) != 1 {
				t.Fatalf("lost POST result = %v, writes = %v", err, f.events)
			}
			_ = writer.Close()
			test.edits(f, p.objects[0].resource)
			restarted, err := NewManagedHTTPSWriter(config)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			got, err := restarted.Provision(version, issuer)(t.Context(), p, f.check)
			if test.want == nil {
				if err != nil || got.NetworkPolicy != routeReferenceTestUID(31) || len(f.events) != len(p.objects) {
					t.Fatalf("exact CREATE recovery = %v, %v, writes = %v", got, err, f.events)
				}
			} else if !errors.Is(err, test.want) || got != (ManagedHTTPSUIDs{}) || len(f.events) != 1 {
				t.Fatalf("ambiguous CREATE recovery = %v, %v, writes = %v", got, err, f.events)
			}
		})
	}
}

func TestManagedHTTPSWriterPendingCreateRetainsItsAuditMode(t *testing.T) {
	for _, auditless := range []bool{false, true} {
		t.Run(fmt.Sprint(auditless), func(t *testing.T) {
			f, fixture := newManagedHTTPSWriterFixture(t)
			withAudit, withoutAudit := fixture.config, fixture.config
			withoutAudit.Audit = WorkloadIdentityCreateAudit{}
			first, changed := withAudit, withoutAudit
			if auditless {
				first, changed = withoutAudit, withAudit
			}
			p, version, issuer := f.fixture.route, managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer
			original, err := NewManagedHTTPSWriter(first)
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			f.loseCreate = true
			if _, err := original.Provision(version, issuer)(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSPending) {
				t.Fatal(err)
			}
			changedWriter, err := NewManagedHTTPSWriter(changed)
			if err != nil {
				t.Fatal(err)
			}
			defer changedWriter.Close()
			if got, err := changedWriter.Provision(version, issuer)(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSPending) ||
				got != (ManagedHTTPSUIDs{}) || len(f.events) != 1 {
				t.Fatalf("changed mode claimed or retried an unresolved POST: %v, %v, writes = %v", got, err, f.events)
			}
		})
	}
}

func TestManagedHTTPSWriterSupersedingUpdateRetainsAmbiguousPatch(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	issuer := f.fixture.uids.Issuer
	if _, err := writer.Provision(managedHTTPSFixtureVersion(1), issuer)(t.Context(), f.fixture.route, f.check); err != nil {
		t.Fatal(err)
	}
	f.losePatch = true
	if _, err := writer.Provision(managedHTTPSFixtureVersion(2), issuer)(t.Context(), f.plan(t, 8081), f.check); !errors.Is(err, ErrManagedHTTPSPending) {
		t.Fatalf("expected ambiguous patch, got %v", err)
	}
	latest, updated := writer.Provision(managedHTTPSFixtureVersion(3), issuer), f.plan(t, 8082)
	if _, err := latest(t.Context(), updated, f.check); !errors.Is(err, ErrManagedHTTPSPending) {
		t.Fatalf("an older in-flight PATCH should defeat the first compare-and-swap: %v", err)
	}
	if _, err := latest(t.Context(), updated, f.check); err != nil {
		t.Fatalf("could not reconcile the recorded intermediate resource version: %v", err)
	}
}

func TestManagedHTTPSWriterRejectsForeignNameAndStopsBeforeNextWrite(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	p := f.fixture.route
	first := p.objects[0].resource
	f.resources[first.path()] = f.fixture.kube[first.path()]
	provision := writer.Provision(managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer)
	if _, err := provision(t.Context(), p, f.check); !errors.Is(err, ErrManagedHTTPSMismatch) || len(f.events) != 0 {
		t.Fatalf("adopted unjournaled object: %v %v", err, f.events)
	}
	delete(f.resources, first.path())
	check := func(ctx context.Context) error {
		if err := f.check(ctx); err != nil {
			return err
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.events) != 0 {
			return fmt.Errorf("%w: assignment changed", ErrManagedHTTPSMismatch)
		}
		return nil
	}
	if _, err := provision(t.Context(), p, check); !errors.Is(err, ErrManagedHTTPSMismatch) || len(f.events) != 1 {
		t.Fatalf("dispatch continued after assignment changed: %v %v", err, f.events)
	}
}

func TestManagedHTTPSWriterRetirementRejectsAReplacementUID(t *testing.T) {
	f, writer := newManagedHTTPSWriterFixture(t)
	p := f.fixture.route
	if _, err := writer.Provision(managedHTTPSFixtureVersion(1), f.fixture.uids.Issuer)(t.Context(), p, f.check); err != nil {
		t.Fatal(err)
	}
	ref := p.objects[len(p.objects)-1].resource
	f.mu.Lock()
	f.resources[ref.path()]["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(99)
	f.mu.Unlock()
	if err := writer.Delete(t.Context(), p, managedHTTPSFixtureVersion(2), f.check); !errors.Is(err, ErrManagedHTTPSMismatch) ||
		len(f.events) != 6 {
		t.Fatalf("retirement touched a replacement object: %v %v", err, f.events)
	}
}

func TestManagedHTTPSWriterUpgradesReceiptOnlyUnderCurrentAuthority(t *testing.T) {
	for _, retire := range []bool{false, true} {
		t.Run(fmt.Sprintf("retirement=%v", retire), func(t *testing.T) {
			f, writer := newManagedHTTPSWriterFixture(t)
			p, version := f.fixture.route, managedHTTPSFixtureVersion(1)
			provision := writer.Provision(version, f.fixture.uids.Issuer)
			initial, err := provision(t.Context(), p, f.check)
			if err != nil {
				t.Fatal(err)
			}
			receipts := writer.config.Receipts
			path := receipts.directory + "/" + p.name + ".https.json"
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			addr, err := json.Marshal(p.target.Address)
			if err != nil {
				t.Fatal(err)
			}
			// Use the exact bytes an older writer left on disk.
			legacy := strings.Replace(string(before), `"schema":2,"address":`+string(addr), `"schema":1`, 1)
			if legacy == string(before) {
				t.Fatal("receipt fixture did not change")
			}
			if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := receipts.requestReceipt(p.name, p.target.Address.AccountID, initial.Certificate); !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("legacy record permitted renewal: %v", err)
			}
			reconcile := func(route *ManagedHTTPSRoute) error {
				if retire {
					return writer.Delete(t.Context(), route, managedHTTPSFixtureVersion(2), f.check)
				}
				got, err := provision(t.Context(), route, f.check)
				if err == nil && got != initial {
					t.Fatal("resource identity changed during upgrade")
				}
				return err
			}
			f.failCheck = true
			if !errors.Is(reconcile(p), ErrManagedHTTPSMismatch) {
				t.Fatal("reconciled without authority")
			}
			f.failCheck = false
			target := p.target
			target.ServiceAccountUID = UID(routeReferenceTestUID(96))
			other, err := PlanManagedHTTPSRoute(p.profile, target)
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(reconcile(other), ErrManagedHTTPSMismatch) {
				t.Fatal("reconciled under a replacement SA")
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != legacy || len(f.events) != 6 {
				t.Fatal("unauthorized migration changed the journal or resources")
			}
			if err := reconcile(p); err != nil {
				t.Fatal(err)
			}
			current, err := receipts.load(p.name)
			if err != nil || current == nil || current.Schema != 2 || current.Address != p.target.Address || current.Retired != retire {
				t.Fatalf("incorrect migration: %v", err)
			}
			if !retire {
				if _, err := receipts.requestReceipt(p.name, p.target.Address.AccountID, initial.Certificate); err != nil || len(f.events) != 6 {
					t.Fatalf("migration lost the claim or repeated writes: %v", err)
				}
			}
		})
	}
}
