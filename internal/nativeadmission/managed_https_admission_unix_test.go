//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	httpsAuditID   = "44112233-4455-4677-8899-aabbccddee11"
	httpsReviewUID = "44112233-4455-4677-8899-aabbccddee22"
	httpsObjectUID = "44112233-4455-4677-8899-aabbccddee33"
	httpsOtherUID  = "44112233-4455-4677-8899-aabbccddee44"
)

type httpsAdmissionFixture struct {
	profile      kubeobserve.ManagedHTTPSProfile
	target       kubeobserve.ManagedHTTPSTarget
	config       ManagedHTTPSAdmissionConfig
	attempt      kubeobserve.ManagedHTTPSCreateAttempt
	request      nativeCreateRequest
	auditRequest json.RawMessage
	ctx          context.Context
	rawAudit     []byte
}

func newHTTPSAdmissionFixture(t *testing.T) *httpsAdmissionFixture {
	t.Helper()
	return newHTTPSAdmissionFixtureMode(t, false)
}

func newHTTPSAdmissionFixtureMode(t *testing.T, auditless bool) *httpsAdmissionFixture {
	t.Helper()
	const namespace, application, environment = "acc0123456789abcdefg", "iap-0123456789abcdefg", "ien-0123456789abcdefg"
	const owner = "44112233-4455-4677-8899-aabbccddee55"
	const namespaceUID = "44112233-4455-4677-8899-aabbccddee66"
	profile := kubeobserve.ManagedHTTPSProfile{
		ClusterID: "cluster", InstallationID: "installation", ControllerName: "gateway.envoyproxy.io/managed",
		ClusterDomain: "cluster.local", EnvoyNamespace: "prt-envoy",
		VaultOrigin:   "https://openbao.prt-openbao.svc.cluster.local:8215",
		VaultPKIMount: kubeobserve.ManagedHTTPSVaultPKIMount, VaultAuthMount: kubeobserve.ManagedHTTPSVaultAuthMount,
		GatewayClass:         kubeobserve.RouteReferenceObject{Name: "envoy", UID: "44112233-4455-4677-8899-aabbccddee77"},
		CertificateRequester: kubeobserve.RouteReferenceObject{Name: "cert-manager", Namespace: "prt-cert-manager", UID: "44112233-4455-4677-8899-aabbccddee88"},
	}
	target := kubeobserve.ManagedHTTPSTarget{
		Address:     kubeobserve.RouteReferenceAddress{AccountID: namespace, ProjectID: "project", ApplicationID: application, EnvironmentID: environment},
		ComponentID: "app", Port: 8080, ProbePath: "/ready", ServiceAccountUID: "44112233-4455-4677-8899-aabbccddee99",
		Deployment: workloadfence.Object{ClusterID: profile.ClusterID, Namespace: namespace, NamespaceUID: namespaceUID, Name: environment, UID: owner},
		Selector:   map[string]string{"iori.pro-robotech.io/environment-id": environment},
	}
	plan, err := kubeobserve.PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := plan.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	for _, raw := range manifests {
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if body["kind"] == "HTTPRoute" {
			break
		}
		body = nil
	}
	if body == nil {
		t.Fatal("fixture is missing the HTTPRoute")
	}
	deadline := time.Now().UTC().Add(15 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	t.Cleanup(cancel)
	canonical, err := jcs.Transform(marshalHTTPSAdmissionTest(t, body))
	if err != nil {
		t.Fatal(err)
	}
	meta := body["metadata"].(map[string]any)
	version, name := body["apiVersion"].(string), meta["name"].(string)
	a := kubeobserve.ManagedHTTPSCreateAttempt{
		ClusterID: profile.ClusterID, InstallationID: profile.InstallationID, AccountID: namespace, ProjectID: "project", ApplicationID: application,
		EnvironmentID: environment, ComponentID: "app", NamespaceUID: namespaceUID, DeploymentUID: owner, AuditID: httpsAuditID,
		APIVersion: version, Resource: "httproutes", Kind: "HTTPRoute", Namespace: namespace, Name: name, DispatchBefore: deadline,
		BodySHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)),
		Revision:   kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 2, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Auditless:  auditless,
	}
	const stamp = "2026-12-18T01:00:00Z"
	meta["uid"], meta["creationTimestamp"], meta["generation"] = httpsObjectUID, stamp, 1
	manager := a.CreateFieldManager()
	if manager == "" {
		manager = "Go-http-client"
	}
	meta["managedFields"] = []any{map[string]any{
		"manager": manager, "operation": "Update", "apiVersion": version, "time": stamp, "fieldsType": "FieldsV1",
		"fieldsV1": map[string]any{
			"f:metadata": map[string]any{
				"f:annotations":     map[string]any{".": map[string]any{}},
				"f:ownerReferences": map[string]any{".": map[string]any{}},
			},
			"f:spec": map[string]any{"f:rules": map[string]any{}},
		},
	}}
	writer := kubeobserve.PreparedWorkloadCreateActor{
		Username: "system:serviceaccount:prt-iori:iori-controller", Namespace: "prt-iori", ServiceAccount: "iori-controller",
		UID: "33112233-4455-4677-8899-aabbccddee11", PodName: "iori-controller-1", PodUID: "33112233-4455-4677-8899-aabbccddee22",
		CredentialID: "JTI=33112233-4455-4677-8899-aabbccddee33",
	}
	f := &httpsAdmissionFixture{profile: profile, target: target, ctx: ctx, attempt: a, auditRequest: canonical}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	f.config = ManagedHTTPSAdmissionConfig{
		ClusterID: profile.ClusterID, InstallationID: profile.InstallationID, StateDirectory: directory, Writer: writer,
		WriterCredential: func(context.Context) (string, error) { return httpsAdmissionProjectedToken(t, writer), nil },
		ResolveAuthorizedRoute: func(_ context.Context, got kubeobserve.ManagedHTTPSCreateAttempt) (*kubeobserve.ManagedHTTPSRoute, error) {
			if got != a {
				return nil, errors.New("assignment changed")
			}
			return plan, nil
		},
		CheckWorkload: func(context.Context, *kubeobserve.ManagedHTTPSRoute) error { return nil },
		ReadAudit: func(_ context.Context, id, user, uid string) ([]byte, error) {
			if id != a.AuditID || user != writer.Username || uid != writer.UID || f.rawAudit == nil {
				return nil, errors.New("audit unavailable")
			}
			return f.rawAudit, nil
		},
	}
	if auditless {
		f.config.ReadAudit = nil
	}
	f.request = nativeCreateRequest{
		UID: httpsReviewUID, Name: name, Namespace: namespace, Operation: "CREATE",
		Kind:     groupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "HTTPRoute"},
		Resource: groupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"},
		Options:  nativeAdmissionOptions{APIVersion: "meta.k8s.io/v1", Kind: "CreateOptions", FieldManager: a.CreateFieldManager()},
		User: nativeAdmissionUser{Username: writer.Username, UID: writer.UID,
			Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + writer.Namespace, "system:authenticated"},
			Extra:  map[string][]string{kubePodName: {writer.PodName}, kubePodUID: {writer.PodUID}, kubeCredentialID: {writer.CredentialID}}},
		Object: marshalHTTPSAdmissionTest(t, body),
	}
	return f
}

func TestManagedHTTPSAdmissionPinsTheCurrentProjectedToken(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	f.config.Writer.CredentialID = ""
	actor := f.config.Writer
	actor.CredentialID = "JTI=" + httpsOtherUID
	otherPod := actor
	otherPod.PodUID = httpsOtherUID
	projected := otherPod
	f.config.WriterCredential = func(context.Context) (string, error) { return httpsAdmissionProjectedToken(t, projected), nil }
	h := f.open(t)
	if token, err := h.WriterCredentials(f.ctx); err == nil || token != "" {
		t.Fatal("selected a credential from another Pod")
	}
	if finish, err := h.BeginCreate(f.ctx, f.attempt); err == nil || finish != nil {
		t.Fatal("armed an attempt without selecting its credential")
	}
	projected = actor
	if _, err := h.WriterCredentials(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Kubelet rotates the file after the writer reads it. BeginCreate must
	// preserve the actual POST credential selected by this operation.
	projected.CredentialID = "JTI=" + httpsReviewUID
	finish, err := h.BeginCreate(f.ctx, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if f.serve(t, h).Allowed {
		t.Fatal("admitted a different token of the same installed Pod")
	}
	f.request.User.Extra[kubeCredentialID] = []string{actor.CredentialID}
	if !f.serve(t, h).Allowed {
		t.Fatal("denied the actual dispatched token of the installed Pod")
	}
}

func httpsAdmissionProjectedToken(t *testing.T, actor kubeobserve.PreparedWorkloadCreateActor) string {
	t.Helper()
	claims := map[string]any{
		"sub": actor.Username, "jti": strings.TrimPrefix(actor.CredentialID, "JTI="),
		"kubernetes.io": map[string]any{
			"namespace": actor.Namespace, "serviceaccount": map[string]string{"name": actor.ServiceAccount, "uid": actor.UID},
			"pod": map[string]string{"name": actor.PodName, "uid": actor.PodUID},
		},
	}
	return "test." + base64.RawURLEncoding.EncodeToString(marshalHTTPSAdmissionTest(t, claims)) + ".signature"
}

func TestManagedHTTPSAdmissionIsBoundToActorScopeAndLivePreparation(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*httpsAdmissionFixture)
	}{
		{"dry-run", func(f *httpsAdmissionFixture) { f.request.DryRun, f.request.Options.DryRun = true, []string{"All"} }},
		{"wrong operation", func(f *httpsAdmissionFixture) { f.request.Operation = "UPDATE" }},
		{"wrong group", func(f *httpsAdmissionFixture) { f.request.Resource.Group = "another-group.test" }},
		{"subresource", func(f *httpsAdmissionFixture) { f.request.SubResource = "status" }},
		{"equivalent conversion", func(f *httpsAdmissionFixture) {
			f.request.RequestKind = &groupVersionKind{Group: f.request.Kind.Group, Version: "v1beta1", Kind: f.request.Kind.Kind}
		}},
		{"other tenant", func(f *httpsAdmissionFixture) { f.request.User.Username = "system:serviceaccount:other:app" }},
		{"wrong writer lifetime", func(f *httpsAdmissionFixture) { f.request.User.UID = httpsOtherUID }},
		{"wrong controller Pod", func(f *httpsAdmissionFixture) { f.request.User.Extra[kubePodUID] = []string{httpsOtherUID} }},
		{"wrong credential", func(f *httpsAdmissionFixture) {
			f.request.User.Extra[kubeCredentialID] = []string{"JTI=" + httpsOtherUID}
		}},
		{"request namespace differs", func(f *httpsAdmissionFixture) { f.request.Namespace = "other-account" }},
		{"stale assignment", func(f *httpsAdmissionFixture) { f.attempt.Revision.Revision++ }},
		{"namespace replaced", func(f *httpsAdmissionFixture) {
			f.config.CheckWorkload = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
				return kubeobserve.ErrManagedHTTPSMismatch
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newHTTPSAdmissionFixture(t)
			test.edit(f)
			h := f.open(t)
			finish := f.begin(t, h)
			defer finish()
			out := f.serve(t, h)
			if out.Allowed || out.AuditAnnotations[managedHTTPSWitnessAnnotation] != "" {
				t.Fatalf("mismatched review admitted: %+v", out)
			}
			if _, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](h.decisionPath(f.attempt.AuditID)); err == nil {
				t.Fatal("mismatched review recorded a live decision")
			}
		})
	}
}

func TestManagedHTTPSAdmissionOnlyRepeatsTheSameCandidate(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	h := f.open(t)
	if f.serve(t, h).Allowed {
		t.Fatal("accepted before the writer armed the exact request")
	}
	finish := f.begin(t, h)
	defer finish()
	if _, err := h.BeginCreate(f.ctx, f.attempt); err == nil {
		t.Fatal("armed a second dispatch")
	}
	for range 2 {
		out := f.serve(t, h)
		if !out.Allowed || out.AuditAnnotations[managedHTTPSWitnessAnnotation] != managedHTTPSAuditWitness(httpsAuditID, httpsReviewUID, httpsObjectUID) {
			t.Fatalf("expected exact repeated witness: %+v", out)
		}
	}
	f.request.UID = httpsOtherUID
	if f.serve(t, h).Allowed {
		t.Fatal("allowed another AdmissionReview with the previously admitted candidate")
	}
	f.request.UID = httpsReviewUID
	object := bytes.Clone(f.request.Object)
	f.request.Object = bytes.Replace(f.request.Object, []byte(httpsObjectUID), []byte(httpsOtherUID), 1)
	if f.serve(t, h).Allowed {
		t.Fatal("allowed another candidate through the same AdmissionReview UID")
	}
	f.request.Object = object
	finish()
	if f.serve(t, h).Allowed {
		t.Fatal("allowed a replay after lease withdrawal")
	}
	if _, err := h.BeginCreate(f.ctx, f.attempt); err == nil {
		t.Fatal("rearmed a spent Audit-ID")
	}
}

func TestManagedHTTPSAdmissionAuditRecoversOnlyACommittedCandidate(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	h := f.open(t)
	finish := f.begin(t, h)
	if !f.serve(t, h).Allowed {
		t.Fatal("prepared review denied")
	}
	finish()
	// A new controller Pod must read old evidence under the same installed
	// ServiceAccount without accepting a new CREATE as the old Pod.
	f.config.Writer.PodUID = httpsOtherUID
	h = f.open(t)
	audit := h.Audit()
	read := func() ([]byte, error) {
		return audit.Read(t.Context(), f.attempt.AuditID, audit.Writer, audit.WriterUID)
	}
	if _, err := read(); err == nil {
		t.Fatal("treated a durable Allow without kube-apiserver audit as a write")
	}
	if uid, err := h.ReadCreateCandidate(t.Context(), f.attempt); err == nil || uid != "" {
		t.Fatal("exposed admission-only recovery with audit configured")
	}
	for _, test := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"wrong candidate UID", func(e map[string]any) {
			e["responseObject"] = json.RawMessage(bytes.Replace(f.request.Object, []byte(httpsObjectUID), []byte(httpsOtherUID), 1))
		}},
		{"missing admission annotation", func(e map[string]any) { delete(e, "annotations") }},
		{"wrong admission annotation", func(e map[string]any) {
			e["annotations"].(map[string]string)[ManagedHTTPSCreateWebhookName+"/"+managedHTTPSWitnessAnnotation] = managedHTTPSAuditWitness(httpsAuditID, httpsOtherUID, httpsObjectUID)
		}},
		{"wrong audit ID", func(e map[string]any) { e["auditID"] = httpsOtherUID }},
		{"response not complete", func(e map[string]any) { e["stage"] = "RequestReceived" }},
		{"foreign subject", func(e map[string]any) { e["user"] = nativeAdmissionUser{Username: "other"} }},
		{"impersonation", func(e map[string]any) { e["impersonatedUser"] = f.request.User }},
		{"dry run URL", func(e map[string]any) { e["requestURI"] = e["requestURI"].(string) + "?dryRun=All" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			event := f.auditEvent(http.StatusCreated)
			test.edit(event)
			f.rawAudit = marshalHTTPSAdmissionTest(t, event)
			if _, err := read(); err == nil {
				t.Fatal("accepted foreign or incomplete terminal evidence")
			}
		})
	}
	f.rawAudit = marshalHTTPSAdmissionTest(t, f.auditEvent(http.StatusCreated))
	if got, err := read(); err != nil || !bytes.Equal(got, f.rawAudit) {
		t.Fatalf("exact recovery lost after restart: %v", err)
	}
	h.now = func() time.Time { return f.attempt.DispatchBefore }
	if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
		t.Fatal("closed an attempt with an admitted route candidate")
	}
}

func TestManagedHTTPSAdmissionAuditlessCandidateRequiresExactDispatch(t *testing.T) {
	f := newHTTPSAdmissionFixtureMode(t, true)
	h := f.open(t)
	if h.Audit().Read != nil {
		t.Fatal("guard advertised an audit reader without an audit source")
	}
	finish := f.begin(t, h)
	defer finish()
	manager, object := f.request.Options.FieldManager, bytes.Clone(f.request.Object)
	for _, wrong := range []string{"", "iori-managed-https-" + httpsOtherUID} {
		f.request.Options.FieldManager = wrong
		if f.serve(t, h).Allowed {
			t.Fatal("allowed a different CREATE field manager")
		}
	}
	f.request.Options.FieldManager = manager
	f.request.Object = bytes.Replace(object, []byte(manager), []byte("unrelated-field-manager"), 1)
	if f.serve(t, h).Allowed {
		t.Fatal("allowed an object whose Kubernetes field manager differs from the request")
	}
	if uid, err := h.ReadCreateCandidate(t.Context(), f.attempt); err == nil || uid != "" {
		t.Fatal("returned a candidate with no exact durable admission decision")
	}
	f.request.Object = object
	if !f.serve(t, h).Allowed {
		t.Fatal("denied the exact armed CREATE")
	}
	finish()
	// An installation restart retains evidence from the earlier Pod.
	f.config.Writer.PodUID = httpsOtherUID
	h = f.open(t)
	if uid, err := h.ReadCreateCandidate(t.Context(), f.attempt); err != nil || uid != kubeobserve.UID(httpsObjectUID) {
		t.Fatalf("lost admission candidate after restart: %q, %v", uid, err)
	}
	superseded := f.attempt
	superseded.Revision.Revision++
	if uid, err := h.ReadCreateCandidate(t.Context(), superseded); err == nil || uid != "" {
		t.Fatal("reused a candidate from a different assignment revision")
	}
	h.now = func() time.Time { return f.attempt.DispatchBefore }
	if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
		t.Fatal("allowed candidate was fenced as an unadmitted CREATE")
	}
}

func TestManagedHTTPSAdmissionAuditlessPinsTheCredentialID(t *testing.T) {
	f := newHTTPSAdmissionFixtureMode(t, true)
	f.config.Writer.CredentialID = ""
	f.config.WriterCredential = func(context.Context) (string, error) {
		return httpsAdmissionProjectedToken(t, f.config.Writer), nil
	}
	h := f.open(t)
	if _, err := h.WriterCredentials(f.ctx); err != nil {
		t.Fatal(err)
	}
	if finish, err := h.BeginCreate(f.ctx, f.attempt); err == nil || finish != nil {
		t.Fatal("armed a CREATE without the projected writer's unique credential ID")
	}
}

func TestManagedHTTPSAdmissionClosureRequiresDurableExclusion(t *testing.T) {
	t.Run("never armed", func(t *testing.T) {
		f := newHTTPSAdmissionFixture(t)
		h := f.open(t)
		if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
			t.Fatal("closed before expiration")
		}
		h.now = func() time.Time { return f.attempt.DispatchBefore }
		for range 2 {
			if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err != nil {
				t.Fatal(err)
			}
		}
		h.now = time.Now
		if _, err := h.WriterCredentials(f.ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := h.BeginCreate(f.ctx, f.attempt); err == nil {
			t.Fatal("armed a durably closed attempt")
		}
		changed := f.attempt
		changed.Revision.Revision++
		h.now = func() time.Time { return f.attempt.DispatchBefore }
		if err := h.CloseUnadmittedCreate(t.Context(), changed); err == nil {
			t.Fatal("reused an exclusion from another revision")
		}
	})
	t.Run("terminal refusal", func(t *testing.T) {
		f := newHTTPSAdmissionFixture(t)
		h := f.open(t)
		f.begin(t, h)()
		h.now = func() time.Time { return f.attempt.DispatchBefore }
		for _, code := range []int{0, http.StatusCreated, http.StatusGatewayTimeout, http.StatusInternalServerError} {
			if code != 0 {
				f.rawAudit = marshalHTTPSAdmissionTest(t, f.auditEvent(code))
			}
			if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
				t.Fatalf("closed from ambiguous audit %d", code)
			}
		}
		foreign := f.auditEvent(http.StatusForbidden)
		foreign["objectRef"].(map[string]any)["name"] = "other-object"
		f.rawAudit = marshalHTTPSAdmissionTest(t, foreign)
		if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
			t.Fatal("closed from a different object's rejection")
		}
		f.rawAudit = marshalHTTPSAdmissionTest(t, f.auditEvent(http.StatusForbidden))
		if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err != nil {
			t.Fatal(err)
		}
		f.rawAudit = nil
		h = f.open(t)
		h.now = func() time.Time { return f.attempt.DispatchBefore }
		if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err != nil {
			t.Fatalf("closure lost after restart and audit rotation: %v", err)
		}
	})
}

func TestManagedHTTPSAdmissionClosureRecognizesAnExactAuthorityRefusal(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	f.config.CheckWorkload = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error { return kubeobserve.ErrUnavailable }
	h := f.open(t)
	finish := f.begin(t, h)
	out := f.serve(t, h)
	finish()
	if out.Allowed || out.Status == nil || out.Status.Code != http.StatusServiceUnavailable || out.AuditAnnotations[managedHTTPSRefusalAnnotation] != f.attempt.AuditID {
		t.Fatalf("missing exact refusal: %+v", out)
	}
	h.now = func() time.Time { return f.attempt.DispatchBefore }
	event := f.auditEvent(http.StatusServiceUnavailable)
	key := ManagedHTTPSCreateWebhookName + "/" + managedHTTPSRefusalAnnotation
	event["annotations"] = map[string]string{key: httpsOtherUID}
	f.rawAudit = marshalHTTPSAdmissionTest(t, event)
	if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err == nil {
		t.Fatal("closed with a different dispatch's refusal")
	}
	event["annotations"] = map[string]string{key: out.AuditAnnotations[managedHTTPSRefusalAnnotation]}
	f.rawAudit = marshalHTTPSAdmissionTest(t, event)
	if err := h.CloseUnadmittedCreate(t.Context(), f.attempt); err != nil {
		t.Fatal(err)
	}
}

func TestManagedHTTPSAdmissionCannotAllowAfterClosureWins(t *testing.T) {
	for _, auditless := range []bool{false, true} {
		t.Run(fmt.Sprintf("auditless=%t", auditless), func(t *testing.T) {
			testManagedHTTPSAdmissionCannotAllowAfterClosureWins(t, auditless)
		})
	}
}

func testManagedHTTPSAdmissionCannotAllowAfterClosureWins(t *testing.T, auditless bool) {
	f := newHTTPSAdmissionFixtureMode(t, auditless)
	entered, release := make(chan struct{}), make(chan struct{})
	f.config.CheckWorkload = func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h := f.open(t)
	var expired atomic.Bool
	h.now = func() time.Time {
		if expired.Load() {
			return f.attempt.DispatchBefore
		}
		return time.Now()
	}
	finish := f.begin(t, h)
	defer finish()
	result := make(chan response, 1)
	go func() { result <- h.evaluate(f.ctx, f.request) }()
	<-entered
	expired.Store(true)
	if !auditless {
		f.rawAudit = marshalHTTPSAdmissionTest(t, f.auditEvent(http.StatusForbidden))
	}
	other := f.open(t)
	other.now = h.now
	err := other.CloseUnadmittedCreate(t.Context(), f.attempt)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if (<-result).Allowed {
		t.Fatal("admitted after the terminal rejection fenced this dispatch")
	}
	armed, err := h.loadArming(t.Context(), f.attempt.AuditID)
	if err != nil {
		t.Fatal(err)
	}
	if h.recordManagedHTTPSAllowed(armed, httpsReviewUID, httpsObjectUID) {
		t.Fatal("an admission decision replaced the durable closure")
	}
	if auditless {
		// Simulate an old copy of the HTTP POST reaching admission after a
		// new attempt arms the same resource and frozen body.
		finish()
		expired.Store(false)
		old := f.attempt
		f.attempt.AuditID = httpsOtherUID
		defer f.begin(t, h)()
		out := h.evaluate(f.ctx, f.request)
		if out.Allowed || out.Status == nil || out.Status.Message != "managed HTTPS CREATE requires the prepared field manager" {
			t.Fatalf("a delayed CREATE reached another request lease: %+v", out)
		}
		if uid, err := h.ReadCreateCandidate(t.Context(), old); err == nil || uid != "" {
			t.Fatal("returned a candidate for an excluded attempt")
		}
	}
}

func (f *httpsAdmissionFixture) open(t *testing.T) *ManagedHTTPSAdmission {
	t.Helper()
	h, err := NewManagedHTTPSAdmission(f.config)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f *httpsAdmissionFixture) begin(t *testing.T, h *ManagedHTTPSAdmission) func() {
	t.Helper()
	if _, err := h.WriterCredentials(f.ctx); err != nil {
		t.Fatal(err)
	}
	finish, err := h.BeginCreate(f.ctx, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	return finish
}

func (f *httpsAdmissionFixture) serve(t *testing.T, h *ManagedHTTPSAdmission) response {
	t.Helper()
	body := marshalHTTPSAdmissionTest(t, nativeReview{APIVersion: reviewVersion, Kind: "AdmissionReview", Request: &f.request})
	request := httptest.NewRequest(http.MethodPost, ManagedHTTPSCreatePath+"?timeout=4s", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	var result review
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || result.Response == nil || result.Response.UID != f.request.UID {
		t.Fatalf("invalid admission result %d: %s", recorder.Code, recorder.Body.String())
	}
	return *result.Response
}

func (f *httpsAdmissionFixture) auditEvent(code int) map[string]any {
	a := f.attempt
	event := map[string]any{
		"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "RequestResponse", "stage": "ResponseComplete", "verb": "create",
		"auditID": a.AuditID, "requestURI": "/apis/" + a.APIVersion + "/namespaces/" + a.Namespace + "/" + a.Resource,
		"user": f.request.User, "requestObject": f.auditRequest,
		"requestReceivedTimestamp": a.DispatchBefore.Add(-time.Second), "stageTimestamp": a.DispatchBefore.Add(time.Second),
		"objectRef": map[string]any{"apiGroup": f.request.Resource.Group, "apiVersion": f.request.Resource.Version,
			"resource": a.Resource, "namespace": a.Namespace, "name": a.Name},
	}
	if code == http.StatusCreated {
		event["responseStatus"], event["responseObject"] = map[string]any{"code": code}, f.request.Object
		event["annotations"] = map[string]string{ManagedHTTPSCreateWebhookName + "/" + managedHTTPSWitnessAnnotation: managedHTTPSAuditWitness(httpsAuditID, httpsReviewUID, httpsObjectUID)}
	} else {
		reason := "Forbidden"
		if code == http.StatusServiceUnavailable {
			reason = "ServiceUnavailable"
		}
		status := map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "code": code, "reason": reason}
		event["responseStatus"], event["responseObject"] = status, status
	}
	return event
}

func marshalHTTPSAdmissionTest(t *testing.T, obj any) []byte {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
