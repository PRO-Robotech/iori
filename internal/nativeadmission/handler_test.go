// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func TestNativeCreateAdmitsMatchingObjects(t *testing.T) {
	for _, kind := range []string{"Namespace", "ServiceAccount", "Deployment"} {
		t.Run(kind, func(t *testing.T) {
			f := nativeCreateFixture(t, kind)
			if kind == "Deployment" {
				f.request.DryRun = true
				f.request.Options.DryRun = []string{"All"}
				result := f.review(t)
				if !result.Allowed || len(result.AuditAnnotations) != 0 || f.reads != 2 || f.checks != 1 || f.records != 0 {
					t.Fatalf("dry-run response = %+v, reads = %d, checks = %d, witness writes = %d", result, f.reads, f.checks, f.records)
				}
				f.request.DryRun = false
				f.request.Options.DryRun = nil
				f.reads, f.checks = 0, 0
			}
			result := f.review(t)
			if !result.Allowed || result.Status != nil || f.reads != 2 || f.checks != 1 || f.records != 1 {
				t.Fatalf("response = %+v, reads = %d, checks = %d, witness writes = %d", result, f.reads, f.checks, f.records)
			}
			if kind == "Deployment" {
				var audit kubeobserve.WorkloadSlotCreateAuditRecord
				if err := json.Unmarshal([]byte(result.AuditAnnotations[kubeobserve.WorkloadSlotCreateAuditAnnotation]), &audit); err != nil {
					t.Fatal(err)
				}
				if audit.CandidateUID != nativeCandidateUID || audit.IntentMarker != f.receipt.Key.Marker ||
					audit.Namespace != f.receipt.Key.Namespace || audit.Name != f.receipt.Key.Name ||
					audit.NamespaceUID != f.receipt.NamespaceUID || audit.ServiceAccountUID != f.receipt.ServiceAccountUID ||
					audit.ServiceAccount != f.receipt.Scope.Address.ApplicationID {
					t.Fatalf("mismatched audit = %+v", audit)
				}
			} else if len(result.AuditAnnotations) != 0 {
				t.Fatal("unexpected Deployment audit annotation")
			}
		})
	}
}

func TestNativeCreateDeniesWhenAdmissionWitnessIsUnavailable(t *testing.T) {
	f := nativeCreateFixture(t, "Deployment")
	f.recordErr = errors.New("witness storage unavailable")
	result := f.review(t)
	if result.Allowed || result.Status == nil || len(result.AuditAnnotations) != 0 || f.records != 1 || f.checks != 1 {
		t.Fatalf("response = %+v, witness writes = %d, live checks = %d", result, f.records, f.checks)
	}
}

func TestNativeCreateRejectsMismatchedRequestAndAuthority(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*nativeFixture)
		wantLive bool
	}{
		{"wrong operation", func(f *nativeFixture) { f.request.Operation = "UPDATE" }, false},
		{"subresource", func(f *nativeFixture) { f.request.SubResource = "scale" }, false},
		{"original subresource", func(f *nativeFixture) { f.request.RequestSub = "scale" }, false},
		{"old object", func(f *nativeFixture) { f.request.OldObject = []byte("{}") }, false},
		{"wrong request resource", func(f *nativeFixture) { f.request.Resource.Resource = "pods" }, false},
		{"converted resource", func(f *nativeFixture) {
			f.request.RequestRes = &groupVersionResource{Group: "apps", Version: "v1beta1", Resource: "deployments"}
		}, false},
		{"converted kind", func(f *nativeFixture) {
			f.request.RequestKind = &groupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Deployment"}
		}, false},
		{"wrong request name", func(f *nativeFixture) { f.request.Name = f.receipt.Scope.Address.ApplicationID }, false},
		{"wrong request namespace", func(f *nativeFixture) { f.request.Namespace = "other-account" }, false},
		{"wrong options", func(f *nativeFixture) { f.request.Options.Kind = "UpdateOptions" }, false},
		{"dry-run ambiguity", func(f *nativeFixture) { f.request.Options.DryRun = []string{"All"} }, false},
		{"different writer", func(f *nativeFixture) { f.request.User.Username = "system:serviceaccount:system:other" }, false},
		{"different writer UID", func(f *nativeFixture) { f.request.User.UID = nativeCandidateUID }, false},
		{"different writer Pod", func(f *nativeFixture) { f.request.User.Extra[kubePodUID] = []string{nativeCandidateUID} }, false},
		{"duplicate Pod extra", func(f *nativeFixture) {
			f.request.User.Extra[kubePodName] = []string{f.receipt.Actor.PodName, f.receipt.Actor.PodName}
		}, false},
		{"additional group", func(f *nativeFixture) { f.request.User.Groups = append(f.request.User.Groups, "system:masters") }, false},
		{"duplicated group", func(f *nativeFixture) { f.request.User.Groups[1] = f.request.User.Groups[0] }, false},
		{"different token", func(f *nativeFixture) { f.request.User.Extra[kubeCredentialID] = []string{"JTI=" + nativeCandidateUID} }, false},
		{"receipt missing", func(f *nativeFixture) { f.readErr = errors.New("test missing") }, false},
		{"receipt expired", func(f *nativeFixture) { f.receipt.ExpiresUnix = time.Now().Unix() }, false},
		{"wrong cluster receipt", func(f *nativeFixture) { f.receipt.Key.ClusterID = "other-cluster" }, false},
		{"wrong installation", func(f *nativeFixture) { f.receipt.Scope.InstallationID = "other-installation" }, false},
		{"wrong controller", func(f *nativeFixture) { f.receipt.Scope.ControllerID = "other-controller" }, false},
		{"wrong target account", func(f *nativeFixture) { f.receipt.Scope.Address.AccountID = "another-account" }, false},
		{"wrong target application", func(f *nativeFixture) { f.receipt.Scope.Address.ApplicationID = "iap-22222222222222222" }, false},
		{"wrong target environment", func(f *nativeFixture) { f.receipt.Scope.Address.EnvironmentID = "ien-22222222222222222" }, false},
		{"corrupt receipt", func(f *nativeFixture) { f.receipt.ObjectJSON = "{}" }, false},
		{"live scope or lifecycle unavailable", func(f *nativeFixture) { f.liveErr = errors.New("test dependency") }, true},
		{"preparation retired during check", func(f *nativeFixture) { f.closePrepared = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := nativeCreateFixture(t, "Deployment")
			tc.change(f)
			result := f.review(t)
			if result.Allowed || result.Status == nil || len(result.AuditAnnotations) != 0 || (f.checks > 0) != tc.wantLive || f.records != 0 {
				t.Fatalf("response = %+v, live checks = %d", result, f.checks)
			}
		})
	}
}

func TestNativeCreateRejectsObjectsOutsideCanonicalAccountNamespace(t *testing.T) {
	for _, kind := range []string{"Namespace", "ServiceAccount", "Deployment"} {
		t.Run(kind, func(t *testing.T) {
			f := nativeCreateForAccount(t, kind, "kube-system")
			result := f.review(t)
			if result.Allowed || result.Status == nil || f.reads != 0 {
				t.Fatalf("response = %+v, prepared reads = %d", result, f.reads)
			}
		})
	}
}

func TestNativeCreateRejectsWholeObjectDrift(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		change     func(map[string]any)
	}{
		{"namespace label", "Namespace", func(obj map[string]any) {
			nativePath(obj, "metadata", "labels")["kubernetes.io/metadata.name"] = "unrelated"
		}},
		{"namespace extra finalizer", "Namespace", func(obj map[string]any) {
			nativePath(obj, "spec")["finalizers"] = []string{"kubernetes", "example.io/extra"}
		}},
		{"namespace status absent", "Namespace", func(obj map[string]any) { delete(obj, "status") }},
		{"service account token mount", "ServiceAccount", func(obj map[string]any) { obj["automountServiceAccountToken"] = true }},
		{"service account image credential", "ServiceAccount", func(obj map[string]any) {
			obj["imagePullSecrets"] = []map[string]string{{"name": "different-secret"}}
		}},
		{"different image", "Deployment", func(obj map[string]any) {
			nativePath(obj, "spec", "template", "spec")["containers"].([]any)[0].(map[string]any)["image"] = "registry.example/changed@sha256:" + strings.Repeat("a", 64)
		}},
		{"active replicas", "Deployment", func(obj map[string]any) { nativePath(obj, "spec")["replicas"] = 1 }},
		{"deployment strategy absent", "Deployment", func(obj map[string]any) { delete(nativePath(obj, "spec"), "strategy") }},
		{"template timestamp", "Deployment", func(obj map[string]any) {
			nativePath(obj, "spec", "template", "metadata")["creationTimestamp"] = "2026-12-15T18:00:00Z"
		}},
		{"pod host network", "Deployment", func(obj map[string]any) {
			nativePath(obj, "spec", "template", "spec")["hostNetwork"] = true
		}},
		{"second ServiceAccount", "Deployment", func(obj map[string]any) {
			nativePath(obj, "spec", "template", "spec")["serviceAccount"] = "default"
		}},
		{"parent lifetime annotation", "Deployment", func(obj map[string]any) {
			nativePath(obj, "metadata", "annotations")[kubeobserve.WorkloadSlotNamespaceUIDAnnotation] = nativeCandidateUID
		}},
		{"field manager", "Deployment", func(obj map[string]any) {
			nativePath(obj, "metadata")["managedFields"].([]any)[0].(map[string]any)["manager"] = "somebody-else"
		}},
		{"field ownership", "Deployment", func(obj map[string]any) {
			entry := nativePath(obj, "metadata")["managedFields"].([]any)[0].(map[string]any)
			nativePath(entry, "fieldsV1", "f:spec")["f:paused"] = map[string]any{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := nativeCreateFixture(t, tc.kind)
			document, err := nativecreate.DecodeObject(f.request.Object)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(document)
			f.request.Object = mustMarshalNative(t, document)
			result := f.review(t)
			if result.Allowed || result.Status == nil || f.checks != 0 {
				t.Fatalf("response = %+v, live checks = %d", result, f.checks)
			}
		})
	}
}

func TestNativeCreateRejectsAmbiguousAdmissionReview(t *testing.T) {
	f := nativeCreateFixture(t, "Deployment")
	input := f.wire(t)
	for _, edit := range []struct{ from, to string }{
		{`"operation":"CREATE"`, `"operation":"CREATE","operation":"CREATE"`},
		{`"operation":"CREATE"`, `"Operation":"CREATE"`},
		{`"kind":"AdmissionReview"`, `"kind":"AdmissionReview","response":null`},
		{`"dryRun":false`, `"dryRun":false,"DryRun":true`},
	} {
		body := []byte(strings.Replace(string(input), edit.from, edit.to, 1))
		if bytes.Equal(body, input) {
			t.Fatal("ambiguous review fixture was not modified")
		}
		reply := f.post(body)
		if reply.Code != http.StatusBadRequest || f.reads != 0 || f.checks != 0 {
			t.Fatalf("rejected review status = %d, reads = %d, checks = %d", reply.Code, f.reads, f.checks)
		}
	}
}

const (
	nativeCandidateUID = "44112233-4455-4677-8899-aabbccddeeff"
	nativeAttemptID    = "55112233-4455-4677-8899-aabbccddeeff"
	nativeFixtureNSUID = "66112233-4455-4677-8899-aabbccddeeff"
	nativeFixtureSAUID = "77112233-4455-4677-8899-aabbccddeeff"
)

type nativeFixture struct {
	handler                http.Handler
	receipt                kubeobserve.PreparedWorkloadCreate
	request                nativeCreateRequest
	readErr                error
	liveErr                error
	recordErr              error
	closePrepared          bool
	reads, checks, records int
}

func nativeCreateFixture(t *testing.T, kind string) *nativeFixture {
	t.Helper()
	return nativeCreateForAccount(t, kind, "acc11111111111111111")
}

func nativeCreateForAccount(t *testing.T, kind, account string) *nativeFixture {
	t.Helper()
	address := fenceproof.Address{AccountID: account, ProjectID: "project-1",
		ApplicationID: "iap-11111111111111111", EnvironmentID: "ien-11111111111111111"}
	marker := "sha256:" + strings.Repeat("a", 64)
	receipt := kubeobserve.PreparedWorkloadCreate{
		Key: kubeobserve.PreparedWorkloadCreateKey{ClusterID: "cluster-1", Kind: kind, Marker: marker},
		Scope: kubeobserve.PreparedWorkloadCreateScope{
			InstallationID: "installation-1", ControllerID: "controller-1", Address: address, TargetID: "workload-1",
			ComponentID: "web", Generation: 1, Revision: 2, TargetsDigest: marker, SpecDigest: marker, PolicyDigest: marker,
		},
		Actor: kubeobserve.PreparedWorkloadCreateActor{
			Username: "system:serviceaccount:iori-system:controller", UID: "11112233-4455-4677-8899-aabbccddeeff",
			Namespace: "iori-system", ServiceAccount: "controller", PodName: "controller-775f", PodUID: "22112233-4455-4677-8899-aabbccddeeff",
			CredentialID: "JTI=33112233-4455-4677-8899-aabbccddeeff",
		},
		Operation: "CREATE", AuditID: nativeAttemptID, ExpiresUnix: time.Now().Add(25 * time.Second).Unix(),
	}
	group, apiVersion, resource := "", "v1", "namespaces"
	switch kind {
	case "Namespace":
		receipt.Key.Name = address.AccountID
	case "ServiceAccount":
		receipt.Key.Name, receipt.Key.Namespace = address.ApplicationID, address.AccountID
		receipt.NamespaceUID, resource = nativeFixtureNSUID, "serviceaccounts"
	case "Deployment":
		receipt.Key.Name, receipt.Key.Namespace = address.EnvironmentID, address.AccountID
		receipt.NamespaceUID, receipt.ServiceAccountUID = nativeFixtureNSUID, nativeFixtureSAUID
		group, apiVersion, resource = "apps", "apps/v1", "deployments"
	default:
		t.Fatal("unknown native CREATE fixture kind")
	}
	document := nativeOriginalObject(receipt, apiVersion)
	canonical, err := jcs.Transform(mustMarshalNative(t, document))
	if err != nil {
		t.Fatal(err)
	}
	receipt.ObjectJSON = string(canonical)
	receipt.ObjectDigest, err = nativecreate.Digest(canonical)
	if err != nil || !receipt.Valid() {
		t.Fatalf("invalid prepared receipt: %v", err)
	}
	gvk := groupVersionKind{Group: group, Version: "v1", Kind: kind}
	gvr := groupVersionResource{Group: group, Version: "v1", Resource: resource}
	f := &nativeFixture{receipt: receipt, request: nativeCreateRequest{
		UID: "88112233-4455-4677-8899-aabbccddeeff", Name: receipt.Key.Name, Operation: "CREATE",
		Namespace: address.AccountID, Kind: gvk, Resource: gvr, RequestKind: &gvk, RequestRes: &gvr,
		Options: nativeAdmissionOptions{APIVersion: "meta.k8s.io/v1", Kind: "CreateOptions"},
		User: nativeAdmissionUser{Username: receipt.Actor.Username, UID: receipt.Actor.UID,
			Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + receipt.Actor.Namespace, "system:authenticated"},
			Extra:  map[string][]string{kubePodName: {receipt.Actor.PodName}, kubePodUID: {receipt.Actor.PodUID}, kubeCredentialID: {receipt.Actor.CredentialID}},
		},
		Object: mustMarshalNative(t, addNativeDefaults(t, document, receipt)),
	}}
	f.handler, err = NewNativeCreate(NativeCreateConfig{
		ClusterID: receipt.Key.ClusterID, InstallationID: receipt.Scope.InstallationID,
		ControllerID: receipt.Scope.ControllerID, WriterUsername: receipt.Actor.Username,
		ReadPrepared: func(_ context.Context, lookup kubeobserve.PreparedWorkloadCreateKey) (kubeobserve.PreparedWorkloadCreate, error) {
			f.reads++
			if lookup != receipt.Key || f.closePrepared && f.checks != 0 {
				return kubeobserve.PreparedWorkloadCreate{}, errors.New("no exact preparation")
			}
			return f.receipt, f.readErr
		},
		CheckLive: func(_ context.Context, prepared kubeobserve.PreparedWorkloadCreate) error {
			f.checks++
			if prepared != f.receipt {
				t.Fatal("live-check receipt differs from exact preparation")
			}
			return f.liveErr
		},
		RecordAllowed: func(_ context.Context, prepared kubeobserve.PreparedWorkloadCreate, review string, candidate kubeobserve.UID) error {
			f.records++
			if prepared != f.receipt || review != f.request.UID || candidate != nativeCandidateUID || f.checks != 1 || f.reads != 2 {
				t.Fatal("witness must pin the exact admitted attempt after the live check and reread")
			}
			return f.recordErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func nativeOriginalObject(r kubeobserve.PreparedWorkloadCreate, version string) map[string]any {
	key := r.Key
	annotations := map[string]any{kubeobserve.WorkloadIdentityIntentAnnotation: key.Marker}
	metadata := map[string]any{"name": key.Name, "annotations": annotations}
	document := map[string]any{"apiVersion": version, "kind": key.Kind, "metadata": metadata}
	if key.Namespace != "" {
		metadata["namespace"] = key.Namespace
	}
	switch key.Kind {
	case "ServiceAccount":
		document["automountServiceAccountToken"] = false
		annotations[kubeobserve.WorkloadIdentityNamespaceUIDAnnotation] = string(r.NamespaceUID)
	case "Deployment":
		delete(annotations, kubeobserve.WorkloadIdentityIntentAnnotation)
		annotations[kubeobserve.WorkloadGateAnnotation] = "bootstrap"
		annotations[kubeobserve.WorkloadCommandAnnotation] = "none"
		annotations[kubeobserve.WorkloadSlotIntentAnnotation] = key.Marker
		annotations[kubeobserve.WorkloadSlotNamespaceUIDAnnotation] = string(r.NamespaceUID)
		annotations[kubeobserve.WorkloadSlotServiceAccountUIDAnnotation] = string(r.ServiceAccountUID)
		labels := map[string]any{"app": key.Name}
		metadata["labels"] = labels
		document["spec"] = map[string]any{
			"replicas": 0, "selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{
					"serviceAccountName": r.Scope.Address.ApplicationID, "automountServiceAccountToken": false, "enableServiceLinks": false,
					"containers": []any{map[string]any{
						"name": "dormant", "image": "registry.example/iori/dormant@sha256:" + strings.Repeat("a", 64), "command": []string{"/bin/false"},
					}},
				},
			},
		}
	}
	return document
}

func (f *nativeFixture) wire(t *testing.T) []byte {
	t.Helper()
	return mustMarshalNative(t, nativeReview{APIVersion: reviewVersion, Kind: "AdmissionReview", Request: &f.request})
}

func (f *nativeFixture) post(body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, NativeCreatePath+"?timeout=4s", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	f.handler.ServeHTTP(reply, request)
	return reply
}

func (f *nativeFixture) review(t *testing.T) *response {
	t.Helper()
	reply := f.post(f.wire(t))
	var document review
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &document) != nil || document.Response == nil ||
		document.APIVersion != reviewVersion || document.Kind != "AdmissionReview" || document.Response.UID != f.request.UID {
		t.Fatalf("invalid response %d: %s", reply.Code, reply.Body)
	}
	return document.Response
}

func mustMarshalNative(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func nativePath(value map[string]any, path ...string) map[string]any {
	for _, field := range path {
		value = value[field].(map[string]any)
	}
	return value
}

// addNativeDefaults models the final object after native type defaulting, field
// ownership and the REST create strategy, before storage allocates a version.
func addNativeDefaults(t *testing.T, document map[string]any, receipt kubeobserve.PreparedWorkloadCreate) map[string]any {
	t.Helper()
	const timestamp = "2026-12-15T18:00:00Z"
	metadata := nativePath(document, "metadata")
	metadata["uid"], metadata["creationTimestamp"] = nativeCandidateUID, timestamp
	managedAnnotations := map[string]any{".": map[string]any{}}
	for name := range nativePath(metadata, "annotations") {
		managedAnnotations["f:"+name] = map[string]any{}
	}
	managedMetadata := map[string]any{"f:annotations": managedAnnotations}
	fields := map[string]any{"f:metadata": managedMetadata}
	switch receipt.Key.Kind {
	case "Namespace":
		metadata["labels"] = map[string]any{"kubernetes.io/metadata.name": receipt.Key.Name}
		managedMetadata["f:labels"] = map[string]any{".": map[string]any{}, "f:kubernetes.io/metadata.name": map[string]any{}}
		document["spec"] = map[string]any{"finalizers": []string{"kubernetes"}}
		document["status"] = map[string]any{"phase": "Active"}
	case "ServiceAccount":
		fields["f:automountServiceAccountToken"] = map[string]any{}
	case "Deployment":
		metadata["generation"], document["status"] = 1, map[string]any{}
		managedMetadata["f:labels"] = map[string]any{".": map[string]any{}, "f:app": map[string]any{}}
		spec := nativePath(document, "spec")
		spec["progressDeadlineSeconds"], spec["revisionHistoryLimit"] = 600, 10
		spec["strategy"] = map[string]any{
			"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxSurge": "25%", "maxUnavailable": "25%"},
		}
		template := nativePath(spec, "template")
		pod := nativePath(template, "spec")
		pod["dnsPolicy"], pod["restartPolicy"], pod["schedulerName"] = "ClusterFirst", "Always", "default-scheduler"
		pod["terminationGracePeriodSeconds"], pod["securityContext"] = 30, map[string]any{}
		pod["serviceAccount"] = receipt.Scope.Address.ApplicationID
		container := pod["containers"].([]any)[0].(map[string]any)
		container["imagePullPolicy"], container["resources"] = "IfNotPresent", map[string]any{}
		container["terminationMessagePath"], container["terminationMessagePolicy"] = "/dev/termination-log", "File"
		fields["f:spec"] = json.RawMessage(`{
			"f:progressDeadlineSeconds":{},"f:replicas":{},"f:revisionHistoryLimit":{},"f:selector":{},
			"f:strategy":{"f:rollingUpdate":{".":{},"f:maxSurge":{},"f:maxUnavailable":{}},"f:type":{}},
			"f:template":{
				"f:metadata":{"f:labels":{".":{},"f:app":{}}},
				"f:spec":{
					"f:automountServiceAccountToken":{},"f:enableServiceLinks":{},"f:dnsPolicy":{},"f:restartPolicy":{},
					"f:schedulerName":{},"f:securityContext":{},"f:serviceAccount":{},"f:serviceAccountName":{},
					"f:terminationGracePeriodSeconds":{},
					"f:containers":{"k:{\"name\":\"dormant\"}":{
						".":{},"f:command":{},"f:image":{},"f:imagePullPolicy":{},"f:name":{},"f:resources":{},
						"f:terminationMessagePath":{},"f:terminationMessagePolicy":{}
					}}
				}
			}
		}`)
	}
	metadata["managedFields"] = []any{map[string]any{
		"apiVersion": document["apiVersion"], "fieldsType": "FieldsV1", "manager": nativecreate.FieldManager,
		"operation": "Update", "time": timestamp, "fieldsV1": fields,
	}}
	return document
}
