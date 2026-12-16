// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/nativeupdate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestNativeUpdateChecksTheExactDispatchForLiveAndDryRun(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		fixture := newNativeUpdateFixture(t)
		fixture.request.DryRun = dryRun
		if dryRun {
			fixture.request.Options.DryRun = []string{"All"}
		}
		result := fixture.review(t)
		if !result.Allowed || result.Status != nil || len(result.AuditAnnotations) != 0 || fixture.resolves != 1 || fixture.authorizes != 1 {
			t.Fatalf("dry run %v, response %+v, lookups %d, checks %d", dryRun, result, fixture.resolves, fixture.authorizes)
		}
	}
}

func TestNativeUpdateRejectsOutOfScopeReviewsAndMissingAuthority(t *testing.T) {
	for _, tc := range []struct {
		name           string
		change         func(*nativeUpdateFixture)
		code, resolves int
		authorizes     int
	}{
		{"delete", func(f *nativeUpdateFixture) { f.request.Operation = "DELETE" }, http.StatusBadRequest, 0, 0},
		{"status", func(f *nativeUpdateFixture) { f.request.RequestSub = "status" }, http.StatusBadRequest, 0, 0},
		{"scale", func(f *nativeUpdateFixture) { f.request.SubResource = "scale" }, http.StatusBadRequest, 0, 0},
		{"conversion", func(f *nativeUpdateFixture) { f.request.RequestKind.Version = "v1beta1" }, http.StatusBadRequest, 0, 0},
		{"noncanonical account", func(f *nativeUpdateFixture) { f.request.Namespace = "account" }, http.StatusBadRequest, 0, 0},
		{"wrong options", func(f *nativeUpdateFixture) { f.request.Options.Kind = "PatchOptions" }, http.StatusBadRequest, 0, 0},
		{"explicit field manager", func(f *nativeUpdateFixture) { f.request.Options.FieldManager = "other" }, http.StatusBadRequest, 0, 0},
		{"dry run disagrees with options", func(f *nativeUpdateFixture) { f.request.DryRun = true }, http.StatusBadRequest, 0, 0},
		{"different writer", func(f *nativeUpdateFixture) { f.request.User.Username += "-other" }, http.StatusForbidden, 0, 0},
		{"different Pod", func(f *nativeUpdateFixture) { f.request.User.Extra[kubePodUID] = []string{nativeFixtureNSUID} }, http.StatusForbidden, 1, 0},
		{"missing credential ID", func(f *nativeUpdateFixture) { delete(f.request.User.Extra, kubeCredentialID) }, http.StatusForbidden, 1, 0},
		{"missing group", func(f *nativeUpdateFixture) { f.request.User.Groups = f.request.User.Groups[:2] }, http.StatusForbidden, 1, 0},
		{"missing old object", func(f *nativeUpdateFixture) { f.request.OldObject = nil }, http.StatusForbidden, 0, 0},
		{"missing active dispatch", func(f *nativeUpdateFixture) { f.resolveErr = workloadfence.ErrUnavailable }, http.StatusServiceUnavailable, 1, 0},
		{"different slot lifetime", func(f *nativeUpdateFixture) { f.slot.Object.UID = nativeFixtureNSUID }, http.StatusForbidden, 1, 0},
		{"new storage version", func(f *nativeUpdateFixture) {
			f.request.Object = []byte(strings.Replace(string(f.request.Object), `"resourceVersion":"17"`, `"resourceVersion":"18"`, 1))
		}, http.StatusForbidden, 1, 0},
		{"stale owner prepared state", func(f *nativeUpdateFixture) { f.authorizeErr = workloadfence.ErrStale }, http.StatusForbidden, 1, 1},
		{"owner unavailable", func(f *nativeUpdateFixture) { f.authorizeErr = workloadfence.ErrUnavailable }, http.StatusServiceUnavailable, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newNativeUpdateFixture(t)
			tc.change(fixture)
			result := fixture.review(t)
			if result.Allowed || result.Status == nil || result.Status.Code != tc.code ||
				fixture.resolves != tc.resolves || fixture.authorizes != tc.authorizes {
				t.Fatalf("response %+v, lookups %d, checks %d", result, fixture.resolves, fixture.authorizes)
			}
		})
	}
}

func TestNativeUpdateDeniesAmbiguousWireAndWrongPath(t *testing.T) {
	fixture := newNativeUpdateFixture(t)
	raw := fixture.wire(t)
	for _, tc := range []struct {
		path, from, to string
		want           int
	}{
		{NativeCreatePath, "", "", http.StatusNotFound},
		{NativeUpdatePath + "?timeout=invalid", "", "", http.StatusNotFound},
		{NativeUpdatePath, `"operation":"UPDATE"`, `"operation":"UPDATE","operation":"UPDATE"`, http.StatusBadRequest},
		{NativeUpdatePath, `"kind":"UpdateOptions"`, `"kind":"UpdateOptions","force":false`, http.StatusBadRequest},
	} {
		body := raw
		if tc.from != "" {
			body = []byte(strings.Replace(string(raw), tc.from, tc.to, 1))
			if bytes.Equal(body, raw) {
				t.Fatal("wire fixture was not modified")
			}
		}
		if reply := fixture.post(tc.path, body); reply.Code != tc.want || fixture.resolves != 0 {
			t.Fatalf("%s returned %d, lookups %d", tc.path, reply.Code, fixture.resolves)
		}
	}
}

type nativeUpdateFixture struct {
	handler                  http.Handler
	request                  nativeCreateRequest
	slot                     nativeupdate.Slot
	plan                     workloadfence.Patch
	resolveErr, authorizeErr error
	resolves, authorizes     int
}

func newNativeUpdateFixture(t *testing.T) *nativeUpdateFixture {
	t.Helper()
	created := nativeCreateFixture(t, "Deployment")
	receipt := created.receipt
	key := NativeUpdateKey{Namespace: receipt.Key.Namespace, Name: receipt.Key.Name, UID: nativeCandidateUID}
	writer := receipt.Actor
	writer.PodName, writer.PodUID = "controller-908a", "aa112233-4455-4677-8899-aabbccddeeff"
	writer.CredentialID = "JTI=bb112233-4455-4677-8899-aabbccddeeff"
	object := workloadfence.Object{ClusterID: receipt.Key.ClusterID, Namespace: key.Namespace, Name: key.Name, UID: key.UID,
		NamespaceUID: string(receipt.NamespaceUID)}
	fixture := &nativeUpdateFixture{
		request: created.request,
		slot: nativeupdate.Slot{Object: object, ApplicationID: receipt.Scope.Address.ApplicationID, ServiceAccountUID: string(receipt.ServiceAccountUID),
			CreationMarker: receipt.Key.Marker, Writer: writer, FieldManager: kubeobserve.WorkloadUpdateFieldManager},
		plan: workloadfence.Patch{
			Before: workloadfence.ObjectState{Object: object, ResourceVersion: "17", Gate: "bootstrap", Command: "none"},
			Gate:   "closed-" + strings.Repeat("a", 64), Command: "none",
		},
	}
	fixture.request.Operation = "UPDATE"
	fixture.request.Options.Kind = "UpdateOptions"
	fixture.request.User.Extra[kubePodName] = []string{writer.PodName}
	fixture.request.User.Extra[kubePodUID] = []string{writer.PodUID}
	fixture.request.User.Extra[kubeCredentialID] = []string{writer.CredentialID}
	document, err := nativecreate.DecodeObject(fixture.request.Object)
	if err != nil {
		t.Fatal(err)
	}
	metadata := nativePath(document, "metadata")
	metadata["resourceVersion"] = fixture.plan.Before.ResourceVersion
	fixture.request.OldObject = mustMarshalNative(t, document)
	metadata["generation"] = 2
	nativePath(metadata, "annotations")[kubeobserve.WorkloadGateAnnotation] = fixture.plan.Gate
	managed := metadata["managedFields"].([]any)
	gate := "f:" + kubeobserve.WorkloadGateAnnotation
	delete(nativePath(managed[0].(map[string]any), "fieldsV1", "f:metadata", "f:annotations"), gate)
	metadata["managedFields"] = append(managed, map[string]any{
		"manager": kubeobserve.WorkloadUpdateFieldManager, "apiVersion": "apps/v1", "operation": "Update",
		"time": "2026-12-15T18:00:01Z", "fieldsType": "FieldsV1",
		"fieldsV1": map[string]any{"f:metadata": map[string]any{"f:annotations": map[string]any{gate: map[string]any{}}}},
	})
	fixture.request.Object = mustMarshalNative(t, document)
	fixture.handler, err = NewNativeUpdate(NativeUpdateConfig{WriterUsername: writer.Username,
		Resolve: func(_ context.Context, lookup NativeUpdateKey) (nativeupdate.Slot, nativeupdate.AuthorizePreparedUpdate, error) {
			fixture.resolves++
			if lookup != key {
				t.Fatalf("looked up %v instead of %v", lookup, key)
			}
			authorize := func(_ context.Context, before workloadfence.ObjectState, compare func(workloadfence.Patch) error) error {
				fixture.authorizes++
				if before != fixture.plan.Before {
					t.Fatalf("authority received state %v instead of %v", before, fixture.plan.Before)
				}
				if fixture.authorizeErr != nil {
					return fixture.authorizeErr
				}
				return compare(fixture.plan)
			}
			return fixture.slot, authorize, fixture.resolveErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *nativeUpdateFixture) wire(t *testing.T) []byte {
	t.Helper()
	return mustMarshalNative(t, nativeReview{APIVersion: reviewVersion, Kind: "AdmissionReview", Request: &f.request})
}

func (f *nativeUpdateFixture) post(path string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	f.handler.ServeHTTP(reply, request)
	return reply
}

func (f *nativeUpdateFixture) review(t *testing.T) *response {
	t.Helper()
	reply := f.post(NativeUpdatePath+"?timeout=4s", f.wire(t))
	var document review
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &document) != nil || document.Response == nil ||
		document.APIVersion != reviewVersion || document.Kind != "AdmissionReview" || document.Response.UID != f.request.UID {
		t.Fatalf("invalid UPDATE review response %d: %s", reply.Code, reply.Body)
	}
	return document.Response
}
