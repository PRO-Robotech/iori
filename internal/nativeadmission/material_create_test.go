// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestMaterialCreateBindsFrozenObjectAndWriter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		alter   func(*nativeCreateRequest, map[string]any)
		allowed bool
	}{
		{name: "exact", allowed: true},
		{name: "other username", alter: func(r *nativeCreateRequest, _ map[string]any) {
			r.User.Username = "system:serviceaccount:other:controller"
		}},
		{name: "other writer Pod", alter: func(r *nativeCreateRequest, _ map[string]any) {
			r.User.Extra[kubePodUID] = []string{nativeCandidateUID}
		}},
		{name: "other writer UID", alter: func(r *nativeCreateRequest, _ map[string]any) { r.User.UID = nativeCandidateUID }},
		{name: "other credential", alter: func(r *nativeCreateRequest, _ map[string]any) { delete(r.User.Extra, kubeCredentialID) }},
		{name: "other namespaced scope", alter: func(r *nativeCreateRequest, _ map[string]any) { r.Namespace = "acc22222222222222222" }},
		{name: "other core resource", alter: func(r *nativeCreateRequest, _ map[string]any) { r.Resource.Resource = "secrets" }},
		{name: "update", alter: func(r *nativeCreateRequest, _ map[string]any) { r.Operation = "UPDATE" }},
		{name: "dry run", alter: func(r *nativeCreateRequest, _ map[string]any) { r.DryRun, r.Options.DryRun = true, []string{"All"} }},
		{name: "different immutable bytes", alter: func(_ *nativeCreateRequest, o map[string]any) {
			o["data"].(map[string]any)[workloaddelivery.ConfigFileName] = "{}"
		}},
		{name: "mutable object", alter: func(_ *nativeCreateRequest, o map[string]any) { o["immutable"] = false }},
		{name: "extra binary data", alter: func(_ *nativeCreateRequest, o map[string]any) { o["binaryData"] = map[string]string{"binary": "YQ=="} }},
		{name: "unexpected owner metadata", alter: func(_ *nativeCreateRequest, o map[string]any) {
			o["metadata"].(map[string]any)["finalizers"] = []string{"test/hold"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newMaterialFixture(t)
			if tc.alter != nil {
				tc.alter(&fixture.request, fixture.object)
			}
			finish, err := fixture.registry.Begin(t.Context(), fixture.prepared)
			if err != nil {
				t.Fatal(err)
			}
			defer finish()
			out := fixture.review(t)
			if out.Allowed != tc.allowed || (out.Status == nil) != tc.allowed || (fixture.checks == 1) != tc.allowed {
				t.Fatalf("decision %#v for %d observed slots", out, fixture.checks)
			}
		})
	}
}

func TestMaterialCreateRequiresLiveOutstandingAttempt(t *testing.T) {
	for _, mode := range []string{"none", "cancelled", "released during check", "stale deployment", "wrong bound app"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newMaterialFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode != "none" {
				if mode == "wrong bound app" {
					// Even a registered exact object cannot claim a different
					// app for the live Deployment check in the same tenant.
					fixture.prepared.Scope.ApplicationID = "iap-22222222222222222"
				}
				finish, err := fixture.registry.Begin(ctx, fixture.prepared)
				if err != nil {
					t.Fatal(err)
				}
				defer finish()
				switch mode {
				case "cancelled":
					cancel()
				case "released during check":
					fixture.duringCheck = finish
				case "stale deployment":
					fixture.liveErr = kubeobserve.ErrProfileIdentityMismatch
				}
			}
			out := fixture.review(t)
			if out.Allowed || out.Status == nil {
				t.Fatalf("unproved CREATE was admitted: %#v", out)
			}
		})
	}
}

func TestJobMaterialCreateUsesExactOutstandingRunAuthority(t *testing.T) {
	fixture := newMaterialFixture(t)
	fixture.prepared.DeploymentUID = ""
	fixture.prepared.JobRunKey = "Run.exact"
	fixture.prepared.JobDefinitionDigest = "sha256:" + strings.Repeat("a", 64)
	if _, err := fixture.registry.Begin(t.Context(), fixture.prepared); err == nil {
		t.Fatal("a Job could use Deployment material admission")
	}
	var revoked bool
	var checks int
	finish, err := fixture.registry.BeginJob(t.Context(), fixture.prepared, func(context.Context) error {
		checks++
		if revoked {
			return kubeobserve.ErrProfileIdentityMismatch
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if out := fixture.review(t); !out.Allowed || checks != 1 || fixture.checks != 0 {
		t.Fatalf("Job did not use its exact current admission: %#v", out)
	}
	revoked = true
	if out := fixture.review(t); out.Allowed || checks != 2 {
		t.Fatalf("revoked Job was admitted: %#v", out)
	}
	revoked = false
	finish()
	if out := fixture.review(t); out.Allowed || checks != 2 {
		t.Fatalf("released Job preparation was reused: %#v", out)
	}
}

type materialCreateFixture struct {
	registry    *MaterialCreateRegistry
	prepared    kubeobserve.PreparedDeliveryMaterialCreate
	request     nativeCreateRequest
	object      map[string]any
	checks      int
	duringCheck func()
	liveErr     error
}

func newMaterialFixture(t *testing.T) *materialCreateFixture {
	t.Helper()
	native := nativeCreateFixture(t, "Deployment")
	actor := native.receipt.Actor
	scope := workloaddelivery.Scope{
		InstallationID: native.receipt.Scope.InstallationID, ClusterID: native.receipt.Key.ClusterID, AccountID: native.request.Namespace,
		ProjectID: "prj11111111111111111", ApplicationID: native.receipt.Scope.Address.ApplicationID,
		EnvironmentID: native.receipt.Scope.Address.EnvironmentID, ComponentID: "web", NamespaceUID: nativeFixtureNSUID, ServiceAccountUID: nativeFixtureSAUID,
		ProfileID: "profile", ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
		VaultNamespace: "tenant", AssignmentGeneration: "1", Revision: "2",
	}
	config := mustMarshalNative(t, workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1, Scope: scope, KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test",
			SubjectTokenAudience: "urn:subject", VaultAudience: "urn:vault", Issuer: "https://kaname.test",
			SubjectID: "service_account:worker", KeyID: "client", Bindings: []workloaddelivery.Binding{},
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: "https://delivery.test", FederationTokenAudience: "https://kaname.test"},
	})
	ownerCA := materialTestCA(t)
	materialDigest := workloaddelivery.ProtectedMaterialDigest(config, ownerCA)
	digest := strings.TrimPrefix(materialDigest, "sha256:")
	name := "iori-delivery." + digest[:32] + "." + digest[32:]
	metadata := map[string]any{"name": name, "namespace": scope.AccountID}
	object := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true, "metadata": metadata,
		"data": map[string]any{workloaddelivery.ConfigFileName: string(config), workloaddelivery.OwnerCAFileName: string(ownerCA)}}
	objectDigest, err := nativecreate.Digest(mustMarshalNative(t, object))
	if err != nil {
		t.Fatal(err)
	}
	timestamp := "2026-12-16T09:30:00Z"
	metadata["uid"], metadata["creationTimestamp"] = nativeCandidateUID, timestamp
	metadata["managedFields"] = []any{map[string]any{
		"manager": nativecreate.FieldManager, "operation": "Update", "apiVersion": "v1", "time": timestamp, "fieldsType": "FieldsV1",
		"fieldsV1": map[string]any{"f:immutable": map[string]any{}, "f:data": map[string]any{
			".": map[string]any{}, "f:" + workloaddelivery.ConfigFileName: map[string]any{}, "f:" + workloaddelivery.OwnerCAFileName: map[string]any{},
		}},
	}}
	request := native.request
	request.Name = name
	request.Kind = groupVersionKind{Version: "v1", Kind: "ConfigMap"}
	request.Resource = groupVersionResource{Version: "v1", Resource: "configmaps"}
	request.RequestKind, request.RequestRes = nil, nil
	f := &materialCreateFixture{prepared: kubeobserve.PreparedDeliveryMaterialCreate{
		Scope: scope, Name: name, MaterialDigest: materialDigest, ObjectDigest: objectDigest, DeploymentUID: nativeCandidateUID, Actor: actor,
	}, request: request, object: object}
	f.registry, err = NewMaterialCreateRegistry(MaterialCreateConfig{
		ClusterID: scope.ClusterID, InstallationID: scope.InstallationID, WriterUsername: actor.Username,
		WriterPodName: actor.PodName, WriterPodUID: actor.PodUID,
		CheckLive: func(_ context.Context, got kubeobserve.PreparedDeliveryMaterialCreate) error {
			f.checks++
			if got != f.prepared {
				return errors.New("wrong material identity")
			}
			if f.duringCheck != nil {
				f.duringCheck()
			}
			return f.liveErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *materialCreateFixture) review(t *testing.T) *response {
	t.Helper()
	f.request.Object = mustMarshalNative(t, f.object)
	body := mustMarshalNative(t, nativeReview{APIVersion: reviewVersion, Kind: "AdmissionReview", Request: &f.request})
	request := httptest.NewRequest(http.MethodPost, MaterialCreatePath+"?timeout=4s", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	f.registry.ServeHTTP(reply, request)
	var doc review
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &doc) != nil ||
		doc.Response == nil || doc.Response.UID != f.request.UID {
		t.Fatalf("invalid response %d: %s", reply.Code, reply.Body)
	}
	return doc.Response
}

func materialTestCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
