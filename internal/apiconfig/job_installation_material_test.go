//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func testJobDeliveryMaterial(t *testing.T, q kubeobserve.ProfileIdentityQuery) kubeobserve.DeliveryMaterial {
	t.Helper()
	config, err := json.Marshal(workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1,
			Scope: workloaddelivery.Scope{InstallationID: "iori-mvp", ClusterID: q.ClusterID, AccountID: q.AccountID,
				ApplicationID: q.ApplicationID, NamespaceUID: string(q.NamespaceUID), ServiceAccountUID: string(q.ServiceAccountUID)},
			Bindings: []workloaddelivery.Binding{},
		},
		Protected:     &workloaddelivery.ProtectedOwner{Origin: "https://delivery.test", FederationTokenAudience: "urn:delivery"},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
	})
	if err != nil {
		t.Fatal(err)
	}
	return kubeobserve.DeliveryMaterial{Config: config, OwnerCA: []byte("owner certificate fixture")}
}

func testJobMaterialObservations(ctx context.Context) *jobInstallationObservations {
	ready := make(chan struct{})
	close(ready)
	o := &jobInstallationObservations{ctx: ctx, initialized: ready}
	o.installed.Store(&jobVersionObservation{until: time.Now().Add(time.Minute)})
	return o
}

func TestJobInstallationMaterialConfirmsExactSelection(t *testing.T) {
	q := testJobIdentity()
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	want := jobMaterialObservation{Identity: q, Digest: digest}
	reads := 0
	o := testJobMaterialObservations(t.Context())
	answer := o.answer(installedJobCreator, func(_ context.Context, identity kubeobserve.ProfileIdentityQuery, name string) (kubeobserve.DeliveryMaterial, error) {
		reads++
		if identity != q || name != "iori-delivery."+digest[7:39]+"."+digest[39:] {
			t.Fatalf("read used unexpected selector: %+v %q", identity, name)
		}
		return material, nil
	})
	var previousID string
	api := jobInstallationAPI{creator: installedJobCreator, observe: func(ctx context.Context, raw []byte) ([]byte, error) {
		var request jobObservationRequest
		if !decodeDatabaseOwnerPacket(raw, &request) || request.Material == nil || *request.Material != want || request.ID == previousID {
			t.Fatalf("invalid material request: %s", raw)
		}
		previousID = request.ID
		got, err := answer(ctx, raw)
		expected, _ := json.Marshal(jobObservationReply{ID: request.ID, Result: "ok", Material: &want})
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("unexpected response: %s %v", got, err)
		}
		return got, nil
	}}
	for range 2 {
		if ok, err := api.material(t.Context(), q, digest); !ok || err != nil {
			t.Fatalf("material confirmation: %t %v", ok, err)
		}
	}
	if reads != 2 {
		t.Fatalf("expected one fresh read per request, got %d", reads)
	}
}

func TestJobInstallationMaterialRejectsInvalidSelectors(t *testing.T) {
	q := testJobIdentity()
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	answer := testJobMaterialObservations(t.Context()).answer(installedJobCreator,
		func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error) {
			t.Fatal("read material with an invalid request")
			return kubeobserve.DeliveryMaterial{}, nil
		})
	for name, change := range map[string]func(*jobObservationRequest){
		"cluster":           func(r *jobObservationRequest) { r.Material.Identity.ClusterID = "other" },
		"account":           func(r *jobObservationRequest) { r.Material.Identity.AccountID = "../acc" },
		"application":       func(r *jobObservationRequest) { r.Material.Identity.ApplicationID = "other" },
		"namespace UID":     func(r *jobObservationRequest) { r.Material.Identity.NamespaceUID = "invalid" },
		"application UID":   func(r *jobObservationRequest) { r.Material.Identity.ServiceAccountUID = "" },
		"equal UIDs":        func(r *jobObservationRequest) { r.Material.Identity.ServiceAccountUID = q.NamespaceUID },
		"creator UID reuse": func(r *jobObservationRequest) { r.Material.Identity.ServiceAccountUID = installedJobCreator },
		"creator":           func(r *jobObservationRequest) { r.CreatorUID = string(q.NamespaceUID) },
		"request ID":        func(r *jobObservationRequest) { r.ID = "invalid" },
		"wrong version":     func(r *jobObservationRequest) { r.Version = "v1.32.0" },
		"mixed kind":        func(r *jobObservationRequest) { r.Kind = observeJobVersion },
		"mixed account":     func(r *jobObservationRequest) { r.Account = q.AccountID },
		"uppercase digest":  func(r *jobObservationRequest) { r.Material.Digest = "sha256:" + strings.ToUpper(digest[7:]) },
		"short digest":      func(r *jobObservationRequest) { r.Material.Digest = digest[:len(digest)-1] },
		"missing selector":  func(r *jobObservationRequest) { r.Material = nil },
	} {
		t.Run(name, func(t *testing.T) {
			request := jobObservationRequest{ID: string(q.NamespaceUID), CreatorUID: installedJobCreator, Kind: observeJobMaterial,
				Version: jobplatform.ProtectedKindJobTemplateKubernetesVersion, Material: &jobMaterialObservation{Identity: q, Digest: digest}}
			change(&request)
			raw, _ := json.Marshal(request)
			if got, err := answer(t.Context(), raw); len(got) != 0 || !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("accepted invalid selector: %s %v", got, err)
			}
		})
	}
	request := jobObservationRequest{ID: string(q.NamespaceUID), CreatorUID: installedJobCreator, Kind: observeJobMaterial,
		Version: jobplatform.ProtectedKindJobTemplateKubernetesVersion, Material: &jobMaterialObservation{Identity: q, Digest: digest}}
	raw, _ := json.Marshal(request)
	raw = append(raw[:len(raw)-1], `,"configMap":"selected-by-proxy"}`...)
	if got, err := answer(t.Context(), raw); len(got) != 0 || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("accepted an explicit ConfigMap name: %s %v", got, err)
	}
}

func TestJobInstallationMaterialRequiresExactProtectedFilesAndScope(t *testing.T) {
	q := testJobIdentity()
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	for name, change := range map[string]func(*kubeobserve.DeliveryMaterial){
		"config digest":    func(m *kubeobserve.DeliveryMaterial) { m.Config = bytes.Join([][]byte{m.Config, []byte("\n")}, nil) },
		"owner CA digest":  func(m *kubeobserve.DeliveryMaterial) { m.OwnerCA = []byte("other certificate") },
		"missing owner CA": func(m *kubeobserve.DeliveryMaterial) { m.OwnerCA = nil },
		"Kaname CA":        func(m *kubeobserve.DeliveryMaterial) { m.KanameCA = []byte("extra file") },
		"Vault CA":         func(m *kubeobserve.DeliveryMaterial) { m.VaultCA = []byte("extra file") },
		"signing key":      func(m *kubeobserve.DeliveryMaterial) { m.SigningKey = []byte("extra file") },
	} {
		t.Run(name, func(t *testing.T) {
			seen := material
			change(&seen)
			api := jobInstallationAPI{creator: installedJobCreator, observe: testJobMaterialObservations(t.Context()).answer(installedJobCreator,
				func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error) {
					return seen, nil
				})}
			if ok, err := api.material(t.Context(), q, digest); ok || err != nil {
				t.Fatalf("unexpected confirmation for different files: %t %v", ok, err)
			}
		})
	}
	for name, change := range map[string]func(*kubeobserve.ProfileIdentityQuery){
		"cluster":       func(q *kubeobserve.ProfileIdentityQuery) { q.ClusterID = "other-cluster" },
		"account":       func(q *kubeobserve.ProfileIdentityQuery) { q.AccountID = "acc0123456789abcdefh" },
		"application":   func(q *kubeobserve.ProfileIdentityQuery) { q.ApplicationID = "iap-0123456789abcdefh" },
		"namespace UID": func(q *kubeobserve.ProfileIdentityQuery) { q.NamespaceUID = "10000000-0000-4000-8000-000000000079" },
		"application UID": func(q *kubeobserve.ProfileIdentityQuery) {
			q.ServiceAccountUID = "10000000-0000-4000-8000-000000000079"
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := q
			change(&other)
			seen := testJobDeliveryMaterial(t, other)
			api := jobInstallationAPI{creator: installedJobCreator, observe: testJobMaterialObservations(t.Context()).answer(installedJobCreator,
				func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error) {
					return seen, nil
				})}
			if ok, err := api.material(t.Context(), q, workloaddelivery.ProtectedMaterialDigest(seen.Config, seen.OwnerCA)); ok || err != nil {
				t.Fatalf("unexpected confirmation for a different config scope: %t %v", ok, err)
			}
		})
	}
}

func TestJobInstallationMaterialRequiresFreshVersionAndContext(t *testing.T) {
	q := testJobIdentity()
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	for _, tc := range []struct {
		name   string
		before string
		after  string
		read   error
		want   error
	}{
		{name: "version before read", before: "expired", want: jobledger.ErrUnavailable},
		{name: "version after read", after: "expired", want: jobledger.ErrUnavailable},
		{name: "version changed after read", after: "wrong"},
		{name: "canceled before read", before: "request", want: jobledger.ErrUnavailable},
		{name: "canceled after read", after: "request", want: jobledger.ErrUnavailable},
		{name: "stopped before read", before: "controller", want: jobledger.ErrUnavailable},
		{name: "stopped after read", after: "controller", want: jobledger.ErrUnavailable},
		{name: "missing ConfigMap or replaced identity", read: kubeobserve.ErrProfileIdentityMismatch},
		{name: "Kubernetes unavailable", read: kubeobserve.ErrUnavailable, want: jobledger.ErrUnavailable},
		{name: "mixed failure", read: errors.Join(kubeobserve.ErrUnavailable, kubeobserve.ErrProfileIdentityMismatch), want: jobledger.ErrUnavailable},
		{name: "unconfigured reader", before: "no reader", want: jobledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller, stop := context.WithCancel(t.Context())
			defer stop()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o := testJobMaterialObservations(controller)
			change := func(failure string) {
				switch failure {
				case "expired":
					o.installed.Store(&jobVersionObservation{until: time.Now().Add(-time.Second)})
				case "wrong":
					o.installed.Store(&jobVersionObservation{until: time.Now().Add(time.Minute), err: jobledger.ErrDenied})
				case "controller":
					stop()
				case "request":
					cancel()
				}
			}
			change(tc.before)
			reads := 0
			read := func(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error) {
				reads++
				change(tc.after)
				return material, tc.read
			}
			if tc.before == "no reader" {
				read = nil
			}
			api := jobInstallationAPI{creator: installedJobCreator, observe: o.answer(installedJobCreator, read)}
			if ok, err := api.material(ctx, q, digest); ok || !errors.Is(err, tc.want) {
				t.Fatalf("confirmation after a failed read or guard check: %t %v", ok, err)
			}
			if (tc.before == "" && reads != 1) || (tc.before != "" && reads != 0) {
				t.Fatalf("unexpected number of Kubernetes reads: %d", reads)
			}
		})
	}
}

func TestJobInstallationMaterialBindsReply(t *testing.T) {
	q := testJobIdentity()
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	for name, change := range map[string]func(*jobObservationReply){
		"replayed reply ID":    func(r *jobObservationReply) { r.ID = installedJobCreator },
		"wrong identity":       func(r *jobObservationReply) { r.Material.Identity.NamespaceUID = q.ServiceAccountUID },
		"wrong digest":         func(r *jobObservationReply) { r.Material.Digest = "sha256:" + strings.Repeat("a", 64) },
		"missing confirmation": func(r *jobObservationReply) { r.Material = nil },
		"extra observation":    func(r *jobObservationReply) { r.Identity = &q },
		"denied with a fact":   func(r *jobObservationReply) { r.Result = "denied" },
	} {
		t.Run(name, func(t *testing.T) {
			api := jobInstallationAPI{creator: installedJobCreator, observe: func(ctx context.Context, raw []byte) ([]byte, error) {
				var request jobObservationRequest
				if !decodeDatabaseOwnerPacket(raw, &request) {
					t.Fatal("invalid local request")
				}
				reply := jobObservationReply{ID: request.ID, Result: "ok", Material: request.Material}
				change(&reply)
				return json.Marshal(reply)
			}}
			if ok, err := api.material(t.Context(), q, digest); ok || !errors.Is(err, jobledger.ErrUnavailable) {
				t.Fatalf("accepted a mismatched reply: %t %v", ok, err)
			}
		})
	}
}
