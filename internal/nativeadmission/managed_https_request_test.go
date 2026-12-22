// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestManagedHTTPSRequestReviewUsesInstalledCertManager(t *testing.T) {
	actor := kubeobserve.RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: "6cb969ea-b420-4ca6-ae61-b4ae49534791"}
	for _, tc := range []struct {
		name         string
		update       bool
		edit         func(*nativeCreateRequest)
		check, allow bool
	}{
		{"controller create", false, nil, true, true},
		{"controller status SSA", true, nil, true, true},
		{"controller status PUT", true, func(r *nativeCreateRequest) { r.Options.FieldManager = "" }, true, true},
		{"request denied", false, nil, true, false},
		{"journal busy", true, nil, true, false},
		{"deadline", false, nil, true, false},
		{"approval denied", true, nil, true, false},
		{"different actor", false, func(r *nativeCreateRequest) { r.User.Username = "system:serviceaccount:prt-iori:iori-controller" }, false, false},
		{"recreated actor", true, func(r *nativeCreateRequest) { r.User.UID = "5588c2f7-8566-4508-96e2-24a8f5b62d83" }, false, false},
		{"another namespace", false, func(r *nativeCreateRequest) { r.Namespace = "prt-iori" }, false, false},
		{"different group", true, func(r *nativeCreateRequest) { r.Resource.Group = "certificates.k8s.io" }, false, false},
		{"different version", false, func(r *nativeCreateRequest) { r.Kind.Version = "v1beta1" }, false, false},
		{"converted kind", false, func(r *nativeCreateRequest) { k := r.Kind; k.Version = "v1alpha1"; r.RequestKind = &k }, false, false},
		{"different resource", false, func(r *nativeCreateRequest) { r.Resource.Resource = "certificates" }, false, false},
		{"approval without old object", true, func(r *nativeCreateRequest) { r.OldObject = nil }, false, false},
		{"primary update", true, func(r *nativeCreateRequest) { r.SubResource = ""; r.RequestSub = "" }, false, false},
		{"another subresource", true, func(r *nativeCreateRequest) { r.RequestSub = "scale" }, false, false},
		{"create with status", false, func(r *nativeCreateRequest) { r.SubResource = "status" }, false, false},
		{"dry run", false, func(r *nativeCreateRequest) { r.DryRun = true; r.Options.DryRun = []string{"All"} }, false, false},
		{"wrong options", true, func(r *nativeCreateRequest) { r.Options.Kind = "DeleteOptions" }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := nativeCreateRequest{
				UID: "d68a7e65-fa99-40d8-ae45-f3b2f8964049", Name: "iori-web-" + strings.Repeat("a", 32) + "-tls-1", Namespace: "acc0123456789abcdefg",
				Kind:      groupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "CertificateRequest"},
				Resource:  groupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificaterequests"},
				Operation: "CREATE", User: nativeAdmissionUser{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: actor.UID},
				Object:  json.RawMessage(`{"kind":"CertificateRequest"}`),
				Options: nativeAdmissionOptions{APIVersion: "meta.k8s.io/v1", Kind: "CreateOptions", FieldManager: "cert-manager-certificates-request-manager"},
			}
			if tc.update {
				request.Operation = "UPDATE"
				request.SubResource, request.RequestSub = "status", "status"
				request.Options.Kind = "UpdateOptions"
				request.Options.FieldManager = "cert-manager-certificaterequests-approver"
				request.OldObject = json.RawMessage(`{"kind":"CertificateRequest","status":{}}`)
			}
			if tc.edit != nil {
				tc.edit(&request)
			}
			invoked := false
			handler := ManagedHTTPSRequestAdmission{Requester: actor, Check: func(ctx context.Context, got kubeobserve.ManagedHTTPSCertificateRequest) error {
				if _, bounded := ctx.Deadline(); !bounded || invoked || got.Approval != tc.update || got.Name != request.Name ||
					got.Namespace != request.Namespace || !bytes.Equal(got.Object, request.Object) || !bytes.Equal(got.OldObject, request.OldObject) {
					t.Fatal("lost auth context or operation")
				}
				invoked = true
				switch tc.name {
				case "journal busy":
					return fmt.Errorf("private reason: %w", kubeobserve.ErrManagedHTTPSReceipt)
				case "deadline":
					return context.DeadlineExceeded
				}
				if !tc.allow {
					return errors.New("private reason")
				}
				return nil
			}}
			raw, err := json.Marshal(nativeReview{APIVersion: reviewVersion, Kind: "AdmissionReview", Request: &request})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, ManagedHTTPSRequestPath, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var result review
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Response == nil || result.Response.UID != request.UID ||
				result.Response.Allowed != tc.allow || invoked != tc.check || (!tc.allow && result.Response.Status == nil) ||
				strings.Contains(w.Body.String(), "private reason") {
				t.Fatalf("unexpected admission response %d %q (checked %v)", w.Code, w.Body.String(), invoked)
			}
			if tc.allow {
				action := "create"
				if tc.update {
					action = "approve"
				}
				if result.Response.Status != nil || result.Response.AuditAnnotations["certificate-request"] != action {
					t.Fatal("missing admission evidence")
				}
				return
			}
			code := http.StatusForbidden
			if tc.name == "journal busy" || tc.name == "deadline" {
				code = http.StatusServiceUnavailable
			}
			if result.Response.Status.Code != code || len(result.Response.AuditAnnotations) != 0 {
				t.Fatalf("unexpected refusal %#v", result.Response)
			}
		})
	}
}
