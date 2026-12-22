// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const ManagedHTTPSRequestPath = "/validate/managed-https-request"

// ManagedHTTPSRequestAdmission is a read-only guard for cert-manager's
// asynchronous issuance. Its actor is the installed cert-manager SA, not the
// installation writer that created the parent Certificate.
type ManagedHTTPSRequestAdmission struct {
	Requester kubeobserve.RouteReferenceObject
	Check     func(context.Context, kubeobserve.ManagedHTTPSCertificateRequest) error
}

func (h ManagedHTTPSRequestAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveNativeReview(w, r, ManagedHTTPSRequestPath, h.evaluate, managedHTTPSRequestUnavailable)
}

func managedHTTPSRequestUnavailable() *status {
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "managed certificate authorization unavailable"}
}

func (h ManagedHTTPSRequestAdmission) evaluate(ctx context.Context, req nativeCreateRequest) response {
	out := response{UID: req.UID, Status: denied("managed certificate request is not authorized")}
	actor := h.Requester
	if h.Check == nil || ctx.Err() != nil {
		out.Status = managedHTTPSRequestUnavailable()
		return out
	}
	if actor.Namespace == "" || actor.Name == "" || actor.UID == "" ||
		req.User.Username != "system:serviceaccount:"+actor.Namespace+":"+actor.Name || req.User.UID != actor.UID ||
		!req.managedCertificateOperation() {
		return out
	}
	input := kubeobserve.ManagedHTTPSCertificateRequest{
		Name: req.Name, Namespace: req.Namespace, Object: req.Object, OldObject: req.OldObject, Approval: req.Operation == "UPDATE",
	}
	err := h.Check(ctx, input)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, kubeobserve.ErrUnavailable) || errors.Is(err, workloadfence.ErrUnavailable) {
		out.Status = managedHTTPSRequestUnavailable()
		return out
	}
	if err != nil {
		return out
	}
	action := "create"
	if input.Approval {
		action = "approve"
	}
	return response{UID: req.UID, Allowed: true, AuditAnnotations: map[string]string{"certificate-request": action}}
}

func (r nativeCreateRequest) managedCertificateOperation() bool {
	kind := groupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "CertificateRequest"}
	resource := groupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificaterequests"}
	if r.Kind != kind || r.Resource != resource || (r.RequestKind != nil && *r.RequestKind != kind) ||
		(r.RequestRes != nil && *r.RequestRes != resource) || !ids.IsValid(r.Namespace, "acc") || r.Name == "" || len(r.Name) > 253 ||
		r.DryRun || len(r.Options.DryRun) != 0 || len(r.Object) == 0 || r.Options.APIVersion != "meta.k8s.io/v1" ||
		r.Options.FieldValidation != "" {
		return false
	}
	// cert-manager sets a field manager on CREATE and on server-side apply.
	// It is an attribution hint, never an identity or a grant.
	if r.Operation == "CREATE" {
		r.Options.FieldManager = ""
		return r.validCreate()
	}
	return r.Operation == "UPDATE" && r.SubResource == "status" && (r.RequestSub == "" || r.RequestSub == "status") &&
		r.Options.Kind == "UpdateOptions" && len(r.OldObject) != 0 && string(r.OldObject) != "null"
}
