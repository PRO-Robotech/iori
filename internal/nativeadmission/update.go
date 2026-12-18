// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativeupdate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// NativeUpdatePath is served behind the same authenticated kube-apiserver
// listener as NativeCreatePath.
const NativeUpdatePath = "/validate/native-update"

// NativeUpdateKey locates an active dispatch for one exact native Deployment.
// The authoritative installation, scope and actor are supplied by the resolver.
type NativeUpdateKey struct {
	Namespace string
	Name      string
	UID       string
}

// ResolveNativeUpdate retrieves the scope and read-only authorizer of the
// in-flight owner. It must not acquire a lock held by the dispatch awaiting
// this admission response.
type ResolveNativeUpdate func(context.Context, NativeUpdateKey) (nativeupdate.Slot, nativeupdate.AuthorizePreparedUpdate, error)

// NativeUpdateConfig binds a verifier to one installation's writer and current
// dispatch resolver.
type NativeUpdateConfig struct {
	WriterUsername string
	Resolve        ResolveNativeUpdate
}

type nativeUpdateHandler struct{ config NativeUpdateConfig }

// NewNativeUpdate проверяет UPDATE основного ресурса от kube-apiserver.
// Сетевой доступ к webhook должен быть ограничен kube-apiserver.
// Конфигурация webhook задаёт matchPolicy Exact, failurePolicy Fail и sideEffects None.
func NewNativeUpdate(config NativeUpdateConfig) (http.Handler, error) {
	if len(config.WriterUsername) > len("system:serviceaccount:")+63+1+253 || !nativeWriter.MatchString(config.WriterUsername) ||
		config.Resolve == nil {
		return nil, errors.New("invalid native UPDATE admission installation")
	}
	return &nativeUpdateHandler{config: config}, nil
}

func (h *nativeUpdateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveNativeReview(w, r, NativeUpdatePath, h.evaluate, nativeUpdateUnavailable)
}

func (h *nativeUpdateHandler) evaluate(ctx context.Context, request nativeCreateRequest) response {
	out := response{UID: request.UID}
	if !request.validUpdate() {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "unsupported native UPDATE operation"}
		return out
	}
	if request.User.Username != h.config.WriterUsername {
		out.Status = denied("native UPDATE requires the installed writer")
		return out
	}
	key, valid := request.updateKey()
	if !valid {
		out.Status = denied("native UPDATE object is invalid")
		return out
	}
	slot, authorize, err := h.config.Resolve(ctx, key)
	if err != nil || authorize == nil || ctx.Err() != nil {
		out.Status = nativeUpdateUnavailable()
		return out
	}
	if slot.Object.Namespace != key.Namespace || slot.Object.Name != key.Name || slot.Object.UID != key.UID {
		out.Status = denied("native UPDATE does not match the installed slot")
		return out
	}
	if err := nativeupdate.Verify(ctx, request.workloadUpdate(), slot, authorize); err != nil {
		if errors.Is(err, nativeupdate.ErrInvalid) || errors.Is(err, nativeupdate.ErrMismatch) ||
			errors.Is(err, workloadfence.ErrInvalid) || errors.Is(err, workloadfence.ErrDenied) ||
			errors.Is(err, workloadfence.ErrStale) || errors.Is(err, workloadfence.ErrConflict) {
			out.Status = denied("native UPDATE differs from the prepared workload effect")
		} else {
			out.Status = nativeUpdateUnavailable()
		}
		return out
	}
	out.Allowed = true
	return out
}

func (r nativeCreateRequest) validUpdate() bool {
	kind := groupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
	resource := groupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	if r.Operation != "UPDATE" || r.SubResource != "" || r.RequestSub != "" || r.Kind != kind || r.Resource != resource ||
		(r.RequestKind != nil && *r.RequestKind != kind) || (r.RequestRes != nil && *r.RequestRes != resource) ||
		!ids.IsValid(r.Namespace, "acc") || !jwsv1.ValidEnvironmentID(r.Name) ||
		r.Options.APIVersion != "meta.k8s.io/v1" || r.Options.Kind != "UpdateOptions" ||
		r.Options.FieldManager != "" || r.Options.FieldValidation != "" {
		return false
	}
	if r.DryRun {
		return slices.Equal(r.Options.DryRun, []string{"All"})
	}
	return len(r.Options.DryRun) == 0
}

func (r nativeCreateRequest) updateKey() (NativeUpdateKey, bool) {
	var old struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
			UID       string `json:"uid"`
		} `json:"metadata"`
	}
	if json.Unmarshal(r.OldObject, &old) != nil || old.APIVersion != "apps/v1" || old.Kind != "Deployment" ||
		old.Metadata.Namespace != r.Namespace || old.Metadata.Name != r.Name || !jwsv1.ValidJTI(old.Metadata.UID) {
		return NativeUpdateKey{}, false
	}
	return NativeUpdateKey{Namespace: r.Namespace, Name: r.Name, UID: old.Metadata.UID}, true
}

func (r nativeCreateRequest) workloadUpdate() nativeupdate.Request {
	next := nativeupdate.Request{
		UID: r.UID, Operation: r.Operation, Name: r.Name, Namespace: r.Namespace, Subresource: r.SubResource, RequestSubresource: r.RequestSub,
		Kind: nativeupdate.GroupVersionKind(r.Kind), Resource: nativeupdate.GroupVersionResource(r.Resource),
		User:   nativeupdate.User{Username: r.User.Username, UID: r.User.UID, Groups: r.User.Groups, Extra: r.User.Extra},
		Object: r.Object, OldObject: r.OldObject,
	}
	if r.RequestKind != nil {
		kind := nativeupdate.GroupVersionKind(*r.RequestKind)
		next.RequestKind = &kind
	}
	if r.RequestRes != nil {
		resource := nativeupdate.GroupVersionResource(*r.RequestRes)
		next.RequestResource = &resource
	}
	return next
}

func nativeUpdateUnavailable() *status {
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "native UPDATE authority is unavailable"}
}
