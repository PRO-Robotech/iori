// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	reviewVersion    = "admission.k8s.io/v1"
	kubePodName      = "authentication.kubernetes.io/pod-name"
	kubePodUID       = "authentication.kubernetes.io/pod-uid"
	kubeCredentialID = "authentication.kubernetes.io/credential-id"
)

type groupVersionKind struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

type groupVersionResource struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
}

type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Response   *response `json:"response"`
}

type response struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Status           *status           `json:"status,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func denied(message string) *status {
	return &status{Code: http.StatusForbidden, Reason: "Forbidden", Message: message}
}

type nativeAdmissionUser struct {
	Username string              `json:"username"`
	UID      string              `json:"uid"`
	Groups   []string            `json:"groups"`
	Extra    map[string][]string `json:"extra"`
}

func (u nativeAdmissionUser) matches(actor kubeobserve.PreparedWorkloadCreateActor) bool {
	expected := []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + actor.Namespace}
	if u.Username != actor.Username || u.UID != actor.UID || len(u.Groups) != len(expected) ||
		!slices.Equal(slices.Sorted(slices.Values(u.Groups)), expected) ||
		!slices.Equal(u.Extra[kubePodName], []string{actor.PodName}) || !slices.Equal(u.Extra[kubePodUID], []string{actor.PodUID}) {
		return false
	}
	if actor.CredentialID == "" {
		_, exists := u.Extra[kubeCredentialID]
		return !exists
	}
	return slices.Equal(u.Extra[kubeCredentialID], []string{actor.CredentialID})
}

type nativeAdmissionOptions struct {
	APIVersion      string   `json:"apiVersion"`
	Kind            string   `json:"kind"`
	DryRun          []string `json:"dryRun,omitempty"`
	FieldManager    string   `json:"fieldManager,omitempty"`
	FieldValidation string   `json:"fieldValidation,omitempty"`
}

type nativeCreateRequest struct {
	UID         string                 `json:"uid"`
	Name        string                 `json:"name"`
	Kind        groupVersionKind       `json:"kind"`
	Resource    groupVersionResource   `json:"resource"`
	SubResource string                 `json:"subResource,omitempty"`
	Operation   string                 `json:"operation"`
	Namespace   string                 `json:"namespace,omitempty"`
	RequestKind *groupVersionKind      `json:"requestKind,omitempty"`
	RequestRes  *groupVersionResource  `json:"requestResource,omitempty"`
	RequestSub  string                 `json:"requestSubResource,omitempty"`
	User        nativeAdmissionUser    `json:"userInfo"`
	DryRun      bool                   `json:"dryRun"`
	Object      json.RawMessage        `json:"object"`
	OldObject   json.RawMessage        `json:"oldObject,omitempty"`
	Options     nativeAdmissionOptions `json:"options"`
}

func (r nativeCreateRequest) validCreate() bool {
	if r.Operation != "CREATE" || r.SubResource != "" || r.RequestSub != "" ||
		(len(r.OldObject) != 0 && string(r.OldObject) != "null") ||
		(r.RequestKind != nil && *r.RequestKind != r.Kind) || (r.RequestRes != nil && *r.RequestRes != r.Resource) ||
		r.Options.APIVersion != "meta.k8s.io/v1" || r.Options.Kind != "CreateOptions" ||
		r.Options.FieldManager != "" || r.Options.FieldValidation != "" {
		return false
	}
	if r.DryRun {
		return slices.Equal(r.Options.DryRun, []string{"All"})
	}
	return len(r.Options.DryRun) == 0
}

func (r nativeCreateRequest) objectKey(cluster string, object nativecreate.FinalObject) (kubeobserve.PreparedWorkloadCreateKey, bool) {
	group := ""
	markerKey := kubeobserve.WorkloadIdentityIntentAnnotation
	accountID := object.Namespace
	var resource string
	switch object.Kind {
	case "Namespace":
		resource = "namespaces"
		accountID = object.Name
		// The API server may carry the Namespace's name in the request's
		// namespace slot while the object and receipt remain cluster scoped.
		if r.Namespace != "" && r.Namespace != object.Name {
			return kubeobserve.PreparedWorkloadCreateKey{}, false
		}
	case "ServiceAccount":
		resource = "serviceaccounts"
	case "Deployment":
		group, resource = "apps", "deployments"
		markerKey = kubeobserve.WorkloadSlotIntentAnnotation
	default:
		return kubeobserve.PreparedWorkloadCreateKey{}, false
	}
	if !ids.IsValid(accountID, "acc") {
		return kubeobserve.PreparedWorkloadCreateKey{}, false
	}
	key := kubeobserve.PreparedWorkloadCreateKey{
		ClusterID: cluster, Kind: object.Kind, Namespace: object.Namespace, Name: object.Name, Marker: object.Annotations[markerKey],
	}
	return key, key.Valid() && r.Name == key.Name && (key.Kind == "Namespace" || r.Namespace == key.Namespace) &&
		r.Kind == (groupVersionKind{Group: group, Version: "v1", Kind: key.Kind}) &&
		r.Resource == (groupVersionResource{Group: group, Version: "v1", Resource: resource})
}

type nativeReview struct {
	APIVersion string               `json:"apiVersion"`
	Kind       string               `json:"kind"`
	Request    *nativeCreateRequest `json:"request"`
}

func decodeNativeReview(raw []byte) (nativeReview, bool) {
	var result nativeReview
	fields, err := nativecreate.DecodeObject(raw)
	if err != nil || !onlyNativeReviewFields(fields, "apiVersion", "kind", "request") {
		return result, false
	}
	request, _ := fields["request"].(map[string]any)
	if !onlyNativeReviewFields(request, "uid", "name", "kind", "resource", "subResource", "operation", "namespace",
		"requestKind", "requestResource", "requestSubResource", "userInfo", "dryRun", "object", "oldObject", "options") {
		return result, false
	}
	if !nativeReviewSubfields(request["kind"], "group", "version", "kind") ||
		!nativeReviewSubfields(request["resource"], "group", "version", "resource") ||
		!nativeReviewSubfields(request["requestKind"], "group", "version", "kind") ||
		!nativeReviewSubfields(request["requestResource"], "group", "version", "resource") ||
		!nativeReviewSubfields(request["userInfo"], "username", "uid", "groups", "extra") ||
		!nativeReviewSubfields(request["options"], "apiVersion", "kind", "dryRun", "fieldManager", "fieldValidation") ||
		json.Unmarshal(raw, &result) != nil || result.APIVersion != reviewVersion || result.Kind != "AdmissionReview" || result.Request == nil ||
		!jwsv1.ValidJTI(result.Request.UID) {
		return nativeReview{}, false
	}
	return result, true
}

func nativeReviewSubfields(value any, names ...string) bool {
	if value == nil {
		return true
	}
	fields, _ := value.(map[string]any)
	return onlyNativeReviewFields(fields, names...)
}

func onlyNativeReviewFields(fields map[string]any, names ...string) bool {
	if fields == nil {
		return false
	}
	for name := range fields {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}
