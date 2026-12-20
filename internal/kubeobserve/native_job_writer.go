// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	nativeJobWriterBinding = "iori-native-job-writer"
	nativeJobWriterAPI     = "rbac.authorization.k8s.io/v1"
)

type nativeJobRoleRef struct {
	APIGroup string `json:"apiGroup"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

type nativeJobWriterSubject struct {
	APIGroup  string `json:"apiGroup,omitempty"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// EnsureNativeJobWriter creates the one account-local binding for the
// installed controller. The RBAC admission policy enforces the same shape on
// requests reaching the API. Losing the write reply requires an exact readback.
func (r *ProfileIdentityReader) EnsureNativeJobWriter(ctx context.Context, q ProfileIdentityQuery,
	authorize func(context.Context) error,
) error {
	if r == nil || ctx == nil || r.http == nil || q.ClusterID != "iori-kind" || !r.validIdentityQuery(q) ||
		!ids.IsValid(q.AccountID, "acc") || !jwsv1.ValidJTI(string(q.NamespaceUID)) || !jwsv1.ValidJTI(string(q.ServiceAccountUID)) ||
		!jwsv1.ValidApplicationID(q.ApplicationID) || authorize == nil {
		return ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	if err := r.checkProfileIdentity(ctx, credential, q); err != nil {
		return err
	}
	endpoint := r.origin
	endpoint.Path = "/apis/" + nativeJobWriterAPI + "/namespaces/" + q.AccountID + "/rolebindings/" + nativeJobWriterBinding
	raw, status, err := readKubernetesJSONResponse(ctx, r.http, endpoint, credential, maxPageBytes, true)
	if err != nil {
		return err
	}
	role := nativeJobRoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: nativeJobWriterBinding}
	subject := nativeJobWriterSubject{Kind: "ServiceAccount", Name: "iori-controller", Namespace: "prt-iori"}
	if status == http.StatusNotFound {
		if err := authorize(ctx); err != nil {
			return err
		}
		body, err := json.Marshal(map[string]any{"apiVersion": nativeJobWriterAPI, "kind": "RoleBinding", "roleRef": role,
			"metadata": map[string]any{"name": nativeJobWriterBinding, "namespace": q.AccountID,
				"annotations": map[string]string{JobNamespaceUIDAnnotation: string(q.NamespaceUID)}},
			"subjects": []nativeJobWriterSubject{subject}})
		if err != nil {
			return ErrInvalidConfig
		}
		// Named apply also authorizes CREATE on this same name when the binding is absent.
		target := endpoint
		target.RawQuery = "fieldManager=iori-native-job-writer&fieldValidation=Strict"
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, target.String(), bytes.NewReader(body))
		if err != nil {
			return ErrInvalidConfig
		}
		req.GetBody = nil
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Content-Type", "application/apply-patch+yaml")
		req.Header.Set("Accept", "application/json")
		response, err := r.http.Do(req)
		if err == nil {
			response.Body.Close()
			if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusConflict && response.StatusCode < 500 {
				return ErrUnavailable
			}
		}
		raw, _, err = readKubernetesJSONResponse(ctx, r.http, endpoint, credential, maxPageBytes, false)
		if err != nil {
			return err
		}
	}
	if !nativeJobWriterMatches(raw, q, role, subject) {
		return ErrProfileIdentityMismatch
	}
	if err := r.checkProfileIdentity(ctx, credential, q); err != nil {
		return err
	}
	return authorize(ctx)
}

func nativeJobWriterMatches(raw []byte, q ProfileIdentityQuery, role nativeJobRoleRef, subject nativeJobWriterSubject) bool {
	var version, kind, name, namespace, generateName string
	var uid UID
	var rv ResourceVersion
	var deleted *time.Time
	var metadata json.RawMessage
	var annotations, labels map[string]string
	var owners []json.RawMessage
	var finalizers []string
	var actualRole nativeJobRoleRef
	var subjects []nativeJobWriterSubject
	return readObject(raw, map[string]any{"apiVersion": &version, "kind": &kind, "metadata": &metadata,
		"roleRef": &actualRole, "subjects": &subjects}) == nil && version == nativeJobWriterAPI && kind == "RoleBinding" &&
		actualRole == role && len(subjects) == 1 && subjects[0] == subject &&
		readObject(metadata, map[string]any{"name": &name, "namespace": &namespace, "uid": &uid, "resourceVersion": &rv,
			"annotations": &annotations, "labels": &labels, "generateName": &generateName, "deletionTimestamp": &deleted,
			"ownerReferences": &owners, "finalizers": &finalizers}) == nil && name == nativeJobWriterBinding && namespace == q.AccountID &&
		jwsv1.ValidJTI(string(uid)) && validVersion(rv) && generateName == "" && deleted == nil && len(labels) == 0 && len(owners) == 0 && len(finalizers) == 0 &&
		len(annotations) == 1 && annotations[JobNamespaceUIDAnnotation] == string(q.NamespaceUID)
}
