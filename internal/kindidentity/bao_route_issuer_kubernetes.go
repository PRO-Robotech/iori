// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const managedHTTPSIssuerAttempt = "iori.pro-robotech.io/route-issuer-attempt"

type routeIssuerObject struct {
	apiVersion, kind, namespace, name, collection string
	metadata, fields                              map[string]any
}

func routeIssuerObjects(p kubeobserve.ManagedHTTPSIssuerPlan, ca []byte) []routeIssuerObject {
	metadata := map[string]any{
		"namespace": p.Namespace,
		"ownerReferences": []any{map[string]any{
			"apiVersion": "apps/v1", "kind": "Deployment", "name": p.Deployment.Name, "uid": p.Deployment.UID,
		}},
	}
	core := "/api/v1/namespaces/" + p.Namespace
	const rbac = "rbac.authorization.k8s.io"
	rbacCollection := "/apis/" + rbac + "/v1/namespaces/" + p.Namespace
	return []routeIssuerObject{
		{"v1", "ServiceAccount", p.Namespace, p.ServiceAccount, core + "/serviceaccounts", metadata,
			map[string]any{"automountServiceAccountToken": false}},
		{rbac + "/v1", "Role", p.Namespace, p.ServiceAccount, rbacCollection + "/roles", metadata,
			map[string]any{"rules": []any{map[string]any{
				"apiGroups": []any{""}, "resources": []any{"serviceaccounts/token"}, "resourceNames": []any{p.ServiceAccount}, "verbs": []any{"create"},
			}}}},
		{rbac + "/v1", "RoleBinding", p.Namespace, p.ServiceAccount, rbacCollection + "/rolebindings", metadata,
			map[string]any{
				"roleRef": map[string]any{"apiGroup": rbac, "kind": "Role", "name": p.ServiceAccount},
				"subjects": []any{map[string]any{
					"kind": "ServiceAccount", "namespace": p.CertificateRequester.Namespace, "name": p.CertificateRequester.Name,
				}},
			}},
		{"cert-manager.io/v1", "Issuer", p.Namespace, p.Name, "/apis/cert-manager.io/v1/namespaces/" + p.Namespace + "/issuers", metadata,
			map[string]any{"spec": map[string]any{"vault": map[string]any{
				"server": p.VaultOrigin, "namespace": kubeobserve.ManagedHTTPSVaultNamespace, "path": p.SignPath, "caBundle": ca,
				"auth": map[string]any{"kubernetes": map[string]any{
					"mountPath": kubeobserve.ManagedHTTPSVaultAuthMount, "role": p.Name,
					"serviceAccountRef": map[string]any{"name": p.ServiceAccount},
				}},
			}}}},
	}
}

func (o routeIssuerObject) document(attempt, namespaceUID string) map[string]any {
	metadata := maps.Clone(o.metadata)
	metadata["name"] = o.name
	metadata["annotations"] = map[string]any{
		managedHTTPSIssuerAttempt: attempt, "iori.pro-robotech.io/route-namespace-uid": namespaceUID,
	}
	object := maps.Clone(o.fields)
	object["apiVersion"], object["kind"], object["metadata"] = o.apiVersion, o.kind, metadata
	return object
}

func (o routeIssuerObject) path() string { return o.collection + "/" + o.name }

func routeIssuerUID(data map[string]any) (string, bool) {
	meta, ok := data["metadata"].(map[string]any)
	uid, _ := meta["uid"].(string)
	revision, _ := meta["resourceVersion"].(string)
	return uid, ok && entityID.MatchString(uid) && uid != "00000000-0000-0000-0000-000000000000" && revision != "" && meta["deletionTimestamp"] == nil
}

func (o routeIssuerObject) verify(raw json.RawMessage, claim routeIssuerClaim, namespaceUID string) (string, error) {
	actual, err := nativecreate.DecodeObject(raw)
	uid, live := routeIssuerUID(actual)
	if err != nil || !live || claim.Attempt == "" || (claim.UID != "" && claim.UID != uid) {
		return "", fmt.Errorf("managed HTTPS %s lifetime differs from the owner receipt", o.kind)
	}
	meta, _ := actual["metadata"].(map[string]any)
	for _, field := range []string{"uid", "resourceVersion", "creationTimestamp", "deletionTimestamp", "generation", "managedFields"} {
		delete(meta, field)
	}
	switch o.kind {
	case "Issuer":
		delete(actual, "status")
	case "ServiceAccount":
		for _, field := range []string{"imagePullSecrets", "secrets"} {
			if entries, ok := actual[field].([]any); ok && len(entries) == 0 {
				delete(actual, field)
			}
		}
	}
	want, err := json.Marshal(o.document(claim.Attempt, namespaceUID))
	got, gotErr := json.Marshal(actual)
	if err != nil || gotErr != nil || !bytes.Equal(want, got) {
		return "", fmt.Errorf("managed HTTPS %s differs from the authorized issuer plan", o.kind)
	}
	return uid, nil
}

func (api kubernetesAPI) verifyRouteIssuerParents(ctx context.Context, p kubeobserve.ManagedHTTPSIssuerPlan) error {
	for _, parent := range []struct{ path, version, kind, namespace, name, uid string }{
		{"/api/v1/namespaces/" + p.Namespace, "v1", "Namespace", "", p.Namespace, p.Deployment.NamespaceUID},
		{"/apis/apps/v1/namespaces/" + p.Namespace + "/deployments/" + p.Deployment.Name,
			"apps/v1", "Deployment", p.Namespace, p.Deployment.Name, p.Deployment.UID},
		{"/api/v1/namespaces/" + p.CertificateRequester.Namespace + "/serviceaccounts/" + p.CertificateRequester.Name,
			"v1", "ServiceAccount", p.CertificateRequester.Namespace, p.CertificateRequester.Name, p.CertificateRequester.UID},
	} {
		var raw json.RawMessage
		if err := api.get(ctx, parent.path, &raw); err != nil {
			return err
		}
		document, err := nativecreate.DecodeObject(raw)
		uid, live := routeIssuerUID(document)
		meta, _ := document["metadata"].(map[string]any)
		namespace, _ := meta["namespace"].(string)
		if err != nil || !live || uid != parent.uid || document["apiVersion"] != parent.version || document["kind"] != parent.kind ||
			meta["name"] != parent.name || namespace != parent.namespace {
			return fmt.Errorf("managed HTTPS owner lost the authorized Kubernetes %s lifetime", parent.kind)
		}
		if parent.kind == "Namespace" {
			status, _ := document["status"].(map[string]any)
			if status["phase"] != "Active" {
				return errors.New("managed HTTPS owner requires the active workload Namespace")
			}
		}
	}
	return ctx.Err()
}

func (s *routeIssuerState) ensure(ctx context.Context, kube kubernetesAPI, object routeIssuerObject, check routeIssuerCheck) error {
	claim := s.receipt.Claims[object.kind]
	var raw json.RawMessage
	err := kube.get(ctx, object.path(), &raw)
	if !errors.Is(err, errKubernetesNotFound) || claim.UID != "" {
		return s.confirm(object, claim, raw, err)
	}
	if err := check(ctx); err != nil {
		return err
	}
	claim, err = s.reserve(object.kind)
	if err != nil {
		return err
	}
	body, err := json.Marshal(object.document(claim.Attempt, s.namespaceUID))
	if err != nil {
		return errors.New("encode managed HTTPS Kubernetes issuer object")
	}
	if err := check(ctx); err != nil {
		return err
	}
	var created json.RawMessage
	writeErr := kube.request(ctx, http.MethodPost, object.collection, body, &created)
	if writeErr == nil {
		if err := s.confirm(object, claim, created, nil); err != nil {
			return err
		}
		claim = s.receipt.Claims[object.kind]
	}
	raw = nil
	readErr := kube.get(ctx, object.path(), &raw)
	if readErr != nil {
		return errors.Join(writeErr, readErr)
	}
	return s.confirm(object, claim, raw, nil)
}

func (s *routeIssuerState) confirm(object routeIssuerObject, claim routeIssuerClaim, raw json.RawMessage, readErr error) error {
	if readErr != nil {
		return readErr
	}
	uid, err := object.verify(raw, claim, s.namespaceUID)
	if err != nil {
		return err
	}
	for kind, other := range s.receipt.Claims {
		if kind != object.kind && other.UID == uid {
			return errors.New("managed HTTPS issuer objects share a Kubernetes UID")
		}
	}
	if uid == s.receipt.Claims[object.kind].UID {
		return nil
	}
	claim.UID = uid
	s.receipt.Claims[object.kind] = claim
	return s.save()
}

func (s *routeIssuerState) verify(ctx context.Context, kube kubernetesAPI, object routeIssuerObject) error {
	var raw json.RawMessage
	if err := kube.get(ctx, object.path(), &raw); err != nil {
		return err
	}
	_, err := object.verify(raw, s.receipt.Claims[object.kind], s.namespaceUID)
	return err
}
