// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"
)

const (
	shamirAdmissionName = "iori-openbao-shamir-create"
	shamirAdmissionAPI  = "admissionregistration.k8s.io/v1"
	shamirPolicyPath    = "/apis/" + shamirAdmissionAPI + "/validatingadmissionpolicies/" + shamirAdmissionName
	shamirBindingPath   = "/apis/" + shamirAdmissionAPI + "/validatingadmissionpolicybindings/" + shamirAdmissionName
	// SHA-256 of each exact spec in Go's encoding/json form, including the
	// Kubernetes match-selector defaults declared explicitly in the chart.
	shamirPolicyDigest  = "ff3aad75df1639165ab04f12b2c0b4f9f111f77073780f2cae2500f2c295aa11"
	shamirBindingDigest = "fa10351bd7688dd3893bbc75515a7a5aaf64fca32c4ae4f39619dae0d6b8e027"
	shamirAdmissionDeny = "ValidatingAdmissionPolicy '" + shamirAdmissionName + "' with binding '" +
		shamirAdmissionName + "' denied request: OpenBao may create only an empty writable Shamir Secret with its runtime owner and format."
)

type shamirAdmissionObject struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Spec       map[string]any `json:"spec"`
	Metadata   struct {
		configMetadata
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		TypeChecking       *struct {
			ExpressionWarnings []json.RawMessage `json:"expressionWarnings"`
		} `json:"typeChecking"`
	} `json:"status"`
}

type shamirAdmissionRevision struct {
	uid             string
	resourceVersion string
}

func (api *kubernetesAPI) shamirAdmissionObject(ctx context.Context, path, kind, specDigest string) (shamirAdmissionRevision, error) {
	var current shamirAdmissionObject
	if err := api.get(ctx, path, &current); err != nil {
		return shamirAdmissionRevision{}, err
	}
	m := current.Metadata
	rawSpec, err := json.Marshal(current.Spec)
	if err != nil || digest(rawSpec) != specDigest ||
		current.APIVersion != shamirAdmissionAPI || current.Kind != kind ||
		m.Name != shamirAdmissionName || m.Namespace != "" || m.UID == "" || m.ResourceVersion == "" ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != "openbao" ||
		m.Annotations["meta.helm.sh/release-namespace"] != openBaoNamespace {
		return shamirAdmissionRevision{}, errors.New("unexpected OpenBao Shamir admission object or specification")
	}
	if path == shamirPolicyPath &&
		(m.Generation < 1 || current.Status.ObservedGeneration != m.Generation || current.Status.TypeChecking == nil ||
			len(current.Status.TypeChecking.ExpressionWarnings) != 0) {
		return shamirAdmissionRevision{}, errors.New("current OpenBao Shamir policy has not completed type checking without warnings")
	}
	return shamirAdmissionRevision{uid: m.UID, resourceVersion: m.ResourceVersion}, nil
}

func (api *kubernetesAPI) checkShamirAdmission(ctx context.Context, probe []byte) error {
	policy, err := api.shamirAdmissionObject(ctx, shamirPolicyPath, "ValidatingAdmissionPolicy", shamirPolicyDigest)
	if err != nil {
		return err
	}
	binding, err := api.shamirAdmissionObject(ctx, shamirBindingPath, "ValidatingAdmissionPolicyBinding", shamirBindingDigest)
	if err != nil {
		return err
	}
	if err := api.probeShamirAdmission(ctx, probe); err != nil {
		return err
	}
	policyAfter, err := api.shamirAdmissionObject(ctx, shamirPolicyPath, "ValidatingAdmissionPolicy", shamirPolicyDigest)
	if err != nil || policyAfter != policy {
		return errors.New("OpenBao Shamir policy changed during admission verification")
	}
	bindingAfter, err := api.shamirAdmissionObject(ctx, shamirBindingPath, "ValidatingAdmissionPolicyBinding", shamirBindingDigest)
	if err != nil || bindingAfter != binding {
		return errors.New("OpenBao Shamir binding changed during admission verification")
	}
	return nil
}

func (api *kubernetesAPI) waitShamirAdmission(ctx context.Context, probe []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		err := api.checkShamirAdmission(ctx, probe)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("OpenBao Shamir admission did not become active"), err, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (api *kubernetesAPI) probeShamirAdmission(ctx context.Context, probe []byte) error {
	endpoint := api.origin
	endpoint.Path = shamirPath
	endpoint.RawQuery = url.Values{"dryRun": {"All"}, "fieldManager": {shamirFieldManager}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint.String(), bytes.NewReader(probe))
	if err != nil {
		return errors.New("cannot construct the OpenBao Shamir admission check")
	}
	req.Header.Set("Authorization", "Bearer "+api.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/apply-patch+yaml")
	res, err := api.client.Do(req)
	if err != nil {
		return errors.New("cannot reach the Kubernetes API for OpenBao Shamir admission")
	}
	defer res.Body.Close()
	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || res.StatusCode != http.StatusForbidden ||
		res.Request.URL.String() != endpoint.String() {
		return errors.New("OpenBao Shamir policy did not deny the dry run")
	}

	var result struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
		Status     string `json:"status"`
		Reason     string `json:"reason"`
		Code       int    `json:"code"`
		Details    struct {
			Group  string `json:"group"`
			Kind   string `json:"kind"`
			Name   string `json:"name"`
			Causes []struct {
				Message string `json:"message"`
			} `json:"causes"`
		} `json:"details"`
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJSON+1))
	defer clear(raw)
	if err != nil || len(raw) > maxJSON || json.Unmarshal(raw, &result) != nil ||
		result.Kind != "Status" || result.APIVersion != "v1" || result.Status != "Failure" ||
		result.Reason != "Forbidden" || result.Code != http.StatusForbidden ||
		result.Details.Group != "" || result.Details.Kind != "secrets" || result.Details.Name != shamirName ||
		len(result.Details.Causes) != 1 || result.Details.Causes[0].Message != shamirAdmissionDeny {
		return errors.New("dry-run denial did not come from the expected OpenBao Shamir policy and binding")
	}
	return ctx.Err()
}
