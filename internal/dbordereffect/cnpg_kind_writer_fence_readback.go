// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgKindFencePolicyPath  = "/apis/" + cnpgVWCVersion + "/validatingadmissionpolicies"
	cnpgKindFenceBindingPath = "/apis/" + cnpgVWCVersion + "/validatingadmissionpolicybindings"
	cnpgKindFenceCanaryPath  = "/api/v1/namespaces/prt-cnpg/configmaps"
	cnpgKindFenceProbeKey    = "iori.pro-robotech.io/writer-fence-probe"
	cnpgKindFenceProbeValue  = "CNPG writer fence canary "
	cnpgKindFenceMaxMetrics  = 32 << 20
)

type cnpgKindFenceSnapshot struct {
	protection                                cnpgKindFenceProtection
	serviceUID                                string
	writerUID, qualifierUID, ioriNamespaceUID string
	writerRoleUID, writerBindingUID           string
	crdUIDs                                   [3]string
	revision                                  CNPGWriterGuardRevision
}

func (r cnpgKindFenceReader) confirmActiveSnapshot(ctx context.Context, processStart time.Time, snapshot cnpgKindFenceSnapshot) error {
	protection, err := r.protection(ctx)
	if err != nil || protection != snapshot.protection {
		return fmt.Errorf("CNPG writer fence protection changed during interval confirmation: %w", dborderowner.ErrDenied)
	}
	raw, _, err := r.object(ctx, cnpgWriterGuardVWCPath, cnpgVWCVersion, "ValidatingWebhookConfiguration", "", cnpgKindWriterFenceVWC)
	revision, revisionErr := CNPGWriterGuardVWCRevision(raw)
	if err != nil || revisionErr != nil || revision != snapshot.revision {
		return fmt.Errorf("CNPG writer fence webhook changed during interval confirmation: %w", dborderowner.ErrDenied)
	}
	return r.confirmProcess(ctx, processStart)
}

type cnpgKindFenceMetadata struct {
	uid, revision string
	generation    json.Number
}

type cnpgKindFenceProtection struct {
	policy, binding, canary cnpgKindFenceMetadata
}

type cnpgKindFenceReader struct {
	origin string
	client *http.Client
	token  string
}

func (r cnpgKindFenceReader) protection(ctx context.Context) (cnpgKindFenceProtection, error) {
	var empty cnpgKindFenceProtection
	policyRaw, policy, err := r.object(ctx, cnpgKindFencePolicyPath, cnpgVWCVersion, "ValidatingAdmissionPolicy", "", CNPGKindWriterFencePolicy)
	if err != nil {
		return empty, err
	}
	body := jsonObject(policyRaw)
	spec, err := encodeCNPGQualification(body["spec"], maxReviewSize)
	status, _ := body["status"].(map[string]any)
	typeCheck, _ := status["typeChecking"].(map[string]any)
	warnings, _ := typeCheck["expressionWarnings"].([]any)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(spec)) != cnpgKindWriterFencePolicyHash || !cnpgKindFenceHelmOwned(body) ||
		policy.generation == "" || policy.generation == "0" || status["observedGeneration"] != policy.generation ||
		!fields(typeCheck, "expressionWarnings") || len(warnings) != 0 {
		return empty, fmt.Errorf("CNPG writer fence has no exact checked policy: %w", dborderowner.ErrDenied)
	}
	bindingRaw, binding, err := r.object(ctx, cnpgKindFenceBindingPath, cnpgVWCVersion, "ValidatingAdmissionPolicyBinding", "", CNPGKindWriterFencePolicy)
	if err != nil {
		return empty, err
	}
	body = jsonObject(bindingRaw)
	bindingSpec, _ := body["spec"].(map[string]any)
	actions, _ := bindingSpec["validationActions"].([]any)
	if !cnpgKindFenceHelmOwned(body) || !fields(bindingSpec, "policyName", "validationActions") ||
		bindingSpec["policyName"] != CNPGKindWriterFencePolicy || len(actions) != 2 ||
		!slices.Contains(actions, any("Audit")) || !slices.Contains(actions, any("Deny")) {
		return empty, fmt.Errorf("CNPG writer fence binding scope or actions: %w", dborderowner.ErrDenied)
	}
	canaryRaw, canary, err := r.object(ctx, cnpgKindFenceCanaryPath, "v1", "ConfigMap", cnpgInfrastructureNamespace, cnpgKindWriterFenceCanary)
	if err != nil {
		return empty, err
	}
	body = jsonObject(canaryRaw)
	meta, _ := body["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	data, _ := body["data"].(map[string]any)
	if !cnpgKindFenceHelmOwned(body) || body["immutable"] != true || !fields(data, "purpose") || data["purpose"] != "writer-fence-canary" ||
		annotations[cnpgKindFenceProbeKey] != nil || body["binaryData"] != nil {
		return empty, fmt.Errorf("CNPG writer fence canary contents: %w", dborderowner.ErrDenied)
	}
	return cnpgKindFenceProtection{policy: policy, binding: binding, canary: canary}, nil
}

func cnpgKindFenceHelmOwned(body map[string]any) bool {
	meta, _ := body["metadata"].(map[string]any)
	labels, _ := meta["labels"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	return labels["app.kubernetes.io/managed-by"] == "Helm" && annotations["meta.helm.sh/release-name"] == "iori" &&
		annotations["meta.helm.sh/release-namespace"] == "prt-iori" && meta["ownerReferences"] == nil && meta["finalizers"] == nil
}

func (r cnpgKindFenceReader) confirmCanary(ctx context.Context, observed cnpgKindFenceMetadata) error {
	nonce, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	patch, err := json.Marshal([]map[string]string{
		{"op": "test", "path": "/metadata/uid", "value": observed.uid},
		{"op": "test", "path": "/metadata/resourceVersion", "value": observed.revision},
		{"op": "add", "path": "/metadata/annotations/iori.pro-robotech.io~1writer-fence-probe", "value": nonce.String()},
	})
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	params := url.Values{"dryRun": {"All"}, "fieldValidation": {"Strict"}}
	raw, code, err := r.exchange(ctx, http.MethodPatch, cnpgKindFenceCanaryPath+"/"+cnpgKindWriterFenceCanary+"?"+params.Encode(), patch)
	if err != nil || code != http.StatusForbidden || !cnpgKindFenceCanaryDenial(raw, nonce.String()) {
		return fmt.Errorf("CNPG writer fence canary did not confirm the active policy: %w", dborderowner.ErrDenied)
	}
	return nil
}

func cnpgKindFenceCanaryDenial(raw []byte, nonce string) bool {
	status := jsonObject(raw)
	details, _ := status["details"].(map[string]any)
	causes, _ := details["causes"].([]any)
	if status["kind"] != "Status" || status["apiVersion"] != "v1" || status["status"] != "Failure" ||
		status["reason"] != "Forbidden" || status["code"] != json.Number("403") || !emptyString(details["group"]) ||
		details["kind"] != "configmaps" || details["name"] != cnpgKindWriterFenceCanary || len(causes) != 1 {
		return false
	}
	cause, _ := causes[0].(map[string]any)
	want := fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s%s",
		CNPGKindWriterFencePolicy, CNPGKindWriterFencePolicy, cnpgKindFenceProbeValue, nonce)
	return cause["message"] == want
}

func (r cnpgKindFenceReader) object(ctx context.Context, path, version, kind, namespace, name string) ([]byte, cnpgKindFenceMetadata, error) {
	var result cnpgKindFenceMetadata
	raw, code, err := r.exchange(ctx, http.MethodGet, path+"/"+name, nil)
	if err != nil || code != http.StatusOK {
		return nil, result, fmt.Errorf("CNPG writer fence %s read: %w", kind, dborderowner.ErrUnavailable)
	}
	object := jsonObject(raw)
	meta, _ := object["metadata"].(map[string]any)
	result.uid, _ = meta["uid"].(string)
	result.revision, _ = meta["resourceVersion"].(string)
	result.generation, _ = meta["generation"].(json.Number)
	if object["apiVersion"] != version || object["kind"] != kind || meta["name"] != name ||
		(namespace == "" && !emptyString(meta["namespace"]) || namespace != "" && meta["namespace"] != namespace) ||
		!jwsv1.ValidJTI(result.uid) || !jwsv1.ValidID(result.revision) || meta["deletionTimestamp"] != nil ||
		meta["deletionGracePeriodSeconds"] != nil {
		return nil, cnpgKindFenceMetadata{}, fmt.Errorf("CNPG writer fence %s identity: %w", kind, dborderowner.ErrDenied)
	}
	return raw, result, nil
}

func (r cnpgKindFenceReader) exchange(ctx context.Context, method, path string, patch []byte) ([]byte, int, error) {
	response, err := r.request(ctx, method, path, "application/json", patch)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) ||
		response.ContentLength > maxReviewSize {
		return nil, 0, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	if err != nil || len(raw) > maxReviewSize || ctx.Err() != nil {
		return nil, 0, dborderowner.ErrUnavailable
	}
	return raw, response.StatusCode, nil
}

func (r cnpgKindFenceReader) request(ctx context.Context, method, path, accept string, patch []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, r.origin+path, bytes.NewReader(patch))
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Authorization", "Bearer "+r.token)
	request.Header.Set("Cache-Control", "no-store")
	if method == http.MethodPatch {
		request.GetBody = nil
		request.Header.Set("Content-Type", "application/json-patch+json")
	}
	response, err := r.client.Do(request)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 {
		response.Body.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return response, nil
}

func (r cnpgKindFenceReader) confirmProcess(ctx context.Context, expected time.Time) error {
	response, err := r.request(ctx, http.MethodGet, "/metrics", "text/plain; version=0.0.4", nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "text/plain" || response.StatusCode != http.StatusOK || response.ContentLength > cnpgKindFenceMaxMetrics {
		return dborderowner.ErrUnavailable
	}
	limit := &io.LimitedReader{R: response.Body, N: cnpgKindFenceMaxMetrics + 1}
	scanner := bufio.NewScanner(limit)
	const metric = "process_start_time_seconds"
	var start time.Time
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, metric) {
			continue
		}
		fields := strings.Fields(line)
		if !start.IsZero() || len(fields) != 2 || fields[0] != metric {
			return dborderowner.ErrDenied
		}
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || !(value > 0 && value < float64(time.Now().Unix()+1)) {
			return dborderowner.ErrDenied
		}
		sec, fraction := math.Modf(value)
		start = time.Unix(int64(sec), int64(math.Round(fraction*1e9))).UTC()
	}
	if scanner.Err() != nil || limit.N <= 0 || ctx.Err() != nil || start.IsZero() || !start.Equal(expected) {
		return fmt.Errorf("CNPG writer fence Kubernetes process epoch: %w", dborderowner.ErrDenied)
	}
	return nil
}
