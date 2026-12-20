// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// CNPGProviderProbe confirms the installed class profile and the actual
// writer's create privileges. Kubernetes self-reviews evaluate the live
// identity and authorization without storing objects or invoking CREATE on
// any CNPG resource. The writer guard separately confirms admission coverage.
type CNPGProviderProbe struct {
	writer      CNPGCreateClientConfig
	guard       *CNPGWriterGuard
	profile     CNPGOrderPlanProfile
	readProfile func(context.Context) (CNPGOrderPlanProfile, error)
	client      *http.Client
}

func NewCNPGProviderProbe(writer CNPGCreateClientConfig, guard *CNPGWriterGuard, webhookName string,
	profile CNPGOrderPlanProfile, readProfile func(context.Context) (CNPGOrderPlanProfile, error),
) (*CNPGProviderProbe, error) {
	if _, err := CNPGOrderPlanProfileDigest(profile); err != nil || profile.Namespace != writer.Namespace ||
		profile.Writer != writer.Writer || !guard.CoversWriter(writer, webhookName) || writer.Timeout <= 0 ||
		writer.Timeout > 30*time.Second || writer.Credentials == nil || writer.VerifyNamespace == nil || readProfile == nil {
		return nil, dborderowner.ErrInvalid
	}
	client, err := cnpgWriterGuardClient(guard.APIServer(), writer.CAFile, writer.RootCAs)
	if err != nil {
		return nil, err
	}
	return &CNPGProviderProbe{writer: writer, guard: guard, profile: profile, readProfile: readProfile, client: client}, nil
}

func (p *CNPGProviderProbe) Confirm(ctx context.Context) (time.Time, error) {
	if p == nil || p.client == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, p.writer.Timeout)
	defer cancel()
	writer := p.writer
	until, err := p.guard.Confirm(ctx, writer.Namespace, writer.Writer)
	if err != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, guardDeadline := context.WithDeadline(ctx, until)
	defer guardDeadline()
	profile, err := p.readProfile(ctx)
	if err != nil || profile != p.profile || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	token, err := writer.Credentials(ctx, writer.Namespace, writer.Writer)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) ||
		!p.confirmWriter(ctx, token) || !p.confirmResources(ctx, token) ||
		writer.VerifyNamespace(ctx, writer.Namespace) != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

func (p *CNPGProviderProbe) confirmWriter(ctx context.Context, token string) bool {
	const version, kind = "authentication.k8s.io/v1", "SelfSubjectReview"
	const path = "/apis/" + version + "/selfsubjectreviews"
	const body = `{"apiVersion":"` + version + `","kind":"` + kind + `"}`
	response := p.exchange(ctx, token, http.MethodPost, path, []byte(body), http.StatusCreated)
	status, _ := response["status"].(map[string]any)
	identity, _ := status["userInfo"].(map[string]any)
	return response["apiVersion"] == version && response["kind"] == kind &&
		identity["username"] == p.writer.Writer.Username && identity["uid"] == p.writer.Writer.UID
}

func (p *CNPGProviderProbe) confirmResources(ctx context.Context, token string) bool {
	const version = cnpgGroup + "/" + cnpgVersion
	response := p.exchange(ctx, token, http.MethodGet, "/apis/"+version, nil, http.StatusOK)
	resources, _ := response["resources"].([]any)
	if response["apiVersion"] != "v1" || response["kind"] != "APIResourceList" || response["groupVersion"] != version {
		return false
	}
	for _, kind := range [...]string{"Cluster", "Database", "DatabaseRole"} {
		resource := cnpgResource(kind)
		found := false
		for _, entry := range resources {
			item, _ := entry.(map[string]any)
			if item["name"] != resource {
				continue
			}
			verbs, _ := item["verbs"].([]any)
			if found || item["kind"] != kind || item["namespaced"] != true || !containsCNPGCreateVerb(verbs) {
				return false
			}
			found = true
		}
		if !found || !p.allowedCreate(ctx, token, resource) {
			return false
		}
	}
	return true
}

func containsCNPGCreateVerb(verbs []any) bool {
	for _, verb := range verbs {
		if verb == "create" {
			return true
		}
	}
	return false
}

func (p *CNPGProviderProbe) allowedCreate(ctx context.Context, token, resource string) bool {
	const version, kind = "authorization.k8s.io/v1", "SelfSubjectAccessReview"
	const path = "/apis/" + version + "/selfsubjectaccessreviews"
	attrs := map[string]string{"group": cnpgGroup, "version": cnpgVersion, "namespace": p.writer.Namespace.Namespace,
		"resource": resource, "verb": "create"}
	body, err := json.Marshal(map[string]any{"apiVersion": version, "kind": kind, "spec": map[string]any{"resourceAttributes": attrs}})
	if err != nil {
		return false
	}
	response := p.exchange(ctx, token, http.MethodPost, path, body, http.StatusCreated)
	status, _ := response["status"].(map[string]any)
	spec, _ := response["spec"].(map[string]any)
	got, _ := spec["resourceAttributes"].(map[string]any)
	for name, value := range attrs {
		if got[name] != value {
			return false
		}
	}
	return response["apiVersion"] == version && response["kind"] == kind && status["allowed"] == true &&
		(status["denied"] == nil || status["denied"] == false) && emptyString(status["evaluationError"]) &&
		emptyString(got["name"]) && emptyString(got["subresource"]) && got["fieldSelector"] == nil && got["labelSelector"] == nil
}

func (p *CNPGProviderProbe) exchange(ctx context.Context, token, method, path string, body []byte, want int) map[string]any {
	request, err := http.NewRequestWithContext(ctx, method, p.writer.Origin+path, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := p.client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != want || err != nil || media != "application/json" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	if err != nil || ctx.Err() != nil {
		return nil
	}
	return jsonObject(raw)
}
