// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"io"
	"mime"
	"net/http"
	"strings"
)

type cnpgReadClient struct {
	origin string
	client *http.Client
}

func (c cnpgReadClient) confirmsIdentity(ctx context.Context, token string, reader WriterIdentity) bool {
	const path = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	const body = `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`
	review := c.object(ctx, token, http.MethodPost, path, strings.NewReader(body), http.StatusCreated)
	status, _ := review["status"].(map[string]any)
	identity, _ := status["userInfo"].(map[string]any)
	return review["apiVersion"] == "authentication.k8s.io/v1" && review["kind"] == "SelfSubjectReview" &&
		identity["username"] == reader.Username && identity["uid"] == reader.UID
}

func (c cnpgReadClient) confirmsNamespace(ctx context.Context, token string, ns NamespaceTarget) bool {
	object := c.object(ctx, token, http.MethodGet, "/api/v1/namespaces/"+ns.Namespace, nil, http.StatusOK)
	item := CNPGMaterialItem{Name: ns.Namespace, UID: ns.NamespaceUID}
	_, ok := decodeCNPGMaterialObject(object, "v1", "Namespace", "", item)
	status, _ := object["status"].(map[string]any)
	return ok && status["phase"] == "Active" && ctx.Err() == nil
}

func (c cnpgReadClient) object(ctx context.Context, token, method, path string, body io.Reader, wantStatus int) map[string]any {
	raw := c.exchange(ctx, token, method, path, body, wantStatus)
	defer clear(raw)
	return jsonObject(raw)
}

// GET without resourceVersion asks kube-apiserver for its most recent state.
func (c cnpgReadClient) exchange(ctx context.Context, token, method, path string, body io.Reader, wantStatus int) []byte {
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, body)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	response, err := c.client.Do(req)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if response.StatusCode != wantStatus || err != nil || media != "application/json" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	if err != nil || len(raw) > maxReviewSize || ctx.Err() != nil {
		clear(raw)
		return nil
	}
	return raw
}
