// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	issuerPath        = "/iam/v1/workload-vault-grants"
	maxDeliveryTime   = 20 * time.Second
	maxIssuerResponse = maxBindings * (11 << 10)
	maxVaultResponse  = (4 << 20) + (64 << 10)
)

type grantRequest struct {
	Version              int         `json:"version"`
	AttemptID            string      `json:"attemptId"`
	PodUID               string      `json:"podUid"`
	Scope                Scope       `json:"scope"`
	SubjectTokenAudience string      `json:"subjectTokenAudience"`
	VaultAudience        string      `json:"vaultAudience"`
	References           []Reference `json:"references"`
}

type grantResponse struct {
	Version   int          `json:"version"`
	AttemptID string       `json:"attemptId"`
	Grants    []grantReply `json:"grants"`
}

type grantReply struct {
	Reference
	AccessToken string `json:"accessToken"`
}

type scopedGrant struct {
	token   string
	expires time.Time
}

// Deliver obtains one signed Kaname JWT for each distinct physical version.
// It returns selected values only after verifying and reading the whole set.
func Deliver(ctx context.Context, c Config, trust Trust, podUID string, assertion []byte) ([]Value, error) {
	refs, err := deliveryReferences(c, trust, podUID, assertion)
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return []Value{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, maxDeliveryTime)
	defer cancel()
	attempt, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrIssuer
	}
	request := grantRequest{
		Version: configVersion, AttemptID: attempt.String(), PodUID: podUID, Scope: c.Scope,
		SubjectTokenAudience: c.SubjectTokenAudience, VaultAudience: c.VaultAudience, References: refs,
	}
	kaname := newHTTPSClient(trust.KanameRootCAs)
	defer kaname.CloseIdleConnections()
	grants, err := exchange(ctx, c, trust, kaname, request, assertion)
	if err != nil {
		return nil, err
	}
	defer clear(grants)
	keys := make(map[Reference][]string, len(refs))
	for _, binding := range c.Bindings {
		keys[binding.Reference] = append(keys[binding.Reference], binding.Key)
	}
	vault := newHTTPSClient(trust.VaultRootCAs)
	defer vault.CloseIdleConnections()
	documents := make(map[Reference]map[string]string, len(refs))
	for _, ref := range refs {
		document, err := readVersion(ctx, c, vault, ref, grants[ref], keys[ref])
		if err != nil {
			return nil, err
		}
		documents[ref] = document
	}
	if ctx.Err() != nil {
		return nil, ErrVault
	}
	values := make([]Value, len(c.Bindings))
	for i, binding := range c.Bindings {
		// The reference has already passed the canonical positive int64 check.
		version, _ := strconv.ParseInt(binding.Version, 10, 64)
		values[i] = Value{FileName: binding.FileName, Version: version, Value: documents[binding.Reference][binding.Key]}
	}
	return values, nil
}

func exchange(ctx context.Context, c Config, trust Trust, client *http.Client, request grantRequest, assertion []byte) (map[Reference]scopedGrant, error) {
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, ErrIssuer
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil {
		return nil, ErrIssuer
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.KanameOrigin, "/")+issuerPath, bytes.NewReader(canonical))
	if err != nil {
		return nil, ErrIssuer
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(assertion))
	raw := requestJSON(client, req, maxIssuerResponse)
	defer clear(raw)
	var response grantResponse
	if !jwsv1.DecodeCanonical(raw, &response) || response.Version != configVersion || response.AttemptID != request.AttemptID ||
		len(response.Grants) != len(request.References) {
		return nil, ErrIssuer
	}
	received := make(map[Reference]string, len(response.Grants))
	for _, grant := range response.Grants {
		if _, duplicate := received[grant.Reference]; duplicate {
			return nil, ErrIssuer
		}
		received[grant.Reference] = grant.AccessToken
	}
	result := make(map[Reference]scopedGrant, len(received))
	seenJTI := make(map[string]bool, len(received))
	now := time.Now()
	for _, ref := range request.References {
		token, found := received[ref]
		if !found {
			return nil, ErrIssuer
		}
		expiry, jti, err := verifyGrant(token, trust.SigningKey, grantExpectation{
			Scope: request.Scope, Reference: ref, PodUID: request.PodUID, AttemptID: request.AttemptID,
			Audience: c.VaultAudience, Issuer: c.Issuer, SubjectID: c.SubjectID, KeyID: c.KeyID,
		}, now)
		if err != nil || seenJTI[jti] {
			return nil, ErrIssuer
		}
		seenJTI[jti] = true
		result[ref] = scopedGrant{token: token, expires: expiry}
	}
	if ctx.Err() != nil {
		return nil, ErrIssuer
	}
	return result, nil
}

func readVersion(ctx context.Context, c Config, client *http.Client, ref Reference, grant scopedGrant, keys []string) (map[string]string, error) {
	ctx, cancel := context.WithDeadline(ctx, grant.expires)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ErrVault
	}
	endpoint := strings.TrimSuffix(c.VaultOrigin, "/") + "/v1/" + ref.Path + "?version=" + ref.Version
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, ErrVault
	}
	req.Header.Set("X-Vault-Token", grant.token)
	if c.Scope.VaultNamespace != "" {
		req.Header.Set("X-Vault-Namespace", c.Scope.VaultNamespace)
	}
	raw := requestJSON(client, req, maxVaultResponse)
	defer clear(raw)
	document, err := vaultkv.DecodeWorkloadValues(raw, ref.Version, keys)
	if err != nil || ctx.Err() != nil {
		return nil, ErrVault
	}
	return document, nil
}

func newHTTPSClient(roots *x509.CertPool) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone()},
			// Each bearer is used by one request, without implicit HTTP retry or proxy.
			DisableKeepAlives: true, DisableCompression: true, Protocols: protocols,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func requestJSON(client *http.Client, req *http.Request, limit int64) []byte {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit || len(resp.Header.Values("Content-Type")) != 1 ||
		len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || req.Context().Err() != nil {
		clear(raw)
		return nil
	}
	return raw
}
