// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	profileConfigMapName = "delivery-plan.fixture"
	profileConfigMapPath = provenanceNamespacePath + "/configmaps/" + profileConfigMapName
	profileConfigMap     = `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"delivery-plan.fixture","namespace":"account-a","uid":"cm-a","resourceVersion":"17"},"immutable":true,"data":{"delivery.json":"{\n  \"key\": \"v\u00e4l\uD83D\uDE00\"\n}\n","kaname-ca.pem":"kaname\r\n","vault-ca.pem":"vault\n","grant.pem":"signing\n"}}`
	profileConfigMap404  = `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404,"details":{"kind":"configmaps","name":"delivery-plan.fixture"}}`
)

func TestReadDeliveryMaterialPreservesExactConfigMapFiles(t *testing.T) {
	responses := profileMaterialResponses()
	responses[4].body = strings.Replace(profileNamespace, `"16"`, `"18"`, 1)
	reader, requests, credentials := profileMaterialFixture(t, responses)
	material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
	if err != nil || requests.Load() != 5 || credentials.Load() != 1 {
		t.Fatalf("material error = %v, requests = %d, credential reads = %d", err, requests.Load(), credentials.Load())
	}
	if string(material.Config) != "{\n  \"key\": \"väl😀\"\n}\n" || string(material.KanameCA) != "kaname\r\n" ||
		string(material.VaultCA) != "vault\n" || string(material.SigningKey) != "signing\n" {
		t.Fatal("immutable ConfigMap file bytes changed")
	}
}

func TestReadDeliveryMaterialOverlapsOpeningIdentities(t *testing.T) {
	reader, requests, credentials := profileMaterialFixture(t, profileMaterialResponses())
	transport := reader.http.Transport
	namespaceStarted, accountStarted := make(chan struct{}), make(chan struct{})
	var namespaceReads, accountReads atomic.Int32
	reader.http.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
		var other <-chan struct{}
		switch req.URL.Path {
		case provenanceNamespacePath:
			if namespaceReads.Add(1) == 1 {
				close(namespaceStarted)
				other = accountStarted
			}
		case provenanceAccountPath:
			if accountReads.Add(1) == 1 {
				close(accountStarted)
				other = namespaceStarted
			}
		}
		if other != nil {
			select {
			case <-other:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		return transport.RoundTrip(req)
	})
	material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
	if err != nil || material.Config == nil || requests.Load() != 5 || credentials.Load() != 1 {
		t.Fatalf("opening identity checks did not overlap or changed the material sequence: %v", err)
	}
}

func TestReadDeliveryMaterialDrainsAccountOnOpeningNamespaceFailure(t *testing.T) {
	reader, requests, credentials := profileMaterialFixture(t, []provenanceResponse{
		{path: provenanceNamespacePath, status: http.StatusNotFound, body: profileNS404},
	})
	transport := reader.http.Transport
	accountStarted, accountCanceled := make(chan struct{}), make(chan struct{})
	var accountAttempts atomic.Int32
	reader.http.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == provenanceAccountPath {
			if accountAttempts.Add(1) != 1 {
				t.Error("retried the canceled opening ServiceAccount request")
				return nil, context.Canceled
			}
			close(accountStarted)
			<-req.Context().Done()
			close(accountCanceled)
			return nil, req.Context().Err()
		}
		select {
		case <-accountStarted:
			return transport.RoundTrip(req)
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	})
	material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
	if !errors.Is(err, ErrProfileIdentityMismatch) || !reflect.DeepEqual(material, DeliveryMaterial{}) ||
		requests.Load() != 1 || credentials.Load() != 1 {
		t.Fatalf("opening Namespace failure did not prevent material or take precedence: %v", err)
	}
	select {
	case <-accountCanceled:
	default:
		t.Error("opening ServiceAccount request was still active after return")
	}
}

func TestReadDeliveryMaterialServiceAccountRetry(t *testing.T) {
	namespace := provenanceResponse{path: provenanceNamespacePath, body: profileNamespace}
	namespace500 := provenanceResponse{path: provenanceNamespacePath, status: http.StatusInternalServerError}
	account := provenanceResponse{path: provenanceAccountPath, body: provenanceAccount}
	account500 := provenanceResponse{path: provenanceAccountPath, status: http.StatusInternalServerError}
	recreatedAccount := provenanceResponse{path: provenanceAccountPath, body: strings.Replace(provenanceAccount, "sa-a", "sa-b", 1)}
	configMap := provenanceResponse{path: profileConfigMapPath, body: profileConfigMap}
	configMap500 := provenanceResponse{path: profileConfigMapPath, status: http.StatusInternalServerError}
	for _, test := range []struct {
		name      string
		responses []provenanceResponse
		want      error
	}{
		{
			name:      "recovers before ConfigMap",
			responses: []provenanceResponse{namespace, account500, account, configMap, account, namespace},
		},
		{
			name:      "recovers after ConfigMap",
			responses: []provenanceResponse{namespace, account, configMap, account500, account, namespace},
		},
		{
			name:      "stops after a second HTTP 500 at the same ServiceAccount read",
			responses: []provenanceResponse{namespace, account500, account500},
			want:      ErrUnavailable,
		},
		{
			name:      "shares one retry across both ServiceAccount reads",
			responses: []provenanceResponse{namespace, account500, account, configMap, account500},
			want:      ErrUnavailable,
		},
		{
			name:      "rejects a replacement UID before ConfigMap",
			responses: []provenanceResponse{namespace, account500, recreatedAccount},
			want:      ErrProfileIdentityMismatch,
		},
		{
			name:      "rejects a replacement UID after ConfigMap",
			responses: []provenanceResponse{namespace, account, configMap, account500, recreatedAccount},
			want:      ErrProfileIdentityMismatch,
		},
		{
			name:      "does not retry Namespace HTTP 500",
			responses: []provenanceResponse{namespace, account, configMap, account, namespace500},
			want:      ErrUnavailable,
		},
		{
			name:      "does not retry ConfigMap HTTP 500",
			responses: []provenanceResponse{namespace, account, configMap500},
			want:      ErrUnavailable,
		},
		{
			name:      "does not retry other ServiceAccount server errors",
			responses: []provenanceResponse{namespace, {path: provenanceAccountPath, status: http.StatusServiceUnavailable}},
			want:      ErrUnavailable,
		},
		{
			name:      "does not retry unauthorized ServiceAccount",
			responses: []provenanceResponse{namespace, {path: provenanceAccountPath, status: http.StatusUnauthorized}},
			want:      ErrUnavailable,
		},
		{
			name:      "does not retry forbidden ServiceAccount",
			responses: []provenanceResponse{namespace, {path: provenanceAccountPath, status: http.StatusForbidden}},
			want:      ErrUnavailable,
		},
		{
			name:      "does not retry missing ServiceAccount",
			responses: []provenanceResponse{namespace, {path: provenanceAccountPath, status: http.StatusNotFound, body: profileSA404}},
			want:      ErrProfileIdentityMismatch,
		},
		{
			name:      "does not retry a forged ServiceAccount response",
			responses: []provenanceResponse{namespace, {path: provenanceAccountPath, body: profileSA404}},
			want:      ErrInvalidResponse,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, requests, credentials := profileMaterialFixture(t, test.responses)
			material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
			if !errors.Is(err, test.want) || requests.Load() != int32(len(test.responses)) || credentials.Load() != 1 {
				t.Fatalf("material error = %v, want %v, requests = %d, want %d, credential reads = %d",
					err, test.want, requests.Load(), len(test.responses), credentials.Load())
			}
			if test.want == nil && len(material.Config) == 0 {
				t.Fatal("successful retry did not return material")
			}
			if test.want != nil && !reflect.DeepEqual(material, DeliveryMaterial{}) {
				t.Fatal("failed material read returned data")
			}
		})
	}
}

func TestReadDeliveryMaterialDoesNotRetryTransportFailureOrCancellation(t *testing.T) {
	for _, test := range []struct {
		name           string
		cancelOnReply  bool
		serverRequests int32
	}{
		{name: "transport error with no status", serverRequests: 1},
		{name: "cancelled while receiving HTTP 500", cancelOnReply: true, serverRequests: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := profileMaterialResponses()[:2]
			responses[1].status = http.StatusInternalServerError
			reader, requests, credentials := profileMaterialFixture(t, responses)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			transport := reader.http.Transport
			accountAttempts := 0
			namespaceServed := make(chan struct{})
			reader.http.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != provenanceAccountPath {
					response, err := transport.RoundTrip(req)
					if req.URL.Path == provenanceNamespacePath {
						close(namespaceServed)
					}
					return response, err
				}
				accountAttempts++
				select {
				case <-namespaceServed:
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
				if !test.cancelOnReply {
					return nil, errors.New("Kubernetes transport interrupted")
				}
				response, err := transport.RoundTrip(req)
				cancel()
				return response, err
			})

			material, err := reader.ReadDeliveryMaterial(ctx, profileIdentityQuery(), profileConfigMapName)
			if !errors.Is(err, ErrUnavailable) || accountAttempts != 1 || requests.Load() != test.serverRequests ||
				credentials.Load() != 1 || !reflect.DeepEqual(material, DeliveryMaterial{}) {
				t.Fatalf("material error = %v, ServiceAccount attempts = %d, requests = %d, credential reads = %d",
					err, accountAttempts, requests.Load(), credentials.Load())
			}
		})
	}
}

type materialTestTransport func(*http.Request) (*http.Response, error)

func (f materialTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestReadDeliveryMaterialRejectsUnboundOrUnsuitableConfigMap(t *testing.T) {
	for _, test := range []struct {
		name   string
		index  int
		body   string
		status int
		want   error
	}{
		{name: "missing ConfigMap", index: 2, body: profileConfigMap404, status: http.StatusNotFound, want: ErrProfileIdentityMismatch},
		{name: "unbound 404", index: 2, body: profileSA404, status: http.StatusNotFound, want: ErrInvalidResponse},
		{name: "read denied", index: 2, status: http.StatusForbidden, want: ErrUnavailable},
		{name: "wrong kind", index: 2, body: strings.Replace(profileConfigMap, `"ConfigMap"`, `"Secret"`, 1), want: ErrInvalidResponse},
		{name: "wrong version", index: 2, body: strings.Replace(profileConfigMap, `"v1"`, `"v2"`, 1), want: ErrInvalidResponse},
		{name: "wrong name", index: 2, body: strings.Replace(profileConfigMap, `"delivery-plan.fixture"`, `"other"`, 1), want: ErrInvalidResponse},
		{name: "wrong namespace", index: 2, body: strings.Replace(profileConfigMap, `"account-a"`, `"account-b"`, 1), want: ErrInvalidResponse},
		{name: "missing UID", index: 2, body: strings.Replace(profileConfigMap, `"uid":"cm-a",`, ``, 1), want: ErrInvalidResponse},
		{name: "deleting ConfigMap", index: 2, body: strings.Replace(profileConfigMap, `"uid":"cm-a",`, `"uid":"cm-a","deletionTimestamp":"2026-12-06T00:00:00Z",`, 1), want: ErrProfileIdentityMismatch},
		{name: "mutable ConfigMap", index: 2, body: strings.Replace(profileConfigMap, `"immutable":true`, `"immutable":false`, 1), want: ErrProfileIdentityMismatch},
		{name: "unspecified immutability", index: 2, body: strings.Replace(profileConfigMap, `"immutable":true,`, ``, 1), want: ErrProfileIdentityMismatch},
		{name: "binary files", index: 2, body: strings.Replace(profileConfigMap, `"data":`, `"binaryData":{"binary.pem":"ZmlsZQ=="},"data":`, 1), want: ErrProfileIdentityMismatch},
		{name: "substituted file", index: 2, body: strings.Replace(profileConfigMap, `"vault-ca.pem":`, `"other.pem":`, 1), want: ErrProfileIdentityMismatch},
		{name: "extra file", index: 2, body: strings.Replace(profileConfigMap, `"data":{`, `"data":{"other.pem":"other",`, 1), want: ErrProfileIdentityMismatch},
		{name: "empty file", index: 2, body: strings.Replace(profileConfigMap, `"signing\n"`, `""`, 1), want: ErrProfileIdentityMismatch},
		{name: "null file", index: 2, body: strings.Replace(profileConfigMap, `"signing\n"`, `null`, 1), want: ErrInvalidResponse},
		{name: "duplicate filename", index: 2, body: strings.Replace(profileConfigMap, `"data":{`, `"data":{"vault-ca.pem":"duplicate",`, 1), want: ErrInvalidResponse},
		{name: "invalid Unicode", index: 2, body: strings.Replace(profileConfigMap, `\uD83D\uDE00`, `\uD83D`, 1), want: ErrInvalidResponse},
		{name: "oversized config", index: 2, body: strings.Replace(profileConfigMap, `\u00e4`, strings.Repeat("a", workloaddelivery.MaxFileConfigBytes), 1), want: ErrLimit},
		{name: "oversized material", index: 2, body: strings.Replace(profileConfigMap, `vault\n`, strings.Repeat("a", maxDeliveryMaterialBytes), 1), want: ErrLimit},
		{name: "ServiceAccount changed after ConfigMap", index: 3, body: strings.Replace(provenanceAccount, "sa-a", "sa-b", 1), want: ErrProfileIdentityMismatch},
		{name: "namespace changed after ConfigMap", index: 4, body: strings.Replace(profileNamespace, "namespace-a", "namespace-b", 1), want: ErrProfileIdentityMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := profileMaterialResponses()
			responses[test.index].body = test.body
			responses[test.index].status = test.status
			reader, requests, credentials := profileMaterialFixture(t, responses)
			material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
			if !errors.Is(err, test.want) || int(requests.Load()) != test.index+1 || credentials.Load() != 1 ||
				material.Config != nil || material.KanameCA != nil || material.VaultCA != nil || material.SigningKey != nil {
				t.Fatalf("material error = %v, want %v, requests = %d, credential reads = %d", err, test.want, requests.Load(), credentials.Load())
			}
		})
	}
}

func TestReadDeliveryMaterialRejectsInvalidScopeBeforeCredentialRead(t *testing.T) {
	reader, requests, credentials := profileMaterialFixture(t, nil)
	query := profileIdentityQuery()
	if _, err := reader.ReadDeliveryMaterial(t.Context(), query, "../other"); !errors.Is(err, ErrInvalidProfileIdentityQuery) {
		t.Fatalf("invalid ConfigMap error = %v", err)
	}
	query.ClusterID = "foreign-cluster"
	if _, err := reader.ReadDeliveryMaterial(t.Context(), query, profileConfigMapName); !errors.Is(err, ErrInvalidProfileIdentityQuery) {
		t.Fatalf("invalid profile identity error = %v", err)
	}
	if requests.Load() != 0 || credentials.Load() != 0 {
		t.Fatalf("unexpected requests = %d, credential reads = %d", requests.Load(), credentials.Load())
	}
}

func profileMaterialResponses() []provenanceResponse {
	return []provenanceResponse{
		{path: provenanceNamespacePath, body: profileNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: profileConfigMapPath, body: profileConfigMap},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceNamespacePath, body: profileNamespace},
	}
}

func profileMaterialFixture(t *testing.T, responses []provenanceResponse) (*ProfileIdentityReader, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	materialIndex := slices.IndexFunc(responses, func(r provenanceResponse) bool { return r.path == profileConfigMapPath })
	if materialIndex < 0 {
		materialIndex = len(responses)
	}
	opening := slices.Clone(responses[:materialIndex])
	closing := responses[materialIndex:]
	var mu sync.Mutex
	return profileReadFixture(t, func(_ int, path string) (provenanceResponse, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(opening) > 0 {
			index := slices.IndexFunc(opening, func(r provenanceResponse) bool { return r.path == path })
			if index < 0 {
				return provenanceResponse{}, false
			}
			response := opening[index]
			opening = slices.Delete(opening, index, index+1)
			return response, true
		}
		if len(closing) == 0 || path != closing[0].path {
			return provenanceResponse{}, false
		}
		response := closing[0]
		closing = closing[1:]
		return response, true
	})
}
