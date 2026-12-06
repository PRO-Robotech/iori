// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"net/http"
	"strings"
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
	reader, requests, credentials := profileIdentityFixture(t, responses)
	material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
	if err != nil || requests.Load() != 5 || credentials.Load() != 1 {
		t.Fatalf("material error = %v, requests = %d, credential reads = %d", err, requests.Load(), credentials.Load())
	}
	if string(material.Config) != "{\n  \"key\": \"väl😀\"\n}\n" || string(material.KanameCA) != "kaname\r\n" ||
		string(material.VaultCA) != "vault\n" || string(material.SigningKey) != "signing\n" {
		t.Fatal("immutable ConfigMap file bytes changed")
	}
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
			reader, requests, credentials := profileIdentityFixture(t, responses)
			material, err := reader.ReadDeliveryMaterial(t.Context(), profileIdentityQuery(), profileConfigMapName)
			if !errors.Is(err, test.want) || int(requests.Load()) != test.index+1 || credentials.Load() != 1 ||
				material.Config != nil || material.KanameCA != nil || material.VaultCA != nil || material.SigningKey != nil {
				t.Fatalf("material error = %v, want %v, requests = %d, credential reads = %d", err, test.want, requests.Load(), credentials.Load())
			}
		})
	}
}

func TestReadDeliveryMaterialRejectsInvalidScopeBeforeCredentialRead(t *testing.T) {
	reader, requests, credentials := profileIdentityFixture(t, nil)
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
