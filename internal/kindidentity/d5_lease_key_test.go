// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestD5LeaseKeyReceiptSealsAndRequiresVerificationOnRestart(t *testing.T) {
	const installation, release = "d5-installation", "d5-signer"
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	pin := base64.RawURLEncoding.EncodeToString(public)
	receipt := publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Metadata: configMetadata{
		Name: d5LeaseKeyReceipt, Namespace: "prt-iori", UID: "receipt-uid", ResourceVersion: "1",
		Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
		Annotations: map[string]string{
			"helm.sh/resource-policy": "keep", "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": "prt-iori",
			"iori.pro-robotech.io/installation-id": installation,
		},
	}}
	var patches int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != d5LeaseKeyPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(receipt)
		case http.MethodPatch:
			patches++
			var patch publishedConfigMap
			if err := json.NewDecoder(req.Body).Decode(&patch); err != nil || patch.Metadata.UID != receipt.Metadata.UID ||
				patch.Metadata.ResourceVersion != "1" || !patch.Immutable || patch.Data["ed25519"] != pin || len(patch.Data) != 2 {
				t.Error("installation publication did not pin the exact public key")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			receipt.Immutable, receipt.Data, receipt.Metadata.ResourceVersion = patch.Immutable, patch.Data, "2"
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := &kubernetesAPI{client: server.Client(), origin: *target}
	ctx := t.Context()
	state, err := api.readD5LeaseKeyReceipt(ctx, installation, release)
	if err != nil {
		t.Fatal(err)
	}
	state.Metadata.Annotations[d5ExpectedPublic] = pin + "other"
	if err := api.publishD5LeaseKey(ctx, state, installation, release, pin); err == nil || patches != 0 {
		t.Fatal("an enrolled public pin allowed a different key")
	}
	delete(state.Metadata.Annotations, d5ExpectedPublic)
	if err := api.publishD5LeaseKey(ctx, state, installation, release, pin); err != nil {
		t.Fatal(err)
	}
	state, err = api.readD5LeaseKeyReceipt(ctx, installation, release)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.publishD5LeaseKey(ctx, state, installation, release, pin); err != nil || patches != 1 {
		t.Fatalf("restart patched receipt %d times: %v", patches, err)
	}
	if _, err := api.readD5LeaseKeyReceipt(ctx, "foreign-installation", release); err == nil {
		t.Fatal("foreign installation used the receipt")
	}
}

func TestD5LeasePublicReadbackRejectsIncompleteKeyPair(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	store := &platformKeyReconcileStore{values: map[platformsecrets.Key][]byte{
		platformsecrets.IoriD5LeasePublic: base64.StdEncoding.AppendEncode(nil, public),
	}}
	if _, err := readD5LeasePublic(t.Context(), store); err == nil || store.creates != 0 || store.reads != 0 {
		t.Fatal("a public record without its original seed was accepted")
	}
	store.values[platformsecrets.IoriD5LeaseSeed] = []byte("forbidden-to-read")
	got, err := readD5LeasePublic(t.Context(), store)
	if err != nil || got != base64.RawURLEncoding.EncodeToString(public) || store.creates != 0 || store.reads != 1 {
		t.Fatalf("invalid public-only verification: %v", err)
	}
	delete(store.values, platformsecrets.IoriD5LeasePublic)
	if _, err := readD5LeasePublic(t.Context(), store); err == nil || store.creates != 0 || store.reads != 1 {
		t.Fatal("a seed without its original public record was accepted")
	}
}
