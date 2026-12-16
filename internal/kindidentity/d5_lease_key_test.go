// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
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
	if err := api.initializeD5LeaseKey(ctx, installation, release, pin, func(_ context.Context, mode platformsecrets.Mode) (string, error) {
		if mode != platformsecrets.ModeVerify {
			t.Fatal("an enrolled public pin allowed replacement key creation")
		}
		return "", platformsecrets.ErrNotFound
	}); err == nil {
		t.Fatal("missing previously enrolled key was accepted")
	}
	mode := platformsecrets.ModeBootstrap
	ensure := func(_ context.Context, observed platformsecrets.Mode) (string, error) {
		if observed != mode {
			t.Errorf("producer mode = %v, want %v", observed, mode)
		}
		return pin, nil
	}
	if err := api.initializeD5LeaseKey(ctx, installation, release, "", ensure); err != nil {
		t.Fatal(err)
	}
	mode = platformsecrets.ModeVerify
	if err := api.initializeD5LeaseKey(ctx, installation, release, "", ensure); err != nil {
		t.Fatal(err)
	}
	if patches != 1 {
		t.Fatalf("restart patched receipt %d times", patches)
	}
	if err := api.initializeD5LeaseKey(ctx, "foreign-installation", release, "", func(context.Context, platformsecrets.Mode) (string, error) {
		t.Fatal("foreign installation reached the key producer")
		return "", nil
	}); err == nil {
		t.Fatal("foreign installation used the receipt")
	}
}
