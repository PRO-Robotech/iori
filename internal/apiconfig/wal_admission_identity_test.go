// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestWALControllerReadsPinnedClosedAdmissionWithProjectedIdentity(t *testing.T) {
	const uid = "08f9940b-b94c-416d-9086-936640a868cf"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/apis/iori.pro-robotech.io/v1alpha1/namespaces/prt-iori/waladmissions/iori-mvp" ||
			r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("unexpected bootstrap request: %s %s", r.Method, r.URL.RequestURI())
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
			"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":"`+uid+`","resourceVersion":"opaque","generation":1},
			"spec":{"version":1,"installationId":"iori-mvp","generation":"0","active":false,"profile":"kind-single-node"}}`)
	}))
	t.Cleanup(server.Close)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(directory, "ca.crt")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(directory, "token")
	if err := os.WriteFile(token, []byte("fixture-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := genesisConfig{Origin: server.URL, CAFile: ca, TokenFile: token, Namespace: "prt-iori", Admission: "iori-mvp", InstallationID: "iori-mvp"}
	read := func(pinned string) (kubeobserve.ClosedWALBootstrap, error) {
		admission, err := cfg.kubernetesAdmission(genesisIntake{genesisIntakeData: genesisIntakeData{AdmissionUID: pinned}})
		if err != nil {
			t.Fatal(err)
		}
		return kubeobserve.VerifyInitialClosedWALAdmission(t.Context(), admission)
	}
	receipt, err := read(uid)
	if err != nil || receipt.UID != uid || receipt.Active || receipt.Generation != "0" || receipt.ResourceVersion != "opaque" {
		t.Fatalf("controller admission receipt = %+v, error = %v", receipt, err)
	}
	if _, err := read("18f9940b-b94c-416d-9086-936640a868cf"); err == nil {
		t.Fatal("controller accepted an admission for a different installation UID")
	}
}
