//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGKindGuardReadsProjectedKubernetesCA(t *testing.T) {
	pinsUID := uuid.NewString()
	pin := strings.Repeat("a", 64)
	item := cnpgKindWriterFenceConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true, Data: map[string]string{
		kindQualificationTargetServerPin: pin, "reader": "v1", "verifier": "v1", "wal": "v1", "operator": "v1",
	}}
	item.Metadata.Name, item.Metadata.Namespace = cnpgKindGuardPinsRecord, "prt-cnpg"
	item.Metadata.UID, item.Metadata.ResourceVersion = pinsUID, "15"
	item.Metadata.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	item.Metadata.Annotations = map[string]string{"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"}
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != cnpgFenceEnrollmentPath+cnpgKindGuardPinsRecord || r.Header.Get("Authorization") != "Bearer reader" {
			t.Error("unexpected inventory request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(item); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	mount := protectedFixtureDir(t)
	generation := filepath.Join(mount, testGeneration)
	if err := os.Mkdir(generation, 0755); err != nil {
		t.Fatal(err)
	}
	link(t, testGeneration, filepath.Join(mount, "..data"))
	ca, token := filepath.Join(mount, "ca.crt"), filepath.Join(mount, "reader.token")
	link(t, "..data/ca.crt", ca)
	link(t, "..data/reader.token", token)
	writeFile(t, generation, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0644)
	writeFile(t, generation, "reader.token", []byte("reader"), 0400)
	api := dbordereffect.CNPGWriterGuardAPIServer{Origin: srv.URL, UID: uuid.NewString(), SPKISHA256: sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)}
	p := cnpgKindGuardEnrollment{ClientPinsUID: pinsUID, Reader: ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: MTLS{
		CertificateFile: "/var/run/iori/database-qualification/audit-reader.crt", KeyFile: "/var/run/iori/database-qualification/audit-reader.key",
	}}}
	read, err := p.centralServerPinReader(api, ca, token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := read(t.Context()); err != nil || got != pin || requests.Load() != 1 {
		t.Fatalf("valid projected API trust: %v, requests %d", err, requests.Load())
	}
	wrong := api
	wrong.SPKISHA256[0] ^= 1
	read, err = p.centralServerPinReader(wrong, ca, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(t.Context()); err == nil || requests.Load() != 1 {
		t.Fatal("wrong serving key reached the inventory")
	}
	unsafe := filepath.Join(mount, "untrusted.crt")
	link(t, filepath.Join(generation, "ca.crt"), unsafe)
	if _, err := p.centralServerPinReader(api, unsafe, token); err == nil {
		t.Fatal("accepted a link outside the Kubernetes projection layout")
	}
}
