// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGMaterialClientChecksIndependentSignatureAndExactRequest(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const serverURI = "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture"
	serving := effectTestCertificate(t, dir, ca, caKey, "material-server", serverURI, x509.ExtKeyUsageServerAuth, 910)
	reader := effectTestCertificate(t, dir, ca, caKey, "material-reader", cnpgKindReaderURI, x509.ExtKeyUsageClientAuth, 911)
	cert, err := loadKeyPair(serving.CertificateFile, serving.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	listener := effectTestListener(t)
	server, err := ownerListener(ControllerListener{Address: listener.Addr().String(), CertificateFile: serving.CertificateFile,
		KeyFile: serving.KeyFile, ClientCAFile: ca}, "test", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	public, private := databaseOrderGuardKey(t)
	_, foreign := databaseOrderGuardKey(t)
	var fault atomic.Int64
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != assignmentCNPGMaterialPath {
			t.Errorf("material used unexpected route %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request cnpgMaterialRequest
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Version != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := cnpgMaterialResponse{Request: request, Current: &dbordereffect.CNPGMaterialCurrent{Namespace: request.Query.Namespace}}
		key := private
		switch fault.Load() {
		case 1:
			key = foreign
		case 2:
			reply.Request.Challenge = "00000000-0000-4000-8000-000000000000"
		case 3:
			reply.Request.Query.Namespace.Scope.Address.EnvironmentID = "foreign"
		}
		body, err := reply.proofBody()
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		reply.Signature = ed25519.Sign(key, body)
		data, err := json.Marshal(reply)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	effectTestServe(t, server, listener)
	endpoint := AssignmentDatabaseQualificationEndpoint{Owner: ReadOwner{Origin: "https://" + listener.Addr().String(),
		PeerURI: serverURI, TLS: reader}, PeerSPKISHA256: fmt.Sprintf("%x", sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo))}
	transport, err := endpoint.load(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newAssignmentCNPGMaterialClient(transport, public)
	if err != nil {
		t.Fatal(err)
	}
	order, ns := materialGrantTestOrder("preview")
	query := dbordereffect.CNPGMaterialQuery{Namespace: ns}
	reply, err := client.read(t.Context(), order, query, nil)
	if err != nil || reply.Current == nil || reply.Current.Namespace != ns {
		t.Fatalf("authenticated response refused: %v", err)
	}
	for i := int64(1); i <= 3; i++ {
		fault.Store(i)
		if result, err := client.read(t.Context(), order, query, nil); err == nil || result.Current != nil || result.Values != nil {
			t.Fatalf("substituted material accepted for case %d", i)
		}
	}
}
