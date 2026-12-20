// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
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
	var fault, secretRequests atomic.Int64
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
		if request.Source != nil {
			secretRequests.Add(1)
			now := time.Now().UTC()
			reply.Current = nil
			reply.Approval = &dbordereffect.CNPGMaterialWriterApproval{ValidUntil: now.Add(15 * time.Second), AccountPKI: request.Source.AccountPKIWriters()}
			reply.Values = &cnpgMaterialWireValues{MeasuredAt: now, Username: []byte("fixture"), Password: []byte("fixture")}
		}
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

	fault.Store(0)
	for _, databaseOwner := range []string{"app_migration", "postgres"} {
		t.Run(databaseOwner, func(t *testing.T) {
			secretRequests.Store(0)
			checkCNPGKindPrivateRead(t, client, databaseOwner, &secretRequests)
		})
	}
}

func checkCNPGKindPrivateRead(t *testing.T, client *assignmentCNPGMaterialClient, databaseOwner string, requests *atomic.Int64) {
	t.Helper()
	qualifier := uuid.NewString()
	order, q, evidence := cnpgKindMaterialTestEvidence(t, qualifier, databaseOwner)
	cnpg := &AssignmentDatabaseCNPG{file: assignmentDatabaseCNPGFile{Kubernetes: qualificationKube{
		QualifierUID: qualifier, QualifierUsername: dbordereffect.CNPGQualificationActorUsername,
	}}}
	owner := &dborderbridge.NativeOwnerConfig{}
	owner.CNPG.Writer.VerifyNamespace = func(context.Context, dbordereffect.NamespaceTarget) error { return nil }
	owner.CNPG.Plan.Profile.Namespace = q.Namespace
	owner.CNPG.Plan.Profile.AccountCA = evidence.Source.Target.ServerTrust.CNPGAccountCAEnrollment
	owner.OpenBao.Material.Namespace = q.Namespace
	var unavailable bool
	client.readKindEvidence = func(_ context.Context, got dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery) (cnpgKindMaterialEvidence, error) {
		if got != order || query != q {
			t.Fatal("client observed another order")
		}
		if unavailable {
			return cnpgKindMaterialEvidence{}, dborderowner.ErrUnavailable
		}
		return evidence, nil
	}
	if err := client.bind(owner, cnpg, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	session, err := owner.OpenBao.Material.OpenRead(t.Context(), order, q)
	if err != nil {
		t.Fatal(err)
	}
	deny := func(proof dbordereffect.CNPGMaterialSourceProof) {
		t.Helper()
		if result, _, err := session.ReadVerifiedSecrets(t.Context(), proof); !errors.Is(err, dborderowner.ErrDenied) || result.Password != nil {
			t.Fatalf("unwitnessed credential read: %v", err)
		}
	}
	refresh := func() {
		t.Helper()
		if got, err := session.ReadCurrent(t.Context(), q); err != nil || got != evidence.Current {
			t.Fatalf("central current read failed: %v", err)
		}
	}
	deny(evidence.Source)
	refresh()
	changed := evidence.Source
	changed.PasswordSecret.ResourceVersion = "changed"
	deny(changed)
	refresh()
	unavailable = true
	if _, err := session.ReadCurrent(t.Context(), q); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("central outage was ignored", err)
	}
	deny(evidence.Source)
	if requests.Load() != 0 {
		t.Fatal("an invalid source reached the private endpoint")
	}
	unavailable = false
	refresh()
	result, approval, err := session.ReadVerifiedSecrets(t.Context(), evidence.Source)
	if err != nil || string(result.Password) != "fixture" || approval.ValidUntil != evidence.Approval.ValidUntil {
		t.Fatalf("verified material did not honor the public witness deadline: %v", err)
	}
	deny(evidence.Source)
	if requests.Load() != 1 {
		t.Fatal("a public witness was reused for another private read")
	}
}
