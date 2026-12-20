//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestAssignmentDatabaseQualificationWirePinsOrdersAndAuthorities(t *testing.T) {
	fixture := newAssignmentDatabaseOwnerFixture(t)
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: fixture.scope, RequestID: "postgres"},
		AttemptID: "00000000-0000-4000-8000-000000000021", DecisionID: "00000000-0000-4000-8000-000000000022"}
	installation := order.Key.Scope.InstallationID
	approvalKey, approvalSigner := databaseOrderGuardKey(t)
	captureKey, captureSigner := databaseOrderGuardKey(t)
	authority := newDatabaseReferenceTestAuthority(t)
	caller := AssignmentDatabaseQualificationPeer{URI: authority.clientLeaf.URIs[0].String(),
		SPKISHA256: sha256.Sum256(authority.clientLeaf.RawSubjectPublicKeyInfo)}
	capturePeerURI := "spiffe://database.example/qualification-issuer"
	captureCaller := orderAdmissionTestClientPair(t, authority.dir, authority.ca, authority.caKey, "qualification-issuer", capturePeerURI, 4)
	capturePeer := AssignmentDatabaseQualificationPeer{URI: capturePeerURI, SPKISHA256: sha256.Sum256(captureCaller.Leaf.RawSubjectPublicKeyInfo)}
	saved := dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID}
	ns := fixture.session.Runtime.Owner.CNPG.Writer.Namespace
	request := dbordereffect.CNPGQualificationRequest{
		Order: order, Target: dbordereffect.CreateTarget{NamespaceTarget: ns, Kind: "Cluster", Resource: "clusters", Name: "example"},
		Operation: dborderowner.CreateCluster, Nonce: "00000000-0000-4000-8000-000000000023",
	}
	draft := []byte(`{"apiVersion":"postgresql.cnpg.io/v1","kind":"Cluster"}`)
	var issueCalls, captureCalls atomic.Int32
	var wrongOrder atomic.Bool
	mux := http.NewServeMux()
	mux.Handle(AssignmentDatabaseQualificationIssuePath, newQualificationIssuerHandler(installation, 2*time.Second, caller,
		func(_ context.Context, got dborderowner.EffectOrder) (dbordereffect.CNPGQualifiedOrderApproval, error) {
			issueCalls.Add(1)
			if got != order {
				t.Error("a foreign order reached the issuer")
			}
			result := dbordereffect.CNPGQualifiedOrderApproval{
				State:    dbordereffect.CNPGQualificationState{Accepted: dborderowner.AcceptedOrder{Admission: saved}, Current: saved, Namespace: ns},
				Approval: dbordereffect.CNPGOrderPlanApproval{Order: got},
			}
			if wrongOrder.Load() {
				result.Approval.Order.DecisionID = request.Nonce
			}
			message, err := dbordereffect.CNPGOrderPlanApprovalMessage(result.Approval)
			if err != nil {
				return result, err
			}
			result.ApprovalSignature = ed25519.Sign(approvalSigner, message)
			return result, nil
		}))
	mux.Handle(AssignmentDatabaseQualificationCapturePath, newQualificationCaptureHandler(installation, 2*time.Second, capturePeer,
		func(_ context.Context, got dbordereffect.CNPGQualificationRequest, raw []byte) (dbordereffect.SignedCNPGQualificationCapture, error) {
			captureCalls.Add(1)
			if got != request || !bytes.Equal(raw, draft) {
				t.Error("qualification did not preserve the exact native request bytes")
			}
			result := dbordereffect.SignedCNPGQualificationCapture{Capture: dbordereffect.CNPGQualificationCapture{
				Request: got, Audit: json.RawMessage(`{"auditID":"fixture"}`), Response: json.RawMessage(`{"kind":"Cluster"}`),
			}}
			message, err := dbordereffect.CNPGQualificationCaptureMessage(result.Capture)
			if err != nil {
				return result, err
			}
			result.Signature = ed25519.Sign(captureSigner, message)
			return result, nil
		}))
	server := authority.serve(t, authority.serving, mux.ServeHTTP)
	roots, err := LoadRoots(authority.ca)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(authority.client.CertificateFile, authority.client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	profile := ownerhttp.Config{Origin: server.URL, PeerURI: authority.peerURI, RootCAs: roots, ClientCertificate: pair,
		PeerSPKISHA256: sha256.Sum256(server.TLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo), Timeout: 2 * time.Second}
	issuer, err := NewAssignmentDatabaseQualificationClient(installation, approvalKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := issuer.Issue(t.Context(), order); err != nil || got.Approval.Order != order {
		t.Fatalf("the enrolled client did not receive its signed approval: %v", err)
	}
	wrongOrder.Store(true)
	if _, err := issuer.Issue(t.Context(), order); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("a signed result for a different decision was accepted: %v", err)
	}
	wrongOrder.Store(false)
	foreign := order
	foreign.Key.Scope.InstallationID = "another-installation"
	if _, err := issuer.Issue(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) || issueCalls.Load() != 2 {
		t.Fatalf("a foreign installation reached the approval authority: %v", err)
	}
	wrongPathPeer, err := NewAssignmentDatabaseQualificationCaptureClient(installation, captureKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongPathPeer.Capture(t.Context(), request, draft); !errors.Is(err, dborderowner.ErrDenied) || captureCalls.Load() != 0 {
		t.Fatalf("the approval client crossed the capture identity boundary: %v", err)
	}
	profile.ClientCertificate = captureCaller
	capturer, err := NewAssignmentDatabaseQualificationCaptureClient(installation, captureKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := capturer.Capture(t.Context(), request, draft); err != nil || got.Capture.Request != request || captureCalls.Load() != 1 {
		t.Fatalf("the capture client did not receive independent signed evidence: %v", err)
	}
	wrongSigner, err := NewAssignmentDatabaseQualificationCaptureClient(installation, approvalKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongSigner.Capture(t.Context(), request, draft); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the capture client accepted a different proof signer: %v", err)
	}
}
