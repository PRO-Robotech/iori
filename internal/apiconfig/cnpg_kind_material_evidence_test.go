// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindMaterialEvidenceFollowsTheExactControllerRequest(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	qualifier, epoch := uuid.NewString(), uuid.NewString()
	order, query, proof := cnpgKindMaterialTestEvidence(t, qualifier, "postgres")
	ns := query.Namespace
	peer := cnpgGuardStatePeer{captureKey: public, epoch: cnpgKindWriterFenceEpoch{Namespace: cnpgAuditNamespaceFile{
		InstallationID: ns.Scope.InstallationID, ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID,
	}}}
	ledger := &cnpgKindMetadataTestStore{epoch: epoch}
	authority := cnpgKindQualificationAuthority{peers: &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{
		AuditEpochUID: epoch, QualifierUID: qualifier,
	}}, store: ledger}
	call := func(witness bool, uri string) cnpgKindQualificationCall {
		return func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
			request.Nonce = uuid.NewString()
			return authority.exchange(ctx, peer, witness, uri, request)
		}
	}
	worker := cnpgKindQualificationWorker{
		ready: func() bool { return true },
		material: func(_ context.Context, selector cnpgKindQualificationSelector) (cnpgKindMaterialEvidence, error) {
			if selector.Material == nil || selector.Material.Order != order || selector.Material.Query != query {
				t.Fatal("unexpected material reconciliation")
			}
			proof.Current.MeasuredAt = time.Now().UTC()
			proof.Source.ObservedAt = proof.Current.MeasuredAt
			proof.Approval.ValidUntil = proof.Current.MeasuredAt.Add(assignmentCNPGMaterialLifetime)
			message, err := cnpgKindMaterialEvidenceMessage(selector, proof)
			if err != nil {
				t.Fatal(err)
			}
			proof.Signature = ed25519.Sign(private, message)
			return proof, nil
		},
	}
	controller := call(false, cnpgKindReaderURI)
	read := newCNPGKindMaterialEvidenceReader(func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		reply, err := controller(ctx, request)
		if err == nil && request.Action == "request" && !worker.step(ctx, call(true, qualificationCaptureTargetURI)) {
			t.Fatal("accepted request was absent from the capture journal")
		}
		return reply, err
	}, public, qualifier)
	got, err := read(t.Context(), order, query)
	if err != nil || got.Source != proof.Source || got.Current != proof.Current || got.Approval != proof.Approval {
		t.Fatalf("capture's exact V3 source was refused: %v", err)
	}
	var selector cnpgKindQualificationSelector
	if err := json.Unmarshal(ledger.fact.Request, &selector); err != nil {
		t.Fatal(err)
	}
	readPacket := cnpgKindQualificationStateRequest{Action: "read", Selector: &selector}
	if _, err := call(false, cnpgKindCaptureCaller)(t.Context(), readPacket); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("proxy got a controller-only readiness proof", err)
	}
	if _, err := call(true, qualificationCaptureTargetURI)(t.Context(), readPacket); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("signer got a requesting controller identity", err)
	}
	changed := proof
	changed.Current.PasswordSecret.Revision.ResourceVersion = "rotated"
	if selector.acceptsMaterial(changed, public, qualifier, time.Now()) || selector.acceptsMaterial(proof, public, uuid.NewString(), time.Now()) ||
		selector.acceptsMaterial(proof, public, qualifier, selector.ExpiresAt) {
		t.Fatal("changed revision, reader UID or expired request still validated")
	}
	selector.Material.Challenge = uuid.NewString()
	if selector.acceptsMaterial(proof, public, qualifier, time.Now()) {
		t.Fatal("proof replayed on another challenge")
	}
	for _, field := range []string{`"Password"`, `"DSN"`, `"Values"`, `"PublicCA"`, `"TLSKey"`} {
		if bytes.Contains(ledger.fact.Capture, []byte(field)) {
			t.Fatalf("journaled evidence contains a credential field %s", field)
		}
	}
	// JSON with either non-public values or an additional witness arm is not
	// canonical on the production decoder or admissible on the capture lane.
	withValues := append(bytes.Clone(ledger.fact.Capture[:len(ledger.fact.Capture)-1]), []byte(`,"Values":{"Password":"secret"}}`)...)
	var decoded cnpgKindMaterialEvidence
	if decodeDatabaseOwnerPacket(withValues, &decoded) {
		t.Fatal("credential fields were accepted by the journal codec")
	}
	if (cnpgKindQualificationStateRequest{Action: "publish", Selector: &selector, Claim: ledger.fact.Claim,
		Material: &proof, Metadata: &cnpgKindTLSMetadataProof{}}).allowed(true) {
		t.Fatal("a mixed witness packet was accepted")
	}
}

func TestCNPGKindMaterialPublishedSQLRequiresTheEnrolledCallerAndCapture(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	qualifier, epoch := uuid.NewString(), uuid.NewString()
	order, query, proof := cnpgKindMaterialTestEvidence(t, qualifier, "postgres")
	ns := query.Namespace
	peer := cnpgGuardStatePeer{captureKey: public, epoch: cnpgKindWriterFenceEpoch{Namespace: cnpgAuditNamespaceFile{
		InstallationID: ns.Scope.InstallationID, ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID,
	}}}
	ledger := &cnpgKindMetadataTestStore{epoch: epoch}
	authority := cnpgKindQualificationAuthority{peers: &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{
		AuditEpochUID: epoch, QualifierUID: qualifier,
	}}, store: ledger}
	request := dbordereffect.CNPGPublishedBindingRequest{Order: order, Material: query,
		ProviderPlanDigest: proof.Source.ProviderPlanDigest, ObservationID: uuid.NewString()}
	submit := cnpgKindQualificationStateRequest{Action: "request", Nonce: uuid.NewString(), Selector: &cnpgKindQualificationSelector{
		ExpiresAt: time.Now().UTC().Add(time.Second).Truncate(time.Microsecond),
		Material:  &cnpgKindMaterialQuery{Order: order, Query: query, Challenge: uuid.NewString(), Published: &request},
	}}
	if _, err := authority.exchange(t.Context(), peer, false, cnpgKindReaderURI, submit); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("an unconfigured capture accepted a new SQL request", err)
	}
	authority.peers.profile.MigrationBroker = true
	if _, err := authority.exchange(t.Context(), peer, false, cnpgKindCaptureCaller, submit); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("the verifier identity could request the SQL proof", err)
	}
	capture := func(ctx context.Context, q cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		q.Nonce = uuid.NewString()
		return authority.exchange(ctx, peer, true, qualificationCaptureTargetURI, q)
	}
	probes := 0
	worker := cnpgKindQualificationWorker{ready: func() bool { return true },
		material: func(_ context.Context, selector cnpgKindQualificationSelector) (cnpgKindMaterialEvidence, error) {
			probes++
			if selector.Material == nil || selector.Material.Published == nil || *selector.Material.Published != request {
				t.Fatal("capture did not get the exact SQL request")
			}
			proof.Current.MeasuredAt = time.Now().UTC()
			proof.Source.ObservedAt = proof.Current.MeasuredAt
			proof.Approval.ValidUntil = proof.Current.MeasuredAt.Add(assignmentCNPGMaterialLifetime)
			source := proof.Source
			source.ObservedAt, source.ValidUntil = time.Now().UTC(), selector.ExpiresAt
			role := source.Target.RuntimeRole
			proof.Published = &dbordereffect.CNPGPublishedBindingProof{Request: request, Source: source,
				SQL: dbordereffect.CNPGMaterialSQLIdentity{Database: source.Target.Database, SessionUser: role, CurrentUser: role, Primary: true,
					ServerLeafDERSHA256: source.Target.ServerTrust.RootDERSHA256, ServerTLSValidUntil: proof.Approval.ValidUntil}}
			message, err := cnpgKindMaterialEvidenceMessage(selector, proof)
			if err != nil {
				t.Fatal(err)
			}
			proof.Signature = ed25519.Sign(private, message)
			return proof, nil
		}}
	read := newCNPGKindPublishedBindingReader(func(ctx context.Context, q cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		q.Nonce = uuid.NewString()
		reply, err := authority.exchange(ctx, peer, false, cnpgKindReaderURI, q)
		if err == nil && q.Action == "request" && !worker.step(ctx, capture) {
			t.Fatal("accepted SQL request was missing from the capture journal")
		}
		return reply, err
	}, public, qualifier)
	got, err := read(t.Context(), request)
	if err != nil || proof.Published == nil || got != *proof.Published || probes != 1 {
		t.Fatal("exact signed SQL witness was not read back once", err)
	}
	var selector cnpgKindQualificationSelector
	if err := json.Unmarshal(ledger.fact.Request, &selector); err != nil {
		t.Fatal(err)
	}
	if selector.acceptsMaterial(proof, public, uuid.NewString(), time.Now()) {
		t.Fatal("a replacement qualifier accepted the previous ServiceAccount UID")
	}
	selector.Material.Published.ObservationID = uuid.NewString()
	if selector.acceptsMaterial(proof, public, qualifier, time.Now()) {
		t.Fatal("a fresh observation ID could reuse an older SQL proof")
	}
	for _, field := range []string{`"Password"`, `"DSN"`, `"PublicCA"`, `"TLSKey"`, `"Token"`} {
		if bytes.Contains(ledger.fact.Capture, []byte(field)) {
			t.Fatalf("SQL witness included a credential field %s", field)
		}
	}
}

func TestCNPGKindMaterialPublishedSQLClosesWithTheAssignmentAndServiceAccount(t *testing.T) {
	for _, test := range []string{"live", "expired assignment", "other namespace UID", "replaced qualifier", "outlives assignment", "canceled assignment"} {
		t.Run(test, func(t *testing.T) {
			order, material, initial := cnpgKindMaterialTestEvidence(t, uuid.NewString(), "postgres")
			request := dbordereffect.CNPGPublishedBindingRequest{Order: order, Material: material,
				ProviderPlanDigest: initial.Source.ProviderPlanDigest, ObservationID: uuid.NewString()}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			until := time.Now().Add(time.Second)
			if test == "expired assignment" {
				until = time.Now().Add(-time.Second)
			}
			if test == "other namespace UID" {
				request.Material.Namespace.NamespaceUID = uuid.NewString()
			}
			probes := 0
			read := scopedCNPGPublishedBinding(func(_ context.Context, checked dbordereffect.CNPGPublishedBindingRequest) (dbordereffect.CNPGPublishedBindingProof, error) {
				probes++
				source := initial.Source
				source.ObservedAt = time.Now()
				source.ValidUntil = until
				switch test {
				case "replaced qualifier":
					source.Reader.UID = uuid.NewString()
				case "outlives assignment":
					source.ValidUntil = until.Add(time.Millisecond)
				case "canceled assignment":
					stop()
				}
				role := source.Target.RuntimeRole
				return dbordereffect.CNPGPublishedBindingProof{Request: checked, Source: source,
					SQL: dbordereffect.CNPGMaterialSQLIdentity{Database: source.Target.Database, SessionUser: role, CurrentUser: role, Primary: true,
						ServerLeafDERSHA256: source.Target.ServerTrust.RootDERSHA256, ServerTLSValidUntil: until.Add(time.Second)}}, nil
			}, material.Namespace, initial.Source.Reader, until)
			got, err := read(ctx, request)
			if test == "live" {
				if err != nil || !got.Source.ValidUntil.Equal(until) || probes != 1 {
					t.Fatal("live assignment did not receive its exact proof", err)
				}
				return
			}
			wantProbes := 1
			if test == "expired assignment" || test == "other namespace UID" {
				wantProbes = 0
			}
			if err == nil || probes != wantProbes || got != (dbordereffect.CNPGPublishedBindingProof{}) {
				t.Fatal("an expired or foreign assignment received a SQL proof", err)
			}
		})
	}
}

func cnpgKindMaterialTestEvidence(t *testing.T, qualifier, owner string) (
	dborderowner.EffectOrder, dbordereffect.CNPGMaterialQuery, cnpgKindMaterialEvidence,
) {
	t.Helper()
	ns := dbordereffect.NamespaceTarget{ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString(),
		Scope: dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		}}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: ns.Scope, RequestID: "primary"},
		AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	target, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	if err != nil {
		t.Fatal(err)
	}
	target.DatabaseOwner = owner
	item := func(name string) dbordereffect.CNPGMaterialItem {
		return dbordereffect.CNPGMaterialItem{Name: name, UID: uuid.NewString()}
	}
	revision := func(item dbordereffect.CNPGMaterialItem) dbordereffect.CNPGMaterialRevision {
		return dbordereffect.CNPGMaterialRevision{Item: item, ResourceVersion: "104"}
	}
	q := dbordereffect.CNPGMaterialQuery{Namespace: ns, Cluster: item(target.ClusterName), Database: item(target.DatabaseName),
		RuntimeRole: item(target.RuntimeRoleName), PasswordSecret: target.RuntimeRoleName + "-password",
		CASecret: "iori-cnpg-server-ca", CASecretUID: uuid.NewString(), TLSSecret: item(target.ClusterName + "-server-tls")}
	ca := dbordereffect.CNPGMaterialItem{Name: q.CASecret, UID: q.CASecretUID}
	secret := func(item dbordereffect.CNPGMaterialItem, kind string) dbordereffect.CNPGMaterialSecret {
		return dbordereffect.CNPGMaterialSecret{Revision: revision(item), Namespace: ns.Namespace, Type: kind}
	}
	object := func(item dbordereffect.CNPGMaterialItem) dbordereffect.CNPGMaterialObject {
		return dbordereffect.CNPGMaterialObject{Revision: revision(item), Namespace: ns.Namespace, Generation: 1}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	target.ServerTrust = dbordereffect.CNPGAccountServerTrust{
		CNPGAccountCAEnrollment: dbordereffect.CNPGAccountCAEnrollment{AccountID: ns.Scope.Address.AccountID,
			RootDERSHA256: digest, CASecret: ca,
			CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: uuid.NewString()},
			TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: uuid.NewString()}},
		ServerDNS: target.ClusterName + "-rw." + ns.Namespace + ".svc", TLSSecret: q.TLSSecret,
	}
	password := secret(item(q.PasswordSecret), "kubernetes.io/basic-auth")
	password.Controller, password.ControllerAPIVersion, password.ControllerKind = q.RuntimeRole, "postgresql.cnpg.io/v1", "DatabaseRole"
	current := dbordereffect.CNPGMaterialCurrent{
		Namespace: ns, Reader: dbordereffect.WriterIdentity{Username: dbordereffect.CNPGQualificationActorUsername, UID: qualifier},
		Cluster: dbordereffect.CNPGMaterialCluster{CNPGMaterialObject: object(q.Cluster), Ready: true, ReadyGeneration: 1,
			Primary: target.ClusterName + "-1", SpecServerCASecret: q.CASecret, ServerCASecret: q.CASecret,
			SpecServerTLSSecret: q.TLSSecret.Name, ServerTLSSecret: q.TLSSecret.Name},
		Database: dbordereffect.CNPGMaterialDatabase{CNPGMaterialObject: object(q.Database), ClusterName: target.ClusterName,
			Name: target.Database, Owner: owner, Applied: true, ObservedGeneration: 1},
		RuntimeRole: dbordereffect.CNPGMaterialRole{CNPGMaterialObject: object(q.RuntimeRole), ClusterName: target.ClusterName,
			Name: target.RuntimeRole, Login: true, Applied: true, Generated: true, ObservedGeneration: 1,
			PasswordSecret: q.PasswordSecret, PasswordVersion: password.Revision.ResourceVersion},
		PasswordSecret: password, CASecret: secret(ca, "Opaque"), TLSSecret: secret(q.TLSSecret, "kubernetes.io/tls"), MeasuredAt: time.Now().UTC(),
	}
	source, err := current.SourceProof(order, digest, target, q)
	if err != nil {
		t.Fatal(err)
	}
	return order, q, cnpgKindMaterialEvidence{Current: current, Source: source, Approval: dbordereffect.CNPGMaterialWriterApproval{
		ValidUntil: current.MeasuredAt.Add(10 * time.Second), AccountPKI: source.AccountPKIWriters(),
	}}
}
