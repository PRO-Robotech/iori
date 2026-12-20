//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestAssignmentDatabaseOpenBaoV2GrantFencesAcceptedAndPublishedOrders(t *testing.T) {
	report := newKubernetesReportFixture(t)
	report.reportCurrent()
	receipt := report.readback.Receipt
	binding := report.owner.session.Binding
	sessions := report.owner.workload.databaseWriterSessions
	sessions.enrollments = report.owner.workload.databaseEnrollments
	f := newNativeProviderSourceFixture(t)
	f.session.Scope = receipt.Scope
	f.session.TargetID = sessions.enrollments.targetID
	f.session.Vault = vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: receipt.Namespace,
		KVMount: receipt.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth}
	directory, transport, _, _, _ := publicationDirectoryTLS(t, f, sessions)
	identity, err := tls.LoadX509KeyPair(directory.Provider.Listen.CertificateFile, directory.Provider.Listen.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	transport.PeerSPKISHA256 = sha256.Sum256(identity.Leaf.RawSubjectPublicKeyInfo)

	publication := publicationDirectoryObservation(f)
	pin := databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor}
	publication.AssignmentGeneration, publication.AssignmentRevision = binding.Generation, binding.Revision
	publication.WorkloadServiceAccountID, publication.WorkloadClientID = binding.ServiceAccountID, binding.ClientID
	publication.WALGeneration, publication.ServerSPKISHA256 = report.owner.session.Approval.Generation, report.readback.OpenBaoServerSPKISHA256
	publication.Publication.Enrollment = pin
	order := dborderowner.EffectOrder{Key: publication.Publication.Key, AttemptID: publication.Publication.AttemptID, DecisionID: publication.DecisionID}
	digest := "sha256:" + strings.Repeat("a", 64)
	accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
		Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID, Class: spec.DatabaseClassPostgresSmall,
		AssignmentGeneration: binding.Generation, SpecRevision: binding.Revision, ControllerSubjectID: "service_account:controller",
		SpecDigest: digest, ProtectedTargetsDigest: digest,
	}, AcceptedAt: time.Now().Add(-time.Minute).UTC(), EvidenceDigest: digest}
	initial := dborderbridge.NativeInitialBindingObservation{Accepted: accepted, Binding: publication.Publication.Binding,
		Vault: f.session.Vault, ServerSPKISHA256: publication.ServerSPKISHA256, Enrollment: pin, AssignmentID: f.session.TargetID,
		AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision, WorkloadServiceAccountID: binding.ServiceAccountID,
		WorkloadClientID: binding.ClientID, WALGeneration: publication.WALGeneration}
	var published atomic.Bool
	session, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	release, err := sessions.registerOwner(session, f.session,
		func(ctx context.Context, key dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if !published.Load() || key != order.Key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrUnavailable
			}
			now := time.Now().UTC()
			result := publication
			result.ObservedAt, result.ValidUntil = now, now.Add(dborderowner.DatabaseProviderProbeLifetime)
			return result, ctx.Err()
		},
		func(ctx context.Context, key dborderowner.Key) (dborderbridge.NativeInitialBindingObservation, error) {
			if published.Load() || key != order.Key {
				return dborderbridge.NativeInitialBindingObservation{}, dborderowner.ErrUnavailable
			}
			now := time.Now().UTC()
			result := initial
			result.ObservedAt, result.ValidUntil = now, now.Add(dborderowner.DatabaseProviderProbeLifetime)
			return result, ctx.Err()
		},
		nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	target := kindidentity.DatabaseCurrentBindingTarget{Order: order, Vault: initial.Vault, Binding: initial.Binding, Enrollment: pin,
		ServerSPKI: initial.ServerSPKISHA256}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	const purpose = kindidentity.DatabaseCurrentBindingValues
	actorUID := uuid.NewString()
	authority := assignmentOpenBaoV2Authority{server: target.ServerSPKI, installation: target.Order.Key.Scope.InstallationID, grant: private,
		directory: transport, verify: func(_ context.Context, got kindidentity.DatabaseCurrentBindingTarget,
			use kindidentity.DatabaseCurrentBindingPurpose, assignment kindidentity.DatabaseEnrollmentConfirmation,
		) error {
			if got != target || use != purpose || assignment.WALGeneration != publication.WALGeneration {
				return dborderowner.ErrDenied
			}
			return nil
		}}
	request := func() assignmentOpenBaoV2GrantRequest {
		return assignmentOpenBaoV2GrantRequest{ID: uuid.NewString(), ObservationID: uuid.NewString(), ActorUID: actorUID, Receipt: receipt, Target: target,
			Purpose: purpose, Probe: dbordereffect.OpenBaoVersionOne}
	}
	check := func() assignmentOpenBaoV2Grant {
		t.Helper()
		grant, err := authority.authorize(t.Context(), request())
		if err != nil || !grant.verify(public, time.Now()) {
			t.Fatalf("live accepted order did not authorize current read: published=%t err=%v", published.Load(), err)
		}
		if ack, err := authority.revalidate(t.Context(), grant); err != nil || ack.ID != grant.Request.ID {
			t.Fatalf("the current read could not be revalidated: %v", err)
		}
		return grant
	}
	before := check()
	published.Store(true)
	after := check()
	if before.WriterSessionID != after.WriterSessionID || before.AssignmentSHA256 != after.AssignmentSHA256 {
		t.Fatal("publication changed the authorization for the same confirmed binding")
	}
	for _, change := range []func(*kindidentity.DatabaseCurrentBindingTarget){
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Order.DecisionID = uuid.NewString() },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Order.AttemptID = uuid.NewString() },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.ServerSPKI[0] ^= 1 },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Enrollment.NamespaceID = "elsewhere" },
	} {
		substituted := request()
		change(&substituted.Target)
		if got, err := authority.authorize(t.Context(), substituted); err == nil || len(got.Proof) != 0 {
			t.Fatal("the authority signed a substituted current binding target")
		}
	}
	logins := 0
	consumer := newAssignmentOpenBaoV2GrantConsumer(purpose, authority.installation, authority.server, public,
		func(_ context.Context, got kindidentity.DatabaseCurrentBindingTarget, uid string, until time.Time) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			logins++
			if got != target || uid != actorUID {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: "fixture", ExpiresAt: until}, nil
		})
	substituted := after
	substituted.Request.ActorUID = uuid.NewString()
	if _, err := consumer.credential(t.Context(), substituted); !errors.Is(err, dborderowner.ErrDenied) || logins != 0 {
		t.Fatalf("a substituted actor reached the native login: %v", err)
	}
	if _, err := consumer.credential(t.Context(), after); err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.credential(t.Context(), after); !errors.Is(err, dborderowner.ErrDenied) || logins != 1 {
		t.Fatalf("an authority reused a grant: %v", err)
	}
	release()
	if _, err := authority.revalidate(t.Context(), after); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("the previous writer still authorized the credential: %v", err)
	}
}
