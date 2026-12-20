//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestInitialDatabaseBindingDirectoryRequiresReportAndActiveWriter(t *testing.T) {
	report := newKubernetesReportFixture(t)
	report.reportCurrent()
	r := report.readback.Receipt
	sessions := report.owner.workload.databaseWriterSessions
	sessions.enrollments = report.owner.workload.databaseEnrollments
	binding := report.owner.session.Binding
	f := newNativeProviderSourceFixture(t)
	f.session.Scope = r.Scope
	f.session.Vault = vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: r.Namespace, KVMount: r.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth}
	f.session.TargetID = sessions.enrollments.targetID
	cfg, transport, metadata, admission, impostor := publicationDirectoryTLS(t, f, sessions)
	listener := cfg.Provider.Listen
	server, err := tls.LoadX509KeyPair(listener.CertificateFile, listener.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	transport.PeerSPKISHA256 = sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)
	p := publicationDirectoryObservation(f).Publication
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(r)
	if err != nil {
		t.Fatal(err)
	}
	request := kindidentity.BaoDatabaseInitialBindingRequest{Version: 1, Nonce: uuid.NewString(), Key: p.Key, Generation: r.Generation, ReceiptSHA256: digest}
	body, err := json.Marshal(request)
	if err != nil || !request.Valid() {
		t.Fatalf("invalid request: %v", err)
	}
	client := publicationRawClient(t, transport, kindidentity.BaoDatabaseInitialBindingPath)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	reject := func(raw []byte) {
		t.Helper()
		if wire, err := client.Post(ctx, raw); err == nil || len(wire) > 0 {
			t.Fatal("unconfirmed read returned data")
		}
	}
	reject(body)
	sourceDigest := "sha256:" + strings.Repeat("a", 64)
	accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
		Key: p.Key, AttemptID: uuid.NewString(), DecisionID: uuid.NewString(), Class: spec.DatabaseClassPostgresSmall,
		AssignmentGeneration: binding.Generation, SpecRevision: binding.Revision, ControllerSubjectID: "service_account:controller",
		SpecDigest: sourceDigest, ProtectedTargetsDigest: sourceDigest,
	}, AcceptedAt: time.Now().Add(-time.Minute).UTC(), EvidenceDigest: sourceDigest}
	observed := dborderbridge.NativeInitialBindingObservation{
		Accepted: accepted, Binding: p.Binding, Vault: f.session.Vault, ServerSPKISHA256: report.readback.OpenBaoServerSPKISHA256,
		Enrollment:   databaseidentity.OpenBaoEnrollment{Generation: r.Generation, NamespaceID: r.NamespaceID, MountAccessor: r.BindingAccessor},
		AssignmentID: f.session.TargetID, AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision,
		WorkloadServiceAccountID: binding.ServiceAccountID, WorkloadClientID: binding.ClientID,
		WALGeneration: report.owner.session.Approval.Generation,
	}
	register := func(fact dborderbridge.NativeInitialBindingObservation) func() {
		t.Helper()
		release, err := sessions.registerOwner(ctx, f.session, func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			return dborderbridge.NativePublicationObservation{}, dborderowner.ErrUnavailable
		}, func(read context.Context, key dborderowner.Key) (dborderbridge.NativeInitialBindingObservation, error) {
			if key != request.Key {
				return dborderbridge.NativeInitialBindingObservation{}, dborderowner.ErrDenied
			}
			got := fact
			got.ObservedAt = time.Now().UTC()
			got.ValidUntil = got.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime)
			return got, read.Err()
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	release := register(observed)
	defer release()
	verify := func() string {
		t.Helper()
		started := time.Now()
		wire, err := client.Post(ctx, body)
		var reply kindidentity.BaoDatabaseInitialBindingResponse
		if err != nil || !kindidentity.DecodeBaoDatabaseInitialBindingPacket(wire, &reply) || !reply.Valid(request, started, time.Now()) ||
			reply.Confirmation.Enrollment.Order != accepted || reply.Confirmation.Enrollment.Binding != p.Binding || reply.ServerSPKISHA256 != observed.ServerSPKISHA256 {
			t.Fatalf("lost initial binding on the authenticated connection: %v, bytes=%d", err, len(wire))
		}
		other := request
		other.Nonce = uuid.NewString()
		if reply.Valid(other, started, time.Now()) {
			t.Fatal("replayed a different request")
		}
		return reply.Confirmation.WriterSessionID
	}
	first := verify()
	current, err := sessions.enrollments.reports.Read(ctx, r.Scope, r.Generation)
	if err != nil {
		t.Fatal(err)
	}
	local, err := sessions.initialBindingSource(current)
	if err != nil {
		t.Fatal(err)
	}
	checkLocal := func(want string) {
		t.Helper()
		got, err := local(ctx, request.Key)
		if want == "" {
			if err == nil || got != (kindidentity.DatabaseInitialBindingConfirmation{}) {
				t.Fatal("local issuer observed an unconfirmed writer")
			}
			return
		}
		if err != nil || got.WriterSessionID != want || got.Enrollment.Order != accepted || got.Enrollment.Binding != p.Binding {
			t.Fatalf("local issuer lost the exact writer or admission: %v", err)
		}
	}
	checkLocal(first)
	for _, edit := range []func(*DatabaseEnrollmentReportReadback){
		func(v *DatabaseEnrollmentReportReadback) { v.Assignment.AssignmentRevision++ },
		func(v *DatabaseEnrollmentReportReadback) { v.OpenBaoServerSPKISHA256[0] ^= 1 },
		func(v *DatabaseEnrollmentReportReadback) { v.Receipt.NamespaceID = "another" },
	} {
		another := current.clone()
		edit(&another)
		wrong, err := sessions.initialBindingSource(another)
		if err == nil {
			if got, err := wrong(ctx, request.Key); err == nil || got != (kindidentity.DatabaseInitialBindingConfirmation{}) {
				t.Fatal("wrong report authorized the local issuer")
			}
		}
	}
	check := func(receipt kindidentity.DatabaseEnrollmentReceipt, pin [32]byte, prefix string, want bool) {
		t.Helper()
		read, err := kindidentity.NewBaoDatabaseInitialBindingClient(receipt, transport, pin, databaseOpenBaoOrigin, prefix)
		if err != nil {
			t.Fatal(err)
		}
		confirmed, err := read(ctx, request.Key)
		if !want {
			if err == nil || confirmed != (kindidentity.DatabaseInitialBindingConfirmation{}) {
				t.Fatal("the client accepted another server, enrollment or route")
			}
			return
		}
		if err != nil || confirmed.WriterSessionID != first || confirmed.Enrollment.Binding != p.Binding || confirmed.Enrollment.Order != accepted {
			t.Fatalf("the registered client did not receive the original binding: %v", err)
		}
	}
	prefix := r.BindingMount + "/data/orders"
	check(r, observed.ServerSPKISHA256, prefix, true)
	badPin := observed.ServerSPKISHA256
	badPin[0] ^= 1
	check(r, badPin, prefix, false)
	check(r, observed.ServerSPKISHA256, prefix+"/another", false)
	foreign := r
	foreign.NamespaceID = "other-namespace"
	check(foreign, observed.ServerSPKISHA256, prefix, false)
	reject(append(append([]byte{}, body...), ' '))
	for _, bad := range []func(*kindidentity.BaoDatabaseInitialBindingRequest){
		func(x *kindidentity.BaoDatabaseInitialBindingRequest) { x.ReceiptSHA256[0] ^= 1 },
		func(x *kindidentity.BaoDatabaseInitialBindingRequest) { x.Generation = uuid.NewString() },
		func(x *kindidentity.BaoDatabaseInitialBindingRequest) { x.Key.Scope.Address.AccountID = "foreign" },
		func(x *kindidentity.BaoDatabaseInitialBindingRequest) { x.Key.RequestID = "other" },
	} {
		altered := request
		bad(&altered)
		raw, _ := json.Marshal(altered)
		reject(raw)
	}
	for _, peer := range []ownerhttp.Config{metadata, admission, impostor} {
		wrong := publicationRawClient(t, peer, kindidentity.BaoDatabaseInitialBindingPath)
		if _, err := wrong.Post(ctx, body); err == nil {
			t.Fatal("neighboring controller reached the initial binding directory")
		}
	}
	release()
	checkLocal("")
	reject(body)
	for _, edit := range []func(*dborderbridge.NativeInitialBindingObservation){
		func(v *dborderbridge.NativeInitialBindingObservation) { v.WALGeneration++ },
		func(v *dborderbridge.NativeInitialBindingObservation) { v.AssignmentRevision++ },
		func(v *dborderbridge.NativeInitialBindingObservation) {
			v.WorkloadServiceAccountID = "sva00000000000000009"
		},
		func(v *dborderbridge.NativeInitialBindingObservation) { v.ServerSPKISHA256[0] ^= 1 },
		func(v *dborderbridge.NativeInitialBindingObservation) { v.Enrollment.MountAccessor = "kv_other" },
	} {
		altered := observed
		edit(&altered)
		withdraw := register(altered)
		checkLocal("")
		reject(body)
		withdraw()
	}
	release = register(observed)
	defer release()
	second := verify()
	checkLocal(second)
	if second == first {
		t.Fatal("replacement reused a writer session")
	}
}
