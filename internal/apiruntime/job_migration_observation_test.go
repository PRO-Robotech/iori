// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func TestMigrationJobObservationHTTPS(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{
		AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	lease, permit, key := testMigrationPublicationPermit(t, scope)
	target := permit.Approval.Target
	digest := target.Job.ImageDigest
	witness := workloadfederation.JobMigrationWitness{
		Selection: workloaddelivery.JobMigrationSelection{DecisionID: lease.Key.DecisionID, ApprovalDigest: lease.Key.ApprovalDigest},
		Run: jobledger.ActiveRunQuery{Gate: target.Job.Gate, Key: target.Job.Key, JobUID: lease.Key.JobUID,
			DefinitionDigest: target.Job.DefinitionDigest, ChangeDigest: digest,
			Slot: jobledger.Slot{ClusterID: "iori-kind", Namespace: scope.Address.AccountID,
				NamespaceUID: uuid.NewString(), Name: jobledger.JobName(target.Job.Key)}},
		Pod: workloadfederation.ApprovalQuery{PodName: "migration-pod", PodUID: lease.Key.PodUID, ProfileID: "profile",
			LaunchPlanDigest: digest, MaterialDigest: digest},
		ServiceAccountUID: uuid.NewString(), AuditID: uuid.NewString(), SpecDigest: target.Job.SpecDigest,
		ImageDigest: target.Job.ImageDigest, TemplateDigest: digest,
	}
	handoff := workloadfederation.JobMigrationHandoff{Witness: witness, AttemptID: uuid.NewString(),
		Prepare:    jobissuance.Receipt{Digest: digest, RecordedAt: time.Now().UTC().Truncate(time.Microsecond)},
		ValidUntil: time.Now().UTC().Add(dborderowner.DatabaseProviderProbeLifetime).Truncate(time.Microsecond)}
	logical := kindidentity.JobMigrationObservationRequest{Handoff: handoff, Deadline: handoff.ValidUntil}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(key,
		func(context.Context, string, jobledger.Key, dborderowner.EffectOrder, string) (dbordereffect.CNPGMigrationState, error) {
			now := time.Now().UTC()
			return dbordereffect.CNPGMigrationState{Target: target, ServerLeafDERSHA256: digest,
				ObservedAt: now, FreshUntil: now.Add(time.Second), ValidUntil: lease.ExpiresAt}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	broker, err := dbordereffect.NewCNPGMigrationBroker(verifier,
		func(context.Context, jobledger.Key, dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
			return logical.Witness(), nil
		},
		func(context.Context, dbordereffect.CNPGMigrationDatabase) (dbordereffect.CNPGMigrationMachineTLS, error) {
			t.Error("public observation requested a private broker key")
			return dbordereffect.CNPGMigrationMachineTLS{}, dborderowner.ErrDenied
		})
	if err != nil {
		t.Fatal(err)
	}
	lease.Key, err = broker.Prepare(t.Context(), permit.Approval, permit.Signature, logical.Witness().Pod)
	if err != nil {
		t.Fatal(err)
	}
	record := dbordereffect.CNPGMigrationLeaseRecord{Request: lease, Phase: dbordereffect.CNPGMigrationReserved, Version: 1}
	var revoked atomic.Bool
	journal := &migrationJobObservationTestJournal{}

	ca := newEnrollmentTestCertificate(t, nil, "", 1, nil)
	serving := newEnrollmentTestCertificate(t, &ca, kindidentity.DatabaseEnrollmentDirectoryServerURI, 2, nil)
	holder := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindWriterGuardReaderURI, 3, nil)
	proxy := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindQualificationVerifierURI, 4, nil)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.TLSConfig = &tls.Config{Certificates: []tls.Certificate{serving}, ClientCAs: runtimeRoots(ca),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	migrationJobObservationAuthority{
		journal: journal, approval: key, slots: make(chan struct{}, 4),
		lease: func(_ context.Context, asked dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
			if asked != record.Request {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
			}
			current := record
			if revoked.Load() {
				current.Version++
				current.Phase = dbordereffect.CNPGMigrationClosing
			}
			return current, nil
		},
		peer: func(_ context.Context, state *tls.ConnectionState) (bool, error) {
			switch sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) {
			case sha256.Sum256(holder.Leaf.RawSubjectPublicKeyInfo):
				return true, nil
			case sha256.Sum256(proxy.Leaf.RawSubjectPublicKeyInfo):
				return false, nil
			default:
				return false, dborderowner.ErrDenied
			}
		},
	}.mount(server.Config)
	server.Listener = tls.NewListener(server.Listener, server.Config.TLSConfig)
	server.Start()
	t.Cleanup(server.Close)
	client := func(c tls.Certificate, path string) *ownerhttp.Client {
		t.Helper()
		rpc, err := ownerhttp.New(ownerhttp.Config{Origin: "https://" + server.Listener.Addr().String(),
			PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI, PeerSPKISHA256: sha256.Sum256(serving.Leaf.RawSubjectPublicKeyInfo),
			RootCAs: runtimeRoots(ca), ClientCertificate: c, Path: path, Timeout: dborderowner.DatabaseProviderProbeLifetime,
			RequestLimit: kindidentity.JobMigrationObservationLimit, ResponseLimit: kindidentity.JobMigrationObservationLimit})
		if err != nil {
			t.Fatal(err)
		}
		return rpc
	}
	for _, wrong := range []*ownerhttp.Client{
		client(holder, kindidentity.JobMigrationObservationClaimPath), client(holder, kindidentity.JobMigrationObservationCompletePath),
		client(proxy, kindidentity.JobMigrationObservationPath),
	} {
		if _, status, err := wrong.PostStatus(t.Context(), []byte("{}")); err != nil || status != http.StatusForbidden {
			t.Fatalf("peer crossed its route: %d %v", status, err)
		}
	}
	worker, claim := uuid.NewString(), client(proxy, kindidentity.JobMigrationObservationClaimPath)
	read, finish := client(holder, kindidentity.JobMigrationObservationPath), client(proxy, kindidentity.JobMigrationObservationCompletePath)
	wait, stop := context.WithDeadline(t.Context(), handoff.ValidUntil)
	defer stop()
	type observed struct {
		witness dbordereffect.CNPGMigrationJobWitness
		err     error
	}
	holderRead := make(chan observed, 1)
	go func() {
		witness, err := kindidentity.ReadMigrationJobObservation(wait, read, record, handoff, permit)
		holderRead <- observed{witness, err}
	}()
	var request *kindidentity.JobMigrationObservationRequest
	for wait.Err() == nil && request == nil {
		request, err = kindidentity.ClaimMigrationJobObservation(wait, claim, worker)
		if err != nil {
			break
		}
		if request == nil {
			select {
			case <-wait.Done():
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	if err != nil || request == nil || request.Handoff.Witness != witness || request.Lease != record {
		t.Fatalf("proxy did not recover the admitted Job intent: %v", err)
	}
	got := request.Witness()
	result := kindidentity.JobMigrationObservationResult{Nonce: request.Nonce, Worker: worker, Witness: &got,
		ObservedAt: time.Now().UTC().Truncate(time.Microsecond), ValidUntil: request.Deadline}
	other := got
	other.Pod.UID = uuid.NewString()
	if err := kindidentity.CompleteMigrationJobObservation(wait, finish, *request, kindidentity.JobMigrationObservationResult{
		Nonce: request.Nonce, Worker: worker, Witness: &other, ObservedAt: result.ObservedAt, ValidUntil: request.Deadline}); err == nil {
		t.Fatal("another Pod completed the request")
	}
	if err := kindidentity.CompleteMigrationJobObservation(wait, finish, *request, result); err != nil {
		t.Fatal(err)
	}
	if readback := <-holderRead; readback.err != nil || readback.witness != got {
		t.Fatal("holder could not read the exact live Job", readback.err)
	}
	journal.mu.Lock()
	journal.afterRead = func() { revoked.Store(true) }
	journal.mu.Unlock()
	wire, err := json.Marshal(kindidentity.JobMigrationObservationPacket{Request: *request, Permit: permit})
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := read.PostStatus(wait, wire); err != nil || status != http.StatusForbidden {
		t.Fatalf("lease changed during the readback and still returned a Job observation: %d %v", status, err)
	}
	if !revoked.Load() {
		t.Fatal("readback did not reach the concurrent lease change")
	}
}

type migrationJobObservationTestJournal struct {
	mu        sync.Mutex
	row       store.MigrationJobObservationRecord
	afterRead func()
}

func (j *migrationJobObservationTestJournal) Submit(_ context.Context, r store.MigrationJobObservationRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.row.Nonce != "" || bytes.Contains(r.Request, []byte(`"permit"`)) || bytes.Contains(r.Request, []byte(`"Signature"`)) {
		return store.ErrMigrationJobObservationConflict
	}
	j.row = r
	return nil
}

func (j *migrationJobObservationTestJournal) Read(_ context.Context, nonce string) (*store.MigrationJobObservationRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.row.Nonce != nonce {
		return nil, nil
	}
	out := j.row
	if j.afterRead != nil {
		j.afterRead()
	}
	return &out, nil
}

func (j *migrationJobObservationTestJournal) Claim(_ context.Context, worker string) (*store.MigrationJobObservationRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.row.Nonce == "" || (j.row.Worker != "" && j.row.Worker != worker) || len(j.row.Result) != 0 {
		return nil, nil
	}
	j.row.Worker, j.row.ClaimedAt = worker, time.Now().UTC().Truncate(time.Microsecond)
	out := j.row
	return &out, nil
}

func (j *migrationJobObservationTestJournal) Complete(_ context.Context, r store.MigrationJobObservationRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.row.Nonce != r.Nonce || j.row.Worker != r.Worker || !bytes.Equal(j.row.Request, r.Request) {
		return store.ErrMigrationJobObservationConflict
	}
	j.row.Result, j.row.ValidUntil = r.Result, r.ValidUntil
	return nil
}
