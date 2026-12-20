// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGMigrationPublicationHTTPS(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{
		AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	lease, permit, key := testMigrationPublicationPermit(t, scope)
	generation := uuid.NewString()
	target := enrollmentDirectoryTarget(t, scope.Address)
	var retired atomic.Bool
	var locked sync.Mutex
	var stored store.DatabasePublicationRead
	directory := &databaseEnrollmentAuthority{
		installation: scope.InstallationID, controller: "service_account:sva00000000000000003",
		workload: dborderbridge.InstallationWorkloadTarget{TargetID: "workload", ComponentID: "web", RequiredPlatforms: []string{"linux/amd64"}},
		cluster:  "iori-kind", audience: target.LiveWorkloadIdentity.Audience, slots: make(chan struct{}, 4),
		directory: &testEnrollmentReader{scope: scope, generation: generation},
		target: func(_ context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
			if address != scope.Address {
				return nil, dborderowner.ErrDenied
			}
			return target, nil
		},
		migrationReads: func(_ context.Context, asked dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
			if asked != lease {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
			}
			phase := dbordereffect.CNPGMigrationReserved
			if retired.Load() {
				phase = dbordereffect.CNPGMigrationClosing
			}
			return dbordereffect.CNPGMigrationLeaseRecord{Request: lease, Version: 1, Phase: phase}, nil
		},
		publicationReads: databasePublicationReadStorage{
			submit: func(_ context.Context, record store.DatabasePublicationRead) error {
				locked.Lock()
				defer locked.Unlock()
				if stored.Nonce != "" {
					return store.ErrDatabasePublicationReadConflict
				}
				if bytes.Contains(record.Request, []byte(`"permit"`)) || bytes.Contains(record.Request, []byte(`"Signature"`)) {
					t.Error("the human signature reached persistent publication storage")
				}
				stored = record
				return nil
			},
			read: func(_ context.Context, asked dborderowner.Scope, nonce string) (*store.DatabasePublicationRead, error) {
				locked.Lock()
				defer locked.Unlock()
				if asked != scope || stored.Nonce != nonce {
					return nil, nil
				}
				copy := stored
				return &copy, nil
			},
			claim: func(_ context.Context, asked dborderowner.Scope, holder string) (*store.DatabasePublicationRead, error) {
				locked.Lock()
				defer locked.Unlock()
				if asked != scope || stored.Nonce == "" || stored.Holder != "" {
					return nil, nil
				}
				stored.Holder, stored.ClaimedAt = holder, time.Now().UTC()
				copy := stored
				return &copy, nil
			},
			complete: func(_ context.Context, record store.DatabasePublicationRead) error {
				locked.Lock()
				defer locked.Unlock()
				stored = record
				return nil
			},
		},
	}

	ca := newEnrollmentTestCertificate(t, nil, "", 1, nil)
	serving := newEnrollmentTestCertificate(t, &ca, kindidentity.DatabaseEnrollmentDirectoryServerURI, 2, nil)
	holder := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindWriterGuardReaderURI, 3, nil)
	proxy := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindQualificationVerifierURI, 4, nil)
	writer := newEnrollmentTestCertificate(t, &ca, kindidentity.DatabaseWriterDirectoryClientURI, 5, nil)
	sibling := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindWriterGuardReaderURI, 6, nil)
	directory.writerSPKI = sha256.Sum256(writer.Leaf.RawSubjectPublicKeyInfo)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.TLSConfig = &tls.Config{Certificates: []tls.Certificate{serving}, ClientCAs: runtimeRoots(ca),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	directory.mount(server.Config)
	authority := cnpgMigrationPublicationAuthority{
		directory: directory, approval: key, slots: make(chan struct{}, 4),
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
	}
	authority.mount(server.Config)
	server.Listener = tls.NewListener(server.Listener, server.Config.TLSConfig)
	server.Start()
	t.Cleanup(server.Close)
	transport := ownerhttp.Config{Origin: "https://" + server.Listener.Addr().String(), PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI,
		PeerSPKISHA256: sha256.Sum256(serving.Leaf.RawSubjectPublicKeyInfo), RootCAs: runtimeRoots(ca),
		Path: kindidentity.DatabaseMigrationPublicationReadPath, RequestLimit: kindidentity.DatabasePublicationReadLimit,
		ResponseLimit: kindidentity.DatabasePublicationReadLimit, Timeout: dborderowner.DatabaseProviderProbeLifetime}
	client := func(cert tls.Certificate) *ownerhttp.Client {
		t.Helper()
		transport := transport
		transport.ClientCertificate = cert
		out, err := ownerhttp.New(transport)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	post := func(rpc *ownerhttp.Client, packet kindidentity.DatabaseMigrationReadPacket, want int) kindidentity.DatabasePublicationReadResponse {
		t.Helper()
		wire, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		raw, status, err := rpc.PostStatus(t.Context(), wire)
		if status != want || err != nil {
			t.Fatalf("migration read HTTP %d, want %d: %v", status, want, err)
		}
		var reply kindidentity.DatabasePublicationReadResponse
		if status == http.StatusOK && json.Unmarshal(raw, &reply) != nil {
			t.Fatal("invalid migration reply")
		}
		return reply
	}
	now := time.Now().UTC()
	db := lease.Key.Database
	request := kindidentity.DatabasePublicationReadRequest{Version: 1, Nonce: uuid.NewString(), Kind: "migration", Key: db.Order.Key,
		DecisionID: db.Order.DecisionID, StartedAt: now, Deadline: now.Add(dborderowner.DatabaseProviderProbeLifetime),
		Migration: &kindidentity.DatabaseMigrationReadSelector{AttemptID: db.Order.AttemptID, Subject: permit.Approval.SubjectID,
			RegisteredVersion: db.RegisteredVersion, Lease: &lease}}
	packet := kindidentity.DatabaseMigrationReadPacket{Request: request, Permit: &permit}
	holderClient, proxyClient := client(holder), client(proxy)
	post(client(sibling), packet, http.StatusForbidden)
	post(proxyClient, packet, http.StatusForbidden)
	missing := packet
	missing.Permit = nil
	post(holderClient, missing, http.StatusForbidden)
	changed := permit
	changed.Signature = bytes.Clone(permit.Signature)
	changed.Signature[0] ^= 1
	post(holderClient, kindidentity.DatabaseMigrationReadPacket{Request: request, Permit: &changed}, http.StatusForbidden)
	if got := post(holderClient, packet, http.StatusOK); got.Result != nil {
		t.Fatal("unclaimed request produced a proof")
	}

	transport.ClientCertificate, transport.Path = writer, ""
	pull, finish, err := kindidentity.NewDatabasePublicationReader(scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	session := uuid.NewString()
	claim, err := pull(t.Context(), scope, session)
	if err != nil || claim == nil || claim.Assignment.EnrollmentGeneration != generation || claim.Request.MigrationOrder() != db.Order {
		t.Fatalf("the scoped writer could not recover the exact request: %v", err)
	}
	stamp := time.Now().UTC()
	assignment := claim.Assignment
	assignment.ObservedAt = stamp
	fact := kindidentity.DatabaseMigrationReadObservation{
		Fact: &dborderbridge.NativeMigrationDatabaseObservation{Database: db, ServerLeafDERSHA256: db.SourceDigest,
			ObservedAt: stamp, FreshUntil: assignment.ValidUntil, ValidUntil: lease.ExpiresAt},
		Assignment: assignment,
	}
	result := kindidentity.DatabasePublicationReadResult{WriterSessionID: session, Migration: &fact}
	foreign := fact
	otherFact := *foreign.Fact
	foreign.Fact = &otherFact
	foreign.Fact.Database.Resources.DatabaseUID = uuid.NewString()
	if finish(t.Context(), request, kindidentity.DatabasePublicationReadResult{WriterSessionID: session, Migration: &foreign}) == nil {
		t.Fatal("different PostgreSQL Database UID completed the request")
	}
	if err := finish(t.Context(), request, result); err != nil {
		t.Fatal(err)
	}
	got := post(holderClient, packet, http.StatusOK).Result
	if got == nil || got.Migration == nil || got.Migration.Fact == nil || *got.Migration.Fact != *fact.Fact {
		t.Fatal("holder did not obtain the exact public database proof")
	}
	retired.Store(true)
	post(holderClient, packet, http.StatusForbidden)

	locked.Lock()
	stored = store.DatabasePublicationRead{}
	locked.Unlock()
	request.Nonce, request.StartedAt = uuid.NewString(), time.Now().UTC()
	request.Deadline, request.Migration.Lease = request.StartedAt.Add(dborderowner.DatabaseProviderProbeLifetime), nil
	packet = kindidentity.DatabaseMigrationReadPacket{Request: request}
	post(proxyClient, packet, http.StatusOK)
	claim, err = pull(t.Context(), scope, session)
	if err != nil || claim == nil || claim.Request.Migration.Lease != nil {
		t.Fatalf("proxy read did not use the ordinary migration selector: %v", err)
	}
	assignment = claim.Assignment
	assignment.ObservedAt = time.Now().UTC()
	if err := finish(t.Context(), request, kindidentity.DatabasePublicationReadResult{WriterSessionID: session,
		Migration: &kindidentity.DatabaseMigrationReadObservation{Denied: true, Assignment: assignment}}); err != nil {
		t.Fatal(err)
	}
	got = post(proxyClient, packet, http.StatusOK).Result
	if got == nil || got.Migration == nil || !got.Migration.Denied || got.Migration.Fact != nil {
		t.Fatal("definitive denial was lost or mixed with an observation")
	}
}

func testMigrationPublicationPermit(t *testing.T, scope dborderowner.Scope) (dbordereffect.CNPGMigrationLeaseRequest,
	dbordereffect.CNPGMigrationApprovalReceipt, ed25519.PublicKey,
) {
	t.Helper()
	a := scope.Address
	digest := "sha256:" + strings.Repeat("a", 64)
	now := time.Now().UTC().Truncate(time.Second)
	target := dbordereffect.CNPGMigrationTarget{Database: dbordereffect.CNPGMigrationDatabase{
		Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"},
			AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Namespace:         dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString()},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "primary"),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Second)), SourceRevision: "1", SourceDigest: digest, ProviderPlanDigest: digest,
	}}
	target.Database.Resources = dborderowner.Resources{ClusterID: target.Database.Namespace.ClusterID, NamespaceUID: target.Database.Namespace.NamespaceUID,
		DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()}
	a.EnvironmentID = "ien-00000000000000002"
	target.Job = dbordereffect.CNPGMigrationJob{
		Key: jobledger.Key{InstallationID: scope.InstallationID, Address: a, ComponentID: "migrate", RunKey: "migration-1"},
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, OwnerID: "native-jobs", TargetID: "native-jobs", Address: a},
			ControllerID: "sva00000000000000003", Open: true, Pair: jobledger.Pair{Generation: 1, Revision: 1, TargetsDigest: digest}},
		SpecDigest: digest, DefinitionDigest: digest, ImageDigest: digest,
	}
	approval := dbordereffect.CNPGMigrationApproval{Target: target, SubjectID: "user:usr00000000000000001", DecisionID: uuid.NewString(),
		IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(public,
		func(context.Context, string, jobledger.Key, dborderowner.EffectOrder, string) (dbordereffect.CNPGMigrationState, error) {
			observed := time.Now().UTC()
			return dbordereffect.CNPGMigrationState{Target: target, ServerLeafDERSHA256: digest,
				ObservedAt: observed, FreshUntil: observed.Add(time.Second), ValidUntil: approval.ExpiresAt}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, message)
	selection, wire, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(selection, wire)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := verifier.Verify(t.Context(), approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	return dbordereffect.CNPGMigrationLeaseRequest{Key: dbordereffect.CNPGMigrationLeaseKey{Database: target.Database,
		DecisionID: approval.DecisionID, ApprovalDigest: plan.Digest(), LeaseDigest: digest, JobUID: uuid.NewString(), PodUID: uuid.NewString(),
		Login: plan.Login()}, Job: target.Job.Key, ExpiresAt: approval.ExpiresAt}, receipt, public
}
