// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoDatabaseDataLeasePin(t *testing.T) {
	_, _, request := openBaoDatabaseDataLeaseFixture(t)
	sealed, err := sealOpenBaoDatabaseDataLeasePin(request.Pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*OpenBaoDatabaseDataFencePin)
	}{
		{"foreign environment", func(pin *OpenBaoDatabaseDataFencePin) { pin.Scope.Address.EnvironmentID = "ien-00000000000000002" }},
		{"foreign namespace", func(pin *OpenBaoDatabaseDataFencePin) { pin.Vault.Namespace = "another" }},
		{"non-data path", func(pin *OpenBaoDatabaseDataFencePin) {
			pin.Path = strings.Replace(pin.Path, "/data/", "/metadata/", 1)
		}},
		{"other source", func(pin *OpenBaoDatabaseDataFencePin) { pin.Enrollment.SourceID = "db-" + strings.Repeat("a", 64) }},
		{"non-enrolled role", func(pin *OpenBaoDatabaseDataFencePin) { pin.Role = "db-data-other" }},
		{"unqualified alias", func(pin *OpenBaoDatabaseDataFencePin) { pin.Enrollment.AliasID = effectTestUID(88) }},
		{"unbounded TTL", func(pin *OpenBaoDatabaseDataFencePin) { pin.Enrollment.TokenTTL = 6 * time.Second }},
		{"missing server key", func(pin *OpenBaoDatabaseDataFencePin) { clear(pin.ServerSPKISHA256[:]) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			pin := request.Pin
			test.change(&pin)
			if _, err := sealOpenBaoDatabaseDataLeasePin(pin); !errors.Is(err, ErrInvalid) {
				t.Fatalf("altered pin returned %v", err)
			}
		})
	}
	converted := request.Pin
	converted.Enrollment.PolicyExpiresAt = converted.Enrollment.PolicyExpiresAt.In(time.FixedZone("fixture", -3600))
	canonical, err := sealOpenBaoDatabaseDataLeasePin(converted)
	if err != nil || canonical.digest != sealed.digest || canonical.lookup != sealed.lookup {
		t.Fatalf("identical timestamps yielded different identities: %v", err)
	}
}

func TestOpenBaoDatabaseDataLeaseRequiresExactPublicationAndWAL(t *testing.T) {
	admin, signerDB, managerDB := openBaoLeaseFixture(t)
	key, access, enrollment := openBaoDatabaseDataLeaseFixture(t)
	foreign := key.Scope
	foreign.Address.EnvironmentID = "ien-00000000000000002"
	writerDB, _, metadataDB := ownerFixture(t, key.Scope, foreign)
	ctx := t.Context()
	wal := new(fixtureWAL)
	failedWAL := new(fixtureWAL)
	failedWAL.unavailable.Store(true)
	seed := sha256.Sum256([]byte(t.Name()))
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(err, expected error) {
		t.Helper()
		if !errors.Is(err, expected) {
			t.Fatalf("wanted %v, got %v", expected, err)
		}
	}
	manager, err := OpenOpenBaoBindingLeaseManager(ctx, managerDB, wal)
	ok(err)
	t.Cleanup(manager.Close)
	signer, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, newLeaseFixtureAuthority(t, admin, wal), seed[:])
	ok(err)
	t.Cleanup(signer.Close)
	leaseOwner, err := signer.DatabaseData(key.Scope)
	ok(err)
	request := enrollment
	request.Challenge = sha256.Sum256([]byte("fresh data reader challenge"))
	_, err = leaseOwner.Sign(ctx, request)
	want(err, ErrDenied)
	_, err = leaseOwner.ResolveEnrollment(ctx, access)
	want(err, ErrNotFound)
	writer, metadata := openPublicationStores(t, ctx, wal, key, access, enrollment, writerDB, metadataDB)
	cfg := writer.config
	generation := enrollment.Pin.Enrollment.Enrollment.Generation
	shared := openBaoLeaseFixtureRequest(time.Time{})
	shared.Generation = generation
	shared.NamespaceID = enrollment.Pin.Enrollment.Enrollment.NamespaceID
	shared.MountAccessor = enrollment.Pin.Enrollment.Enrollment.MountAccessor
	shared.ServerSPKISHA256 = enrollment.Pin.ServerSPKISHA256
	shared.Enrollment.Enrollment.Read.Scope = key.Scope
	shared.Enrollment.Enrollment.Read.Vault = enrollment.Pin.Vault
	shared.Enrollment.Enrollment.Read.Path = strings.Replace(enrollment.Pin.Path, "/data/", "/subkeys/", 1)
	metaEnrollments := []OpenBaoBindingFenceRequest{shared}
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment), ErrNotFound)
	publishOpenBaoDatabaseDataLeaseFixture(t, writer, key, access, 100)
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment), ErrDenied)
	ok(manager.Activate(ctx, generation, testLeaseSigner, metaEnrollments))
	wrongScope := key
	wrongScope.Scope = foreign
	want(manager.ActivateDatabaseData(ctx, metadata, wrongScope, testLeaseSigner, enrollment), ErrDenied)
	wrongMount := enrollment
	wrongMount.Pin.Enrollment.Enrollment.MountAccessor = "kv_otherserver"
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, wrongMount), ErrDenied)
	wrongRequest := key
	wrongRequest.RequestID = "different-publication"
	want(manager.ActivateDatabaseData(ctx, metadata, wrongRequest, testLeaseSigner, enrollment), ErrNotFound)
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, request), ErrInvalid)

	ambiguousManager, err := OpenOpenBaoBindingLeaseManager(ctx, managerDB, failedWAL)
	ok(err)
	t.Cleanup(ambiguousManager.Close)
	want(ambiguousManager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment), ErrUnavailable)
	ok(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment))
	ok(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment))
	ok(manager.Activate(ctx, generation, testLeaseSigner, metaEnrollments))
	changedPolicy := enrollment
	changedPolicy.Pin.Enrollment.PolicyVersion++
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, changedPolicy), ErrDenied)
	changedPolicy.Challenge = request.Challenge
	alias := request
	alias.Pin.Enrollment.AliasID = effectTestUID(123) + "." + alias.Pin.Enrollment.Enrollment.NamespaceID
	server := request
	server.Pin.ServerSPKISHA256 = sha256.Sum256([]byte("different server key"))
	for _, altered := range []OpenBaoDatabaseDataFenceRequest{changedPolicy, alias, server} {
		signed, err := leaseOwner.Sign(ctx, altered)
		want(err, ErrDenied)
		if len(signed.Signature) != 0 {
			t.Fatal("signature released for an altered enrollment")
		}
	}
	entry, err := leaseOwner.ResolveEnrollment(ctx, access)
	ok(err)
	if entry != enrollment.Pin.Enrollment {
		t.Fatal("resolution changed the enrolled profile")
	}
	foreignAccess := access
	foreignAccess.Scope.EnvironmentID = foreign.Address.EnvironmentID
	_, err = leaseOwner.ResolveEnrollment(ctx, foreignAccess)
	want(err, ErrDenied)
	bound, err := sealOpenBaoDatabaseDataLeasePin(request.Pin)
	ok(err)
	signerConnection, err := pgx.ConnectConfig(ctx, signerDB.ConnConfig)
	ok(err)
	t.Cleanup(func() { _ = signerConnection.Close(context.Background()) })
	var legacyDeadline time.Time
	err = signerConnection.QueryRow(ctx, `SELECT valid_until FROM iori_openbao_lease.reserve($1::text::uuid, $2, 30, NULL)`,
		generation, bound.digest[:]).Scan(&legacyDeadline)
	want(err, pgx.ErrNoRows)
	if _, err := signerConnection.Exec(ctx, `UPDATE iori_openbao_lease.bindings SET data_policy_expiry = NULL`); err == nil {
		t.Fatal("signer could write enrollment tables directly")
	}
	managerConnection, err := pgx.ConnectConfig(ctx, managerDB.ConnConfig)
	ok(err)
	t.Cleanup(func() { _ = managerConnection.Close(context.Background()) })
	if _, err := managerConnection.Exec(ctx, `SELECT * FROM iori_openbao_lease.read_data($1::text::uuid, $2)`, generation, bound.lookup[:]); err == nil {
		t.Fatal("manager could use signer-only functions")
	}

	closed, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, leaseFixtureAuthority{}, seed[:])
	ok(err)
	t.Cleanup(closed.Close)
	closedOwner, err := closed.DatabaseData(key.Scope)
	ok(err)
	if signed, err := closedOwner.Sign(ctx, request); !errors.Is(err, ErrUnavailable) || len(signed.Signature) != 0 {
		t.Fatalf("signature released with a closed database contract: %v", err)
	}
	if entry, err := closedOwner.ResolveEnrollment(ctx, access); !errors.Is(err, ErrUnavailable) || entry != (OpenBaoDatabaseDataIssuerEnrollment{}) {
		t.Fatalf("enrollment released with a closed database contract: %v", err)
	}
	var reserved bool
	ok(admin.QueryRow(ctx, `SELECT reserved_until IS NOT NULL FROM iori_openbao_lease.generations WHERE id = $1::text::uuid`, generation).Scan(&reserved))
	if reserved {
		t.Fatal("closed database contract wrote a data reservation")
	}
	unconfirmed, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, newLeaseFixtureAuthority(t, admin, failedWAL), seed[:])
	ok(err)
	t.Cleanup(unconfirmed.Close)
	unconfirmedOwner, err := unconfirmed.DatabaseData(key.Scope)
	ok(err)
	if pending, err := unconfirmedOwner.Sign(ctx, request); !errors.Is(err, ErrUnavailable) || len(pending.Signature) != 0 {
		t.Fatalf("signature released without WAL confirmation: %v", err)
	}
	_, err = unconfirmedOwner.ResolveEnrollment(ctx, access)
	want(err, ErrUnavailable)
	public := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	issuer := openBaoDatabaseDataIssuer{config: OpenBaoDatabaseDataIssuerConfig{LeasePublicKey: public, ReadLease: leaseOwner.Sign}}
	deadline, err := issuer.lease(ctx, enrollment.Pin)
	ok(err)
	if !deadline.Equal(enrollment.Pin.Enrollment.PolicyExpiresAt.Truncate(time.Microsecond)) {
		t.Fatal("issuer did not receive the deadline bounded by the stored policy expiry")
	}

	nextKey := key
	nextKey.RequestID = "next-publication"
	nextBinding := cfg.expectedBinding(nextKey)
	nextAccess := access
	nextAccess.Selector.SourceID = nextBinding.SourceID
	nextAccess.Path = nextBinding.Reference.Path
	nextRequest := enrollment
	nextRequest.Pin.Path = nextAccess.Path
	nextRequest.Pin.Enrollment.SourceID = nextAccess.Selector.SourceID
	nextRequest.Pin.Enrollment.PolicyExpiresAt = time.Time{}
	nextRequest.Pin.Enrollment.EntityID = effectTestUID(210) + "." + nextAccess.Enrollment.NamespaceID
	nextRequest.Pin.Enrollment.AliasID = effectTestUID(211) + "." + nextAccess.Enrollment.NamespaceID
	nextRequest.Pin.Enrollment.CertificateSHA256 = sha256.Sum256([]byte("next client leaf"))
	nextRequest.Pin.Role, err = OpenBaoDatabaseDataRoleName(generation, nextAccess.Selector.SourceID)
	ok(err)
	publishOpenBaoDatabaseDataLeaseFixture(t, writer, nextKey, nextAccess, 200)
	ok(manager.ActivateDatabaseData(ctx, metadata, nextKey, testLeaseSigner, nextRequest))
	nextRequest.Challenge = sha256.Sum256([]byte("next data reader challenge"))

	heldWAL := &leaseFixtureHeldWAL{committed: make(chan struct{}), release: make(chan struct{})}
	delayedSigner, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, newLeaseFixtureAuthority(t, admin, heldWAL), seed[:])
	ok(err)
	t.Cleanup(delayedSigner.Close)
	delayedOwner, err := delayedSigner.DatabaseData(key.Scope)
	ok(err)
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type signedResult struct {
		lease OpenBaoDatabaseDataSignedFenceLease
		err   error
	}
	pending := make(chan signedResult, 1)
	go func() {
		lease, err := delayedOwner.Sign(call, nextRequest)
		pending <- signedResult{lease, err}
	}()
	select {
	case <-heldWAL.committed:
	case <-call.Done():
		t.Fatal("reservation did not reach WAL confirmation")
	}
	watermark, err := manager.Drain(call, generation)
	ok(err)
	_, err = leaseOwner.Sign(ctx, request)
	want(err, ErrDenied)
	_, err = leaseOwner.ResolveEnrollment(ctx, access)
	want(err, ErrNotFound)
	want(manager.ActivateDatabaseData(ctx, metadata, key, testLeaseSigner, enrollment), ErrDenied)
	close(heldWAL.release)
	result := <-pending
	ok(result.err)
	body, err := OpenBaoDatabaseDataFenceProofBody(result.lease.Lease)
	ok(err)
	if result.lease.Lease.Request != nextRequest || !watermark.After(deadline) || !watermark.Equal(result.lease.Lease.ValidUntil) ||
		!ed25519.Verify(public, body, result.lease.Signature) {
		t.Fatal("drain dropped a committed reservation awaiting independent confirmation")
	}
	want(manager.Retire(ctx, generation), ErrDenied)
}

func openBaoDatabaseDataLeaseFixture(t *testing.T) (Key, OpenBaoDatabaseDataAccess, OpenBaoDatabaseDataFenceRequest) {
	t.Helper()
	_, read := databaseDataReaderInputs(t, "https://vault.example", nil)
	s := read.Scope
	scope := Scope{InstallationID: s.InstallationID, Address: store.Address{AccountID: s.AccountID, ProjectID: s.ProjectID,
		ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID}}
	access := OpenBaoDatabaseDataAccess{Scope: s, Selector: read.Selector, Vault: read.Binding.Vault, Path: read.Binding.Reference.Path,
		Version: read.Binding.Reference.Version, Enrollment: read.Binding.Enrollment}
	role, err := OpenBaoDatabaseDataRoleName(access.Enrollment.Generation, access.Selector.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	entry := OpenBaoDatabaseDataIssuerEnrollment{SourceID: access.Selector.SourceID, Enrollment: access.Enrollment,
		AuthMountAccessor: "auth_cert_fixture", EntityID: effectTestUID(110) + "." + access.Enrollment.NamespaceID,
		AliasID: effectTestUID(111) + "." + access.Enrollment.NamespaceID, CertificateSHA256: sha256.Sum256([]byte("client leaf")),
		PolicyVersion: 1, PolicyExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(25*time.Second + 837*time.Nanosecond), TokenTTL: 5 * time.Second}
	return Key{Scope: scope, RequestID: "initial"}, access, OpenBaoDatabaseDataFenceRequest{Pin: OpenBaoDatabaseDataFencePin{
		Scope: scope, Vault: access.Vault, Path: access.Path, Role: role, ServerSPKISHA256: sha256.Sum256([]byte("server key")), Enrollment: entry,
	}}
}

func publishOpenBaoDatabaseDataLeaseFixture(t *testing.T, owner *Store, key Key, access OpenBaoDatabaseDataAccess, fixtureID int) {
	t.Helper()
	ctx := t.Context()
	proof := []byte("verified fixture evidence")
	admission := Admission{Key: key, Class: spec.DatabaseClassPostgresSmall, AttemptID: effectTestUID(fixtureID + 1), DecisionID: effectTestUID(fixtureID + 2),
		ControllerSubjectID: "service_account:controller", AssignmentGeneration: 1, SpecRevision: 1,
		SpecDigest: digest([]byte("fixture spec")), ProtectedTargetsDigest: digest([]byte("fixture targets"))}
	if _, err := owner.Accept(ctx, admission, proof); err != nil {
		t.Fatal(err)
	}
	observation := ResourceAttestation{Key: key, AttemptID: admission.AttemptID,
		Resources: Resources{ClusterID: owner.config.ClusterID, NamespaceUID: owner.config.NamespaceUID,
			DatabaseClusterUID: effectTestUID(fixtureID + 3), DatabaseUID: effectTestUID(fixtureID + 4), RuntimeRoleUID: effectTestUID(fixtureID + 5)}}
	guard := fixtureOrderWriteGuard()
	guard.enrollment = access.Enrollment
	if _, err := owner.pinResources(ctx, observation, proof, guard); err != nil {
		t.Fatal(err)
	}
	attestation := PublicationAttestation{ResourceAttestation: observation, Binding: owner.config.expectedBinding(key), Vault: access.Vault, Enrollment: access.Enrollment}
	if _, err := owner.publish(ctx, attestation, proof, guard); err != nil {
		t.Fatal(err)
	}
}

func openPublicationStores(t *testing.T, ctx context.Context, wal store.WALAuthority, key Key, access OpenBaoDatabaseDataAccess, enrollment OpenBaoDatabaseDataFenceRequest,
	writerDB, metadataDB *pgxpool.Config) (*Store, *MetadataReader) {
	t.Helper()
	cfg := Config{Scope: key.Scope, ClusterID: "db-infra", NamespaceUID: effectTestUID(100),
		Vault: enrollment.Pin.Vault, VaultPathPrefix: strings.TrimSuffix(enrollment.Pin.Path, "/"+access.Selector.SourceID), EnvironmentScoped: true,
		VerifyAdmission: func(context.Context, Admission, []byte) (ProofVerification, error) {
			return fixtureProofVerification(true)
		},
		VerifyResources: func(context.Context, ResourceAttestation, []byte) (ProofVerification, error) {
			return fixtureProofVerification(true)
		},
		VerifyPublication: func(context.Context, PublicationAttestation, []byte) (ProofVerification, error) {
			return fixtureProofVerification(true)
		},
	}
	writer, err := Open(ctx, writerDB, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	metadata, err := OpenMetadataReader(ctx, metadataDB, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metadata.Close)
	return writer, metadata
}
