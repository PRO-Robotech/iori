// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoPublicationPairsFollowRegisteredOrders(t *testing.T) {
	db, signerDB, managerDB := openBaoLeaseFixture(t)
	key, access, data := openBaoDatabaseDataLeaseFixture(t)
	foreign := key.Scope
	foreign.Address.EnvironmentID = "ien-00000000000000002"
	writerDB, _, metadataDB := ownerFixture(t, key.Scope, foreign)
	wal := new(fixtureWAL)
	ctx := t.Context()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reject := func(err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	writer, owner := openPublicationStores(t, ctx, wal, key, access, data, writerDB, metadataDB)
	manager, err := OpenOpenBaoBindingLeaseManager(ctx, managerDB, wal)
	ok(err)
	t.Cleanup(manager.Close)
	seed := sha256.Sum256([]byte(t.Name()))
	signer, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, newLeaseFixtureAuthority(t, db, wal), seed[:])
	ok(err)
	t.Cleanup(signer.Close)
	reader, err := signer.DatabaseData(key.Scope)
	ok(err)
	generation := data.Pin.Enrollment.Enrollment.Generation
	checkRows := func(n int) {
		t.Helper()
		var all, metadata, paired int
		ok(db.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE data_lookup IS NULL),
			count(*) FILTER (WHERE metadata_enrollment IS NOT NULL AND data_pin IS NOT NULL)
			FROM iori_openbao_lease.bindings WHERE generation=$1::text::uuid`, generation).Scan(&all, &metadata, &paired))
		if all != 2*n || metadata != n || paired != n {
			t.Fatalf("expected %d pairs, got %d rows, %d metadata, %d data", n, all, metadata, paired)
		}
	}
	meta := openBaoPublicationMetadataRequest(t, data)
	reject(manager.ActivateDatabasePublication(ctx, owner, key, testLeaseSigner, meta, data), ErrNotFound)
	checkRows(0)
	publishOpenBaoDatabaseDataLeaseFixture(t, writer, key, access, 100)
	bad := meta
	bad.Enrollment.Enrollment.Policy = data.Pin.Role
	reject(manager.ActivateDatabasePublication(ctx, owner, key, testLeaseSigner, bad, data), ErrDenied)
	checkRows(0)
	ok(manager.ActivateDatabasePublication(ctx, owner, key, testLeaseSigner, meta, data))
	ok(manager.ActivateDatabasePublication(ctx, owner, key, testLeaseSigner, meta, data))
	checkRows(1)
	reject(manager.Activate(ctx, generation, testLeaseSigner, []OpenBaoBindingFenceRequest{meta}), ErrDenied)
	reject(manager.ActivateDatabaseData(ctx, owner, key, testLeaseSigner, data), ErrDenied)
	changed := data
	changed.Pin.Enrollment.CertificateSHA256 = sha256.Sum256([]byte("unapproved replacement"))
	reject(manager.ActivateDatabasePublication(ctx, owner, key, testLeaseSigner, meta, changed), ErrDenied)
	checkRows(1)

	// The next independent order has the same generation and a different
	// data route. Changing the owner key cannot extend that generation.
	nextKey := key
	nextKey.RequestID = "next-publication"
	next := writer.config.expectedBinding(nextKey)
	nextAccess := access
	nextAccess.Path, nextAccess.Selector.SourceID = next.Reference.Path, next.SourceID
	second := data
	second.Pin.Path, second.Pin.Enrollment.SourceID = nextAccess.Path, next.SourceID
	second.Pin.Enrollment.EntityID = effectTestUID(210) + "." + access.Enrollment.NamespaceID
	second.Pin.Enrollment.AliasID = effectTestUID(211) + "." + access.Enrollment.NamespaceID
	second.Pin.Enrollment.CertificateSHA256 = sha256.Sum256([]byte("second approved leaf"))
	second.Pin.Role, err = OpenBaoDatabaseDataRoleName(generation, next.SourceID)
	ok(err)
	publishOpenBaoDatabaseDataLeaseFixture(t, writer, nextKey, nextAccess, 200)
	foreignKey := second
	foreignKey.Pin.ServerSPKISHA256 = sha256.Sum256([]byte("other server"))
	reject(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, openBaoPublicationMetadataRequest(t, foreignKey), foreignKey), ErrDenied)
	reject(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, meta, second), ErrDenied)
	checkRows(1)
	secondMeta := openBaoPublicationMetadataRequest(t, second)
	ok(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, secondMeta, second))
	checkRows(2)
	for _, p := range []OpenBaoBindingFenceRequest{meta, secondMeta} {
		p.Challenge = sha256.Sum256([]byte(p.Enrollment.Enrollment.Role))
		reply, err := signer.Sign(ctx, p)
		ok(err)
		if reply.Lease.Request != p || len(reply.Signature) == 0 {
			t.Fatal("inexact metadata proof")
		}
	}
	for _, a := range []OpenBaoDatabaseDataAccess{access, nextAccess} {
		entry, err := reader.ResolveEnrollment(ctx, a)
		ok(err)
		if entry.SourceID != a.Selector.SourceID {
			t.Fatal("wrong data pin")
		}
	}
	until, err := manager.Drain(ctx, generation)
	ok(err)
	if !time.Now().Before(until) {
		t.Fatal("existing lease lost its hold")
	}
	reject(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, secondMeta, second), ErrDenied)
	meta.Challenge = sha256.Sum256([]byte("after drain"))
	_, err = signer.Sign(ctx, meta)
	reject(err, ErrDenied)
	_, err = reader.ResolveEnrollment(ctx, access)
	reject(err, ErrNotFound)
	checkRows(2)
}

func TestOpenBaoPublicationActivationPostgres(t *testing.T) {
	db, _, managerDB := openBaoLeaseFixture(t)
	key, access, data := openBaoDatabaseDataLeaseFixture(t)
	other := key.Scope
	other.Address.EnvironmentID = "ien-00000000000000002"
	writerDB, _, metadataDB := ownerFixture(t, key.Scope, other)
	ctx := t.Context()
	wal := new(fixtureWAL)
	writer, reader := openPublicationStores(t, ctx, wal, key, access, data, writerDB, metadataDB)
	publishOpenBaoDatabaseDataLeaseFixture(t, writer, key, access, 100)
	order, err := reader.store.Find(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	managerWAL := &publicationActivationTestWAL{generation: 1}
	// Use exactly the privileges delivered by the chart. A general lease
	// administrator must not be accepted as the publication actor.
	if administrator, err := OpenOpenBaoPublicationActivator(ctx, managerDB, managerWAL); err == nil {
		administrator.Close()
		t.Fatal("accepted the generation administrator as a publisher")
	}
	grants, err := os.ReadFile("../../deploy/iori/files/kind/sql/publication-activator.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(grants)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "CREATE ROLE iori_db_order_lease_manager LOGIN IN ROLE iori_openbao_publication"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), "DROP OWNED BY iori_openbao_publication, iori_db_order_lease_manager; DROP ROLE iori_db_order_lease_manager, iori_openbao_publication"); err != nil {
			t.Error(err)
		}
	})
	activationDB := managerDB.Copy()
	activationDB.ConnConfig.User = "iori_db_order_lease_manager"
	if admin, err := OpenOpenBaoBindingLeaseManager(ctx, activationDB, managerWAL); err == nil {
		admin.Close()
		t.Fatal("publication login can administer generations")
	}
	manager, err := OpenOpenBaoPublicationActivator(ctx, activationDB, managerWAL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	metadata := openBaoPublicationMetadataRequest(t, data)
	observe := func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }
	guard := OpenBaoPublicationActivationGuard{
		Publication: *order.Publication, WALGeneration: 1, ValidUntil: time.Now().Add(5 * time.Second), Confirm: observe,
	}

	activate := func(g OpenBaoPublicationActivationGuard, want error) {
		t.Helper()
		if err := manager.ActivateDatabasePublication(ctx, reader, key, testLeaseSigner, metadata, data, g); !errors.Is(err, want) {
			t.Fatalf("activation returned %v, expected %v", err, want)
		}
	}
	checkRows := func(want int) {
		t.Helper()
		var generations, bindings, paired int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM iori_openbao_lease.generations), count(*),
			count(*) FILTER (WHERE metadata_enrollment IS NOT NULL AND data_pin IS NOT NULL)
			FROM iori_openbao_lease.bindings`).Scan(&generations, &bindings, &paired); err != nil ||
			generations != want || bindings != 2*want || paired != want {
			t.Fatalf("want %d complete pairs, got generations=%d bindings=%d paired=%d: %v", want, generations, bindings, paired, err)
		}
	}
	stale := guard
	stale.Publication.SourceDigest = digest([]byte("another publication"))
	activate(stale, ErrDenied)
	stale = guard
	stale.WALGeneration++
	activate(stale, ErrUnavailable)
	managerWAL.generation++
	activate(guard, ErrUnavailable)
	managerWAL.generation--
	for _, roles := range []struct{ role, member string }{
		{"iori_db_order_metadata", "iori_openbao_publication"},
		{"iori_openbao_publication", "iori_db_order_metadata"},
		{"iori_openbao_lease_manager", "iori_openbao_publication"},
		{"iori_openbao_lease_signer", "iori_db_order_lease_manager"},
	} {
		if _, err := db.Exec(ctx, "GRANT "+roles.role+" TO "+roles.member); err != nil {
			t.Fatal(err)
		}
		activate(guard, ErrUnavailable)
		if _, err := db.Exec(ctx, "REVOKE "+roles.role+" FROM "+roles.member); err != nil {
			t.Fatal(err)
		}
	}
	checkRows(0)

	for _, right := range []string{"EXECUTE ON FUNCTION iori_openbao_lease.drain(uuid)", "SELECT ON iori_openbao_lease.bindings"} {
		if _, err := db.Exec(ctx, "GRANT "+right+" TO iori_openbao_publication"); err != nil {
			t.Fatal(err)
		}
		activate(guard, ErrUnavailable)
		if _, err := db.Exec(ctx, "REVOKE "+right+" FROM iori_openbao_publication"); err != nil {
			t.Fatal(err)
		}
	}
	checkRows(0)

	// The second confirmation runs after the SQL function returned success,
	// while the pair can still be rolled back if the writer session changed.
	calls := 0
	changed := guard
	changed.Confirm = func(ctx context.Context) (time.Time, error) {
		calls++
		if calls == 2 {
			return time.Time{}, ErrDenied
		}
		return observe(ctx)
	}
	activate(changed, ErrUnavailable)
	if calls != 2 {
		t.Fatalf("the in-transaction confirmation ran %d times", calls)
	}
	checkRows(0)

	calls = 0
	changed.Confirm = func(ctx context.Context) (time.Time, error) {
		calls++
		if calls == 1 {
			return time.Now().Add(500 * time.Millisecond), nil
		}
		<-ctx.Done()
		return time.Time{}, ctx.Err()
	}
	activate(changed, ErrUnavailable)
	if calls != 2 {
		t.Fatalf("the activation did not reach the bound in-transaction read: %d checks", calls)
	}
	checkRows(0)

	// An independently unconfirmed response can follow a real COMMIT. The
	// next request must confirm the same pair without creating additional rows.
	managerWAL.lost = true
	activate(guard, ErrUnavailable)
	checkRows(1)
	managerWAL.lost = false
	calls = 0
	changed.Confirm = func(ctx context.Context) (time.Time, error) {
		calls++
		if calls == 3 {
			return time.Time{}, ErrDenied
		}
		return observe(ctx)
	}
	activate(changed, ErrUnavailable)
	if calls != 3 {
		t.Fatalf("the post-WAL confirmation ran %d times", calls)
	}
	activate(guard, nil)
	activate(guard, nil)
	checkRows(1)
}

type publicationActivationTestWAL struct {
	fixtureWAL
	generation uint64
	lost       bool
}

func (w *publicationActivationTestWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	approval, err := w.fixtureWAL.Open(ctx, primary)
	approval.Generation = w.generation
	return approval, err
}

func (w *publicationActivationTestWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if w.lost || approval.Generation != w.generation {
		return ErrUnavailable
	}
	return w.fixtureWAL.Confirm(ctx, approval, boundary)
}

func openBaoPublicationMetadataRequest(t *testing.T, data OpenBaoDatabaseDataFenceRequest) OpenBaoBindingFenceRequest {
	t.Helper()
	pin := data.Pin
	enrollment := pin.Enrollment.Enrollment
	name, err := OpenBaoDatabaseMetadataRoleName(pin.Scope, enrollment.Generation, pin.Enrollment.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	read := OpenBaoBindingRead{Scope: pin.Scope, Vault: pin.Vault, Path: strings.Replace(pin.Path, "/data/", "/subkeys/", 1), Version: "1"}
	return OpenBaoBindingFenceRequest{Generation: enrollment.Generation, NamespaceID: enrollment.NamespaceID,
		MountAccessor: enrollment.MountAccessor, ServerSPKISHA256: pin.ServerSPKISHA256,
		Enrollment: OpenBaoBindingFenceEnrollment{PolicyVersion: 1, TokenExplicitMaxTTL: OpenBaoScopedBindingMetadataTokenTTL,
			Enrollment: OpenBaoBindingIssuerEnrollment{Role: name, Policy: name, Read: read}}}
}

func TestOpenBaoPublicationExpiredUnderLockRollsBackGeneration(t *testing.T) {
	db, _, _ := openBaoLeaseFixture(t)
	ctx := t.Context()
	const delayed = `
		CREATE SEQUENCE public.generation_inserts;
		CREATE FUNCTION public.delay_generation() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM nextval('public.generation_inserts');
			PERFORM pg_sleep(0.20);
			RETURN NEW;
		END
		$$;
		CREATE TRIGGER test_generation_delay AFTER INSERT ON iori_openbao_lease.generations
			FOR EACH ROW EXECUTE FUNCTION public.delay_generation();`
	if _, err := db.Exec(ctx, delayed); err != nil {
		t.Fatal(err)
	}
	var accepted, attempted bool
	var generations, bindings int
	err := db.QueryRow(ctx, `SELECT iori_openbao_lease.activate_publication($1::text::uuid,$2,
		decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),
		decode(repeat('04',32),'hex'),decode(repeat('05',32),'hex'),decode(repeat('06',32),'hex'),
		decode(repeat('07',32),'hex'),decode(repeat('08',32),'hex'),decode(repeat('09',32),'hex'),
		'pin'::bytea,clock_timestamp()+interval '100 milliseconds')`, effectTestUID(401), testLeaseSigner).Scan(&accepted)
	if err != nil {
		t.Fatal(err)
	}
	// The sequence records that execution reached the insert even though
	// rolling back the function's subtransaction removed the generation.
	err = db.QueryRow(ctx, `SELECT is_called,(SELECT count(*) FROM iori_openbao_lease.generations),
		(SELECT count(*) FROM iori_openbao_lease.bindings) FROM public.generation_inserts`).Scan(&attempted, &generations, &bindings)
	if err != nil || !attempted || accepted || generations != 0 || bindings != 0 {
		t.Fatalf("expired publication persisted state: attempted=%t, accepted=%t, generations=%d, bindings=%d: %v", attempted, accepted, generations, bindings, err)
	}
}
