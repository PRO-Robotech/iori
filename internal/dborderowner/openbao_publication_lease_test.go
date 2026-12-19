// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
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
	signer, err := OpenOpenBaoBindingLeaseSigner(ctx, signerDB, wal, seed[:])
	ok(err)
	t.Cleanup(signer.Close)
	reader, err := signer.DatabaseData(key.Scope)
	ok(err)
	generation := data.Pin.Enrollment.Enrollment.Generation
	metaFor := func(data OpenBaoDatabaseDataFenceRequest) OpenBaoBindingFenceRequest {
		t.Helper()
		pin := data.Pin
		name, err := OpenBaoDatabaseMetadataRoleName(pin.Scope, generation, pin.Enrollment.SourceID)
		ok(err)
		read := OpenBaoBindingRead{Scope: pin.Scope, Vault: pin.Vault, Path: strings.Replace(pin.Path, "/data/", "/subkeys/", 1), Version: "1"}
		return OpenBaoBindingFenceRequest{Generation: generation, NamespaceID: pin.Enrollment.Enrollment.NamespaceID,
			MountAccessor: pin.Enrollment.Enrollment.MountAccessor, ServerSPKISHA256: pin.ServerSPKISHA256,
			Enrollment: OpenBaoBindingFenceEnrollment{PolicyVersion: 1, TokenExplicitMaxTTL: OpenBaoScopedBindingMetadataTokenTTL,
				Enrollment: OpenBaoBindingIssuerEnrollment{Role: name, Policy: name, Read: read}}}
	}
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
	meta := metaFor(data)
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
	reject(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, metaFor(foreignKey), foreignKey), ErrDenied)
	reject(manager.ActivateDatabasePublication(ctx, owner, nextKey, testLeaseSigner, meta, second), ErrDenied)
	checkRows(1)
	secondMeta := metaFor(second)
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
