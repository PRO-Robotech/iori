// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const testLeaseSigner = "iori_lease_fixture_signer"

func TestOpenBaoBindingLeaseRequiresPublishedFenceAndWAL(t *testing.T) {
	admin, signerDB, managerDB := openBaoLeaseFixture(t)
	wal := new(fixtureWAL)
	walFailure := new(fixtureWAL)
	walFailure.unavailable.Store(true)
	seed := sha256.Sum256([]byte(t.Name()))
	manager, err := OpenOpenBaoBindingLeaseManager(t.Context(), managerDB, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	signer, err := OpenOpenBaoBindingLeaseSigner(t.Context(), signerDB, wal, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()

	if other, err := OpenOpenBaoBindingLeaseSigner(t.Context(), managerDB, wal, seed[:]); err == nil {
		other.Close()
		t.Fatal("manager login accepted as signer")
	}
	if other, err := OpenOpenBaoBindingLeaseManager(t.Context(), signerDB, wal); err == nil {
		other.Close()
		t.Fatal("signer login accepted as manager")
	}
	signerConnection, err := pgx.ConnectConfig(t.Context(), signerDB.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer signerConnection.Close(t.Context())
	if _, err := signerConnection.Exec(t.Context(), `UPDATE iori_openbao_lease.generations SET phase = 'active'`); err == nil {
		t.Fatal("signer could write generation directly")
	}

	expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	request := openBaoLeaseFixtureRequest(expiry)
	enrollment := request
	request.Challenge = sha256.Sum256([]byte("fresh request"))
	if _, err := signer.Sign(t.Context(), request); !errors.Is(err, ErrDenied) {
		t.Fatalf("unregistered generation returned %v", err)
	}
	ambiguousManager, err := OpenOpenBaoBindingLeaseManager(t.Context(), managerDB, walFailure)
	if err != nil {
		t.Fatal(err)
	}
	defer ambiguousManager.Close()
	if err := ambiguousManager.Activate(t.Context(), request.Generation, testLeaseSigner, []OpenBaoBindingFenceRequest{enrollment}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("activation with unconfirmed WAL returned %v", err)
	}
	if err := manager.Activate(t.Context(), request.Generation, testLeaseSigner, []OpenBaoBindingFenceRequest{enrollment}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(t.Context(), request.Generation, testLeaseSigner, []OpenBaoBindingFenceRequest{enrollment}); err != nil {
		t.Fatalf("exact retry rejected: %v", err)
	}
	altered := enrollment
	altered.Enrollment.PolicyVersion++
	if err := manager.Activate(t.Context(), request.Generation, testLeaseSigner, []OpenBaoBindingFenceRequest{altered}); !errors.Is(err, ErrDenied) {
		t.Fatalf("replacement of active generation returned %v", err)
	}
	altered.Challenge = request.Challenge
	if _, err := signer.Sign(t.Context(), altered); !errors.Is(err, ErrDenied) {
		t.Fatalf("altered enrollment returned %v", err)
	}
	unconfirmed, err := OpenOpenBaoBindingLeaseSigner(t.Context(), signerDB, walFailure, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	defer unconfirmed.Close()
	if lease, err := unconfirmed.Sign(t.Context(), request); !errors.Is(err, ErrUnavailable) || len(lease.Signature) != 0 {
		t.Fatalf("signature released without WAL confirmation: %v", err)
	}
	signed, err := signer.Sign(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := OpenBaoBindingFenceLeaseProofBody(signed.Lease)
	if err != nil || signed.Lease.Request != request || signed.Lease.ValidUntil.After(expiry) ||
		!ed25519.Verify(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), body, signed.Signature) {
		t.Fatal("lease did not match its signed enrollment and deadline")
	}
	heldWAL := &leaseFixtureHeldWAL{committed: make(chan struct{}), release: make(chan struct{})}
	delayedSigner, err := OpenOpenBaoBindingLeaseSigner(t.Context(), signerDB, heldWAL, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	defer delayedSigner.Close()
	caller, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type signedResult struct {
		signed OpenBaoBindingSignedFenceLease
		err    error
	}
	delayed := make(chan signedResult, 1)
	go func() {
		signed, err := delayedSigner.Sign(caller, request)
		delayed <- signedResult{signed, err}
	}()
	select {
	case <-heldWAL.committed:
	case <-caller.Done():
		t.Fatal("reservation did not reach WAL confirmation")
	}
	watermark, err := manager.Drain(caller, request.Generation)
	if err != nil || watermark.Before(signed.Lease.ValidUntil) {
		t.Fatalf("drain lost a committed reservation: %v, %v", watermark, err)
	}
	if _, err := signer.Sign(t.Context(), request); !errors.Is(err, ErrDenied) {
		t.Fatalf("signing after drain returned %v", err)
	}
	close(heldWAL.release)
	pending := <-delayed
	if pending.err != nil || pending.signed.Lease.ValidUntil != watermark || len(pending.signed.Signature) == 0 {
		t.Fatalf("drain lost reservation awaiting independent confirmation: %v", pending.err)
	}
	if err := manager.Retire(t.Context(), request.Generation); !errors.Is(err, ErrDenied) {
		t.Fatalf("retirement with outstanding lease returned %v", err)
	}
	if _, err := admin.Exec(t.Context(), `UPDATE iori_openbao_lease.generations SET reserved_until = now() - interval '1s'`); err != nil {
		t.Fatal(err)
	}
	stepped, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := manager.Retire(stepped, request.Generation); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("retirement after simulated forward clock step returned %v", err)
	}
	start := time.Now()
	if err := manager.Retire(t.Context(), request.Generation); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < OpenBaoBindingRetirementHold {
		t.Fatal("retirement completed before the monotonic hold")
	}
	enrollment.Generation = "12345678-0123-4567-890a-000000000002"
	if err := manager.Activate(t.Context(), enrollment.Generation, testLeaseSigner, []OpenBaoBindingFenceRequest{enrollment}); err == nil {
		t.Fatal("retired native role and policy could be reused under a new generation")
	}
}

type leaseFixtureHeldWAL struct {
	fixtureWAL
	committed chan struct{}
	release   chan struct{}
}

func (w *leaseFixtureHeldWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	close(w.committed)
	select {
	case <-w.release:
		return w.fixtureWAL.Confirm(ctx, approval, boundary)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func openBaoLeaseFixtureRequest(expiry time.Time) OpenBaoBindingFenceRequest {
	return OpenBaoBindingFenceRequest{
		Generation:       "12345678-0123-4567-890a-000000000001",
		ServerSPKISHA256: sha256.Sum256([]byte("openbao TLS example")),
		MountAccessor:    "kv_12345",
		Enrollment: OpenBaoBindingFenceEnrollment{
			Enrollment: OpenBaoBindingIssuerEnrollment{
				Read: OpenBaoBindingRead{
					Scope: Scope{InstallationID: "installation", Address: store.Address{
						AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
					}},
					Vault: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
					Path:  "database/subkeys/account/staging/db-" + strings.Repeat("a", 64), Version: "1",
				},
				Role: "db-order-initial", Policy: "db-order-initial",
			},
			PolicyVersion: 1, PolicyExpiresAt: expiry, TokenExplicitMaxTTL: 30 * time.Second,
		},
	}
}

func openBaoLeaseFixture(t *testing.T) (*pgx.Conn, *pgxpool.Config, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const admin = "iori_dl01_admin"
	const database = "iori_lease_fixture"
	const manager = "iori_lease_fixture_manager"
	parse := func(user, database string) *pgxpool.Config {
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, user, database))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cluster, err := pgx.ConnectConfig(t.Context(), parse(admin, "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cluster.Close(context.Background()) })
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, statement := range []string{
		`CREATE ROLE iori_openbao_lease_signer NOLOGIN`,
		`CREATE ROLE iori_openbao_lease_manager NOLOGIN`,
		`CREATE ROLE ` + testLeaseSigner + ` LOGIN IN ROLE iori_openbao_lease_signer`,
		`CREATE ROLE ` + manager + ` LOGIN IN ROLE iori_openbao_lease_manager`,
		`CREATE DATABASE ` + database,
	} {
		if _, err := cluster.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, statement := range []string{
			`DROP DATABASE ` + database, `DROP ROLE ` + testLeaseSigner, `DROP ROLE ` + manager,
			`DROP ROLE iori_openbao_lease_signer, iori_openbao_lease_manager`,
		} {
			if _, err := cluster.Exec(ctx, statement); err != nil {
				t.Error(err)
			}
		}
	})
	owner, err := pgx.ConnectConfig(t.Context(), parse(admin, database).ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	sql, err := os.ReadFile("../../deploy/postgresql/openbao-binding-leases.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `CREATE SCHEMA iori_openbao_lease`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), string(sql), pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	return owner, parse(testLeaseSigner, database), parse(manager, database)
}
