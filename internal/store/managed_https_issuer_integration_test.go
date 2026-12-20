// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestManagedIssuerStore(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_managed_issuer_runtime", "iori_managed_issuer_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+database)
	reservationFixtureExec(t, cluster, "CREATE ROLE "+runtimeRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE " + runtimeRole} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up managed HTTPS issuer fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, "GRANT iori_runtime TO "+runtimeRole)
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := New(runtime, readinessFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	newRepo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}

	compare := func(previous *ManagedIssuerRecord, next ManagedIssuerRecord) {
		t.Helper()
		if err := repo.CompareManagedIssuer(ctx, previous, next); err != nil {
			t.Fatal(err)
		}
	}
	conflict := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrManagedIssuerConflict) {
			t.Fatalf("expected managed issuer conflict, got %v", err)
		}
	}
	assertRead := func(slot ManagedIssuerSlot, expected *ManagedIssuerRecord) {
		t.Helper()
		item, err := newRepo.ReadManagedIssuer(ctx, slot)
		if err != nil || !reflect.DeepEqual(item, expected) {
			t.Fatalf("unexpected current managed issuer, exists=%t, err=%v", item != nil, err)
		}
	}
	assertRef := func(installation, id, digest string, expected *ManagedIssuerRecord) {
		t.Helper()
		item, err := newRepo.ReadManagedIssuerRef(ctx, installation, id, digest)
		if err != nil || !reflect.DeepEqual(item, expected) {
			t.Fatalf("unexpected assignment at reference %s, exists=%t, err=%v", id, item != nil, err)
		}
	}
	report := func(assignment ManagedIssuerRecord, uid string) {
		t.Helper()
		if err := repo.ReportManagedIssuer(ctx, assignment, uid); err != nil {
			t.Fatal(err)
		}
	}

	first := managedIssuerFixture(t, "test-install", "web", 10)
	issuerUID := managedIssuerFixtureUUID(100)
	assertRead(first.Slot, nil)
	assertRef(first.Slot.InstallationID, first.ID, first.Digest, nil)
	if item, err := unconfirmed.ReadManagedIssuer(ctx, first.Slot); item != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed absence was accepted: %v", err)
	}
	conflict(repo.ReportManagedIssuer(ctx, first, issuerUID))

	for _, tc := range []struct{ name, query string }{
		{"read history", "SELECT * FROM iori.managed_https_issuers"},
		{"update table", "UPDATE iori.managed_https_issuers SET completed = true"},
		{"delete table", "DELETE FROM iori.managed_https_issuers"},
		{"update view", "UPDATE iori.managed_https_issuer_current SET completed = true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runtime.Exec(t.Context(), tc.query)
			assertReservationSQLState(t, err, "42501")
		})
	}
	var lockPermission bool
	if err := runtime.QueryRow(ctx, `SELECT has_function_privilege(
	        'iori.lock_managed_https_issuer(iori.managed_https_issuers)', 'EXECUTE')`).Scan(&lockPermission); err != nil || lockPermission {
		t.Fatalf("runtime has the private slot lock privilege or it could not be checked: %v", err)
	}

	forged := first
	forged.Digest = "sha256:" + strings.Repeat("b", 64)
	conflict(repo.CompareManagedIssuer(ctx, nil, forged))
	oversized := first
	oversized.Payload = append(bytes.Repeat([]byte(" "), maxManagedIssuerPayload), first.Payload...)
	if err := repo.CompareManagedIssuer(ctx, nil, oversized); err == nil {
		t.Fatal("oversized intent was accepted")
	}
	if err := unconfirmed.CompareManagedIssuer(ctx, nil, first); !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("write without WAL confirmation succeeded: %v", err)
	}
	compare(nil, first)
	assertRead(first.Slot, &first)
	if item, err := unconfirmed.ReadManagedIssuerRef(ctx, first.Slot.InstallationID, first.ID, first.Digest); item != nil ||
		!errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed reference was returned: %v", err)
	}
	if items, err := unconfirmed.ListManagedIssuers(ctx, first.Slot.InstallationID, "", 8); items != nil ||
		!errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed inventory was returned: %v", err)
	}
	assertRef(first.Slot.InstallationID, first.ID, first.Digest, &first)
	assertRef("other-install", first.ID, first.Digest, nil)
	assertRef(first.Slot.InstallationID, first.ID, forged.Digest, nil)

	if err := unconfirmed.ReportManagedIssuer(ctx, first, issuerUID); !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("completion without WAL confirmation succeeded: %v", err)
	}
	report(first, issuerUID)
	compare(nil, first)
	completed := first
	completed.Completed, completed.IssuerUID = true, issuerUID
	assertRead(first.Slot, &completed)
	report(completed, issuerUID)
	conflict(repo.ReportManagedIssuer(ctx, first, managedIssuerFixtureUUID(101)))
	forgedReport := first
	forgedReport.Payload = append([]byte(" "), first.Payload...)
	conflict(repo.ReportManagedIssuer(ctx, forgedReport, issuerUID))

	next := completed
	next.ID, next.Revision, next.Completed = managedIssuerFixtureUUID(20), 9007199254740991, false
	next.SpecDigest = "sha256:" + strings.Repeat("c", 64)
	next = managedIssuerFixturePayload(t, next)
	conflict(repo.CompareManagedIssuer(ctx, &first, next)) // The report changed the CAS version.
	changedDeployment := next
	changedDeployment.DeploymentUID = managedIssuerFixtureUUID(102)
	conflict(repo.CompareManagedIssuer(ctx, &completed, managedIssuerFixturePayload(t, changedDeployment)))
	compare(&completed, next)
	compare(&completed, next)
	assertRead(first.Slot, &next)
	assertRef(first.Slot.InstallationID, first.ID, first.Digest, nil)
	conflict(repo.ReportManagedIssuer(ctx, first, issuerUID))
	conflict(repo.ReportManagedIssuer(ctx, next, managedIssuerFixtureUUID(101)))
	report(next, issuerUID)
	nextCompleted := next
	nextCompleted.Completed = true
	assertRead(first.Slot, &nextCompleted)

	retire := nextCompleted
	retire.ID, retire.Action, retire.Completed = managedIssuerFixtureUUID(30), "retire", false
	retire = managedIssuerFixturePayload(t, retire)
	conflict(repo.CompareManagedIssuer(ctx, nil, retire))
	staleRetire := retire
	staleRetire.Revision--
	conflict(repo.CompareManagedIssuer(ctx, &nextCompleted, managedIssuerFixturePayload(t, staleRetire)))
	foreignTarget := retire
	foreignTarget.Payload = bytes.Replace(retire.Payload, []byte(`"Port": 8080`), []byte(`"Port": 8081`), 1)
	if bytes.Equal(foreignTarget.Payload, retire.Payload) {
		t.Fatal("mutation did not change the retirement target")
	}
	conflict(repo.CompareManagedIssuer(ctx, &nextCompleted, foreignTarget))
	compare(&nextCompleted, retire)

	reopened := next
	reopened.ID, reopened.Generation, reopened.IssuerUID = managedIssuerFixtureUUID(40), 2, ""
	reopened.DeploymentUID = managedIssuerFixtureUUID(103)
	reopened = managedIssuerFixturePayload(t, reopened)
	conflict(repo.CompareManagedIssuer(ctx, &retire, reopened))
	for _, tc := range []struct {
		installation, component string
		id                      int
	}{{first.Slot.InstallationID, "other", 25}, {first.Slot.InstallationID, "later", 35}, {"other-install", "web", 32}} {
		compare(nil, managedIssuerFixture(t, tc.installation, tc.component, tc.id))
	}
	assertPage := func(after string, expected ...string) {
		t.Helper()
		page, err := newRepo.ListManagedIssuers(ctx, first.Slot.InstallationID, after, 2)
		if err != nil || page == nil || len(page) != len(expected) {
			t.Fatalf("unexpected reconciliation page length %d, expected %d: %v", len(page), len(expected), err)
		}
		for i, record := range page {
			if record.ID != expected[i] || record.Slot.InstallationID != first.Slot.InstallationID {
				t.Fatalf("unexpected page item %q at %d", record.ID, i)
			}
		}
	}
	assertPage("", managedIssuerFixtureUUID(25), retire.ID)
	assertPage(retire.ID, managedIssuerFixtureUUID(35))
	assertPage(managedIssuerFixtureUUID(35))
	report(retire, issuerUID)
	closed := retire
	closed.Completed = true
	assertRead(first.Slot, &closed)
	assertRef(first.Slot.InstallationID, closed.ID, closed.Digest, &closed)
	assertPage("", managedIssuerFixtureUUID(25), managedIssuerFixtureUUID(35))
	report(retire, issuerUID)
	conflict(repo.ReportManagedIssuer(ctx, retire, managedIssuerFixtureUUID(101)))

	reuse := reopened
	reuse.ID = first.ID
	conflict(repo.CompareManagedIssuer(ctx, &closed, managedIssuerFixturePayload(t, reuse)))
	assertRead(first.Slot, &closed)
	compare(&closed, reopened)
	assertRead(first.Slot, &reopened)
	assertRef(first.Slot.InstallationID, closed.ID, closed.Digest, nil)
	assertPage(managedIssuerFixtureUUID(35), reopened.ID)
	conflict(repo.CompareManagedIssuer(ctx, &reopened, next))

	// A concurrent attempt can win the slot once. Both API replicas can retry
	// the winning assignment without replacing its pending result.
	left := managedIssuerFixture(t, first.Slot.InstallationID, "concurrent", 50)
	right := managedIssuerFixture(t, first.Slot.InstallationID, "concurrent", 60)
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, candidate := range []ManagedIssuerRecord{left, right} {
		workers.Go(func() {
			results <- repo.CompareManagedIssuer(ctx, nil, candidate)
		})
	}
	workers.Wait()
	close(results)
	var wins int
	for err := range results {
		if err == nil {
			wins++
		} else {
			conflict(err)
		}
	}
	if wins != 1 {
		t.Fatalf("expected one concurrent winner, got %d", wins)
	}
	confirmed, err := repo.ReadManagedIssuer(ctx, left.Slot)
	if err != nil || confirmed == nil || (confirmed.ID != left.ID && confirmed.ID != right.ID) {
		t.Fatalf("concurrent write isn't recoverable: %v", err)
	}
	compare(nil, *confirmed)
	assertReservationSQLState(t, Rollback(ctx, admin), "0A000")
	assertRead(first.Slot, &reopened)
}

func managedIssuerFixtureUUID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

func managedIssuerFixture(t *testing.T, installation, component string, n int) ManagedIssuerRecord {
	t.Helper()
	return managedIssuerFixturePayload(t, ManagedIssuerRecord{
		Slot: ManagedIssuerSlot{InstallationID: installation, ComponentID: component, Address: Address{
			AccountID: "acc00000000000000001", ProjectID: "prj00000000000000002",
			ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
		}},
		Generation: 1, Revision: 1, Action: "ensure",
		DeploymentUID: managedIssuerFixtureUUID(90), ID: managedIssuerFixtureUUID(n),
		TargetsDigest: "sha256:" + strings.Repeat("a", 64), SpecDigest: "sha256:" + strings.Repeat("b", 64),
	})
}

func managedIssuerFixturePayload(t *testing.T, r ManagedIssuerRecord) ManagedIssuerRecord {
	t.Helper()
	r.Digest = "sha256:" + strings.Repeat("d", 64)
	a := r.Slot.Address
	packet := map[string]any{
		"ref": map[string]any{"id": r.ID, "digest": r.Digest}, "installationId": r.Slot.InstallationID,
		"action": r.Action, "specDigest": r.SpecDigest, "clusterId": "iori-kind",
		"target": map[string]any{
			"Address": map[string]any{"accountId": a.AccountID, "projectId": a.ProjectID,
				"applicationId": a.ApplicationID, "environmentId": a.EnvironmentID},
			"ComponentID": r.Slot.ComponentID,
			"Deployment": map[string]any{"ClusterID": "iori-kind", "Namespace": a.AccountID, "Name": a.EnvironmentID,
				"UID": r.DeploymentUID, "NamespaceUID": managedIssuerFixtureUUID(91)},
			"Port": 8080, "ProbePath": "/ready", "ServiceAccountUID": managedIssuerFixtureUUID(92),
			"Selector": map[string]any{"iori.pro-robotech.io/environment-id": a.EnvironmentID},
		},
		"revision": map[string]any{"Generation": r.Generation, "Revision": r.Revision, "TargetsDigest": r.TargetsDigest},
	}
	if r.Action == "retire" {
		packet["retirement"] = map[string]any{"id": r.ID, "epoch": 1, "oldIssuerUid": r.IssuerUID}
	}
	var err error
	r.Payload, err = json.MarshalIndent(packet, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return r
}
