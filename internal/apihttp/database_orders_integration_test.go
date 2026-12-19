// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseOrdersHTTPS(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, login = "iori_database_orders_http_test", "iori_database_orders_http_runtime"
	admin := newTestDatabase(t, socket, database)
	cluster := testPool(t, socket, "iori_dl01_admin")
	mustExec(t, cluster, `CREATE ROLE iori_database_orders_http_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_database_orders_http_runtime`); err != nil {
			t.Errorf("drop database orders fixture role: %v", err)
		}
	})
	mustExec(t, cluster, `GRANT iori_runtime TO iori_database_orders_http_runtime`)
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed) VALUES ($1,$2,$3,'catalog',true)`,
		address.AccountID, address.ProjectID, address.ApplicationID)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'production',true)`, address.AccountID, address.ProjectID, address.ApplicationID, secondEnvironment)

	authorities := new(testAuthorities)
	authorities.allowDatabaseOrder.Store(true)
	repo, err := store.New(testPoolInDB(t, socket, login, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("orders", map[string][]byte{"orders": bytes.Repeat([]byte{42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	request := serveDL01(t, repo, authorities, keys, service.SpecRules{
		CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, SelectWriteVersion: spec.WriteVersion,
		OffersDatabase: func(_ context.Context, _ access.Actor, target store.Address, version time.Time, rpc, class string) (time.Time, error) {
			if target != address || version.IsZero() || class != spec.DatabaseClassPostgresSmall ||
				(rpc != ioriv1.EnvironmentService_ValidateSpec_FullMethodName && rpc != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName) {
				return time.Time{}, nil
			}
			return time.Now().Add(time.Second), nil
		},
	})
	get := func() *ioriv1.EnvironmentView {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		request(ctx, http.MethodGet, environmentPath, "", "", fixtureToken).decode(t, view)
		return view
	}
	validate := func(token, body string) httpResult {
		return request(ctx, http.MethodPost, environmentPath+":validateSpec", body, "", token)
	}
	replace := func(token, body, base, key string) httpResult {
		return request(ctx, http.MethodPost, environmentPath+":replaceSpec", replaceBody(body, base), key, token)
	}
	withOrders := func(port int, orders string) string {
		return strings.Replace(webSpec(port), `"schemaVersion":"1"`, `"schemaVersion":"2","databaseRequests":[`+orders+`]`, 1)
	}
	const primary = `{"id":"primary","class":"postgres-small"}`
	const reporting = `{"id":"reporting","class":"postgres-small"}`
	wantOrder := &ioriv1.DatabaseRequest{Id: "primary", Class: spec.DatabaseClassPostgresSmall}
	assertOrder := func(value *ioriv1.ApplicationSpec) {
		t.Helper()
		orders := value.GetDatabaseRequests()
		if value.GetSchemaVersion() != "2" || len(orders) != 1 || !proto.Equal(orders[0], wantOrder) {
			t.Fatalf("expected the exact primary database order, got %v", value)
		}
	}

	const firstKey = "orders-first-replace"
	firstBody, firstBase := withOrders(8080, primary), get().GetWritePrecondition()
	request(ctx, http.MethodPost, secondPath+":validateSpec", firstBody, "", fixtureToken).
		fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	neighbor := new(ioriv1.EnvironmentView)
	request(ctx, http.MethodGet, secondPath, "", "", fixtureToken).decode(t, neighbor)
	request(ctx, http.MethodPost, secondPath+":replaceSpec", replaceBody(firstBody, neighbor.GetWritePrecondition()),
		"orders-no-neighbor-offer", fixtureToken).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	if authorities.databaseOrderChecks.Load() != 2 {
		t.Fatal("the database offer must follow the initial IAM check for each request")
	}
	authorities.unavailableDatabaseOrder.Store(true)
	validate(fixtureToken, firstBody).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	replace(fixtureToken, firstBody, firstBase, "orders-kaname-unavailable").
		fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	authorities.unavailableDatabaseOrder.Store(false)
	validated := new(ioriv1.ValidateSpecReply)
	validate(fixtureToken, firstBody).decode(t, validated)
	if !validated.GetValid() || validated.GetNormalizationVersion() != spec.Version4 {
		t.Fatalf("expected validated schema 2 declaration, got %v", validated)
	}
	assertOrder(validated.GetSpec())
	saved := new(operation.Operation)
	replace(fixtureToken, firstBody, firstBase, firstKey).decode(t, saved)
	assertReceipt(t, saved, "saved", 1)
	current := get()
	if snapshot := current.GetCurrent(); snapshot.GetRevision() != 1 || snapshot.GetNormalizationVersion() != spec.Version4 ||
		!proto.Equal(snapshot.GetSpec(), validated.GetSpec()) {
		t.Fatalf("GET did not return the accepted declaration: %v", current)
	}

	validateOmission := validate(fixtureToken, webSpec(8080)).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "DATABASE_REQUESTS_IMMUTABLE")
	assertProductionField(t, validateOmission, "/databaseRequests")
	replaceOmission := replace(fixtureToken, webSpec(8080), current.GetWritePrecondition(), "orders-omit-replace").fail(
		t, http.StatusBadRequest, codes.FailedPrecondition, "DATABASE_REQUESTS_IMMUTABLE")
	assertProductionField(t, replaceOmission, "/spec/databaseRequests")
	assertCounts(t, admin, 1, 1, 1)

	base := current.GetWritePrecondition()
	appendOrder := withOrders(8081, primary+","+reporting)
	validate(ciToken, appendOrder).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	replace(ciToken, appendOrder, base, "orders-append-forbidden").fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	checks := authorities.databaseOrderChecks.Load()
	authorities.unavailableDatabaseOrder.Store(true)
	preserve := withOrders(8081, primary)
	kept := new(ioriv1.ValidateSpecReply)
	validate(ciToken, preserve).decode(t, kept)
	assertOrder(kept.GetSpec())
	updated := new(operation.Operation)
	replace(ciToken, preserve, base, "orders-preserve-replace").decode(t, updated)
	assertReceipt(t, updated, "saved", 2)
	if updated.GetPrincipalType() != "service_account" || updated.GetPrincipalId() != "dl01-ci" {
		t.Fatalf("expected the writer without the database order grant, got %v", updated)
	}
	if snapshot := get().GetCurrent(); snapshot.GetRevision() != 2 || !proto.Equal(snapshot.GetSpec(), kept.GetSpec()) {
		t.Fatalf("the ordinary writer did not keep the order in the new revision: %v", snapshot)
	}
	replace(fixtureToken, appendOrder, base, "orders-stale-base-replace").
		fail(t, http.StatusConflict, codes.Aborted, "SPEC_CONFLICT")

	authorities.unavailableManifest.Store(true)
	replayed := new(operation.Operation)
	replace(fixtureToken, firstBody, firstBase, firstKey).decode(t, replayed)
	if !proto.Equal(saved, replayed) {
		t.Fatalf("replay returned a different operation: %v", replayed)
	}
	if count := authorities.databaseOrderChecks.Load(); count != checks {
		t.Fatalf("preserve, stale CAS or receipt replay called database order IAM: %d extra calls", count-checks)
	}
	assertCounts(t, admin, 2, 2, 2)
}
