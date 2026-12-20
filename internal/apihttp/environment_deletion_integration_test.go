// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type deletionAuthority struct{ *reservationAuthorities }

func (a deletionAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if bearer == "deletion-acr-one" {
		return a.reservationAuthorities.Authenticate(ctx, fixtureToken)
	}
	switch bearer {
	case "deletion-other-user", "deletion-other-client":
		actor, err := a.reservationAuthorities.Authenticate(ctx, fixtureToken)
		actor.Level = 2
		if bearer == "deletion-other-user" {
			actor.SubjectID = "user:other"
		} else {
			actor.ClientID = "other-client"
		}
		return actor, err
	default:
		actor, err := a.reservationAuthorities.Authenticate(ctx, bearer)
		actor.Level = 2
		return actor, err
	}
}

func (a deletionAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	switch {
	case strings.HasPrefix(object, "iori_application:"):
		return relation == "v_readapplication" || relation == "v_listenvironments" || relation == "v_readdraft" ||
			relation == "v_reserveenvironment" && !a.denyEnvironment.Load(), nil
	case strings.HasPrefix(object, "iori_environment:"):
		// A grant may still exist on the exact old Kaname ID.
		return relation == "v_readenvironment" || relation == "v_writespec", nil
	default:
		return a.reservationAuthorities.Check(ctx, actor, object, relation)
	}
}

func TestEmptyEnvironmentDeletion(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestEmptyEnvironmentDeletion$' to start the isolated PostgreSQL fixture")
	}
	const database = "iori_environment_deletion_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_environment_deletion_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_environment_deletion_runtime`)
	base := new(testAuthorities)
	authority := deletionAuthority{&reservationAuthorities{testAuthorities: base}}
	repo, err := store.New(testPoolInDB(t, socket, "iori_environment_deletion_runtime", database), base)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("delete", map[string][]byte{"delete": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("delete", map[string][]byte{"delete": bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, base, testManifest{base}, keys,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authority)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithCatalog(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authority)
	ctx := t.Context()
	const environments = "/iori/v1/environments"
	confirmedVersion := time.Now().UTC().Truncate(time.Microsecond)
	confirm := func(address store.Address, rpc string) error {
		hash := sha256.Sum256([]byte(address.ApplicationID + "/" + address.EnvironmentID))
		_, err := repo.ConfirmRegistration(ctx, store.ConfirmationRequest{
			Address: address, RPC: rpc, SubjectID: "user:dl01", SubjectKind: "user", ClientID: "dl01",
			Key: uuid.NewString(), OperationID: ids.NewID("ior"), RequestID: uuid.NewString(),
			RequestHash: hash[:], RuleVersion: 1, NativeSourceVersion: confirmedVersion,
		}, func(store.Registration, *store.Receipt) (store.ProofBinding, error) {
			return store.ProofBinding{NativeSourceVersion: confirmedVersion}, nil
		})
		return err
	}
	newApplication := func(name string) *ioriv1.ApplicationReservationReceipt {
		t.Helper()
		op, reply := new(operation.Operation), new(ioriv1.ApplicationReservationReceipt)
		request(ctx, http.MethodPost, "/iori/v1/applications", fmt.Sprintf(`{"projectId":%q,"name":%q}`, fixtureProject, name),
			uuid.NewString(), fixtureToken).decode(t, op)
		if err := op.GetResponse().UnmarshalTo(reply); err != nil {
			t.Fatal(err)
		}
		parent := reply.GetApplication()
		app := store.Address{AccountID: parent.GetAccountId(), ProjectID: parent.GetProjectId(), ApplicationID: parent.GetApplicationId()}
		if err := confirm(app, store.ConfirmApplicationRPC); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	app := newApplication("discard-fixture")
	appID := app.GetApplication().GetApplicationId()
	target := func(appID, envID, revision string) string {
		return environments + "/" + envID + "?applicationId=" + appID + "&expectedRevision=" + revision
	}
	create := func(key, name string) (*operation.Operation, *ioriv1.EnvironmentAddress) {
		t.Helper()
		op, reply := new(operation.Operation), new(ioriv1.EnvironmentReservationReceipt)
		request(ctx, http.MethodPost, environments, fmt.Sprintf(`{"applicationId":%q,"name":%q}`, appID, name), key, fixtureToken).decode(t, op)
		if err := op.GetResponse().UnmarshalTo(reply); err != nil {
			t.Fatal(err)
		}
		return op, reply.GetEnvironment()
	}
	createKey := uuid.NewString()
	reserved, old := create(createKey, "preview")
	envID := old.GetEnvironmentId()
	address := store.Address{AccountID: old.GetAccountId(), ProjectID: old.GetProjectId(), ApplicationID: appID, EnvironmentID: envID}
	resourcePath := environments + "/" + envID
	deletePath := target(appID, envID, "0")
	request(ctx, http.MethodGet, resourcePath, "", "", fixtureToken).decode(t, new(ioriv1.EnvironmentView))

	for _, bearer := range []string{"deletion-other-user", "deletion-other-client", differentAccountToken} {
		request(ctx, http.MethodDelete, deletePath, "", uuid.NewString(), bearer).
			fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	}
	stepUp := request(ctx, http.MethodDelete, deletePath, "", uuid.NewString(), "deletion-acr-one")
	if stepUp.status != http.StatusUnauthorized || stepUp.header.Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", acr_values="2"` {
		t.Fatalf("deletion did not require step-up: HTTP %d, %s", stepUp.status, stepUp.body)
	}
	request(ctx, http.MethodDelete, deletePath, "", "", fixtureToken).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	request(ctx, http.MethodDelete, deletePath+"&expectedRevision=0", "", uuid.NewString(), fixtureToken).
		fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	request(ctx, http.MethodDelete, target(appID, envID, "1"), "", uuid.NewString(), fixtureToken).
		fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
	otherAppID := newApplication("other-fixture").GetApplication().GetApplicationId()
	request(ctx, http.MethodDelete, target(otherAppID, envID, "0"), "", uuid.NewString(), fixtureToken).
		fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	request(ctx, http.MethodDelete, target(appID, app.GetInitialEnvironment().GetEnvironmentId(), "0"), "", uuid.NewString(), fixtureToken).
		fail(t, 409, codes.Aborted, "ENVIRONMENT_NOT_DRAFT")
	_, confirmed := create(uuid.NewString(), "confirmed")
	confirmationTarget := address
	confirmationTarget.EnvironmentID = confirmed.GetEnvironmentId()
	if err := confirm(confirmationTarget, store.ConfirmEnvironmentRPC); err != nil {
		t.Fatal(err)
	}
	request(ctx, http.MethodDelete, target(appID, confirmationTarget.EnvironmentID, "0"), "", uuid.NewString(), fixtureToken).
		fail(t, 409, codes.Aborted, "ENVIRONMENT_NOT_DRAFT")

	hash := sha256.Sum256([]byte(envID))
	if _, err := repo.DeleteEnvironmentReservation(ctx, store.ReservationRequest{
		Address: address, SubjectID: "user:dl01", SubjectKind: "user", ClientID: "dl01",
		Key: uuid.NewString(), OperationID: ids.NewID("ior"), RequestHash: hash[:], RuleVersion: 1,
	}); err == nil {
		t.Fatal("discard was acknowledged without an audit request ID")
	}
	request(ctx, http.MethodGet, resourcePath, "", "", fixtureToken).decode(t, new(ioriv1.EnvironmentView))

	// The initial reservation, the confirmed environment and the draft use
	// three slots. Reusing the name at the limit requires releasing one slot.
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name)
		SELECT $1, $2, $3, 'ien-' || lpad(i::text, 17, '0'), 'quota-' || i
		FROM generate_series(1, 97) AS i`, address.AccountID, address.ProjectID, appID)
	request(ctx, http.MethodPost, environments, fmt.Sprintf(`{"applicationId":%q,"name":"over-limit"}`, appID),
		uuid.NewString(), fixtureToken).fail(t, 429, codes.ResourceExhausted, "RESOURCE_LIMIT")

	key := uuid.NewString()
	// PostgreSQL commits before the WAL authority confirms the result. Exercise
	// a failed acknowledgement followed by retries with the same and a new key.
	base.unavailableWAL.Store(true)
	request(ctx, http.MethodDelete, deletePath, "", key, fixtureToken).
		fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	base.unavailableWAL.Store(false)
	var persistedID string
	var audits int
	if err := admin.QueryRow(ctx, `SELECT r.operation_id, (SELECT count(*) FROM iori.audit_events a WHERE a.operation_id = r.operation_id)
		FROM iori.operation_receipts r WHERE r.environment_id = $1 AND r.rpc = $2`, envID, store.DeleteEnvironmentRPC).
		Scan(&persistedID, &audits); err != nil || audits != 1 {
		t.Fatalf("discard and audit did not commit together: ID %q, audit count %d, error %v", persistedID, audits, err)
	}
	deleted, replayed := new(operation.Operation), new(operation.Operation)
	request(ctx, http.MethodDelete, deletePath, "", key, fixtureToken).decode(t, deleted)
	request(ctx, http.MethodDelete, deletePath, "", uuid.NewString(), fixtureToken).decode(t, replayed)
	receipt := new(ioriv1.EnvironmentDeletionReceipt)
	if deleted.GetId() != persistedID || !proto.Equal(deleted, replayed) || deleted.GetResponse().UnmarshalTo(receipt) != nil ||
		!proto.Equal(receipt.GetEnvironment(), old) || receipt.GetResult() != store.ResultDiscarded {
		t.Fatalf("unexpected exact replay: %v / %v", deleted, replayed)
	}
	request(ctx, http.MethodGet, "/operations/"+persistedID, "", "", fixtureToken).decode(t, replayed)
	if !proto.Equal(deleted, replayed) {
		t.Fatal("operation GET returned a different receipt")
	}
	request(ctx, http.MethodGet, "/operations/"+persistedID, "", "", "deletion-other-client").
		fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	authority.denyEnvironment.Store(true)
	request(ctx, http.MethodDelete, deletePath, "", key, fixtureToken).fail(t, 403, codes.PermissionDenied, "FORBIDDEN_ACTION")
	request(ctx, http.MethodGet, "/operations/"+persistedID, "", "", fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	authority.denyEnvironment.Store(false)
	request(ctx, http.MethodGet, resourcePath, "", "", fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	if _, err := repo.GetRegistration(ctx, store.ConfirmEnvironmentRPC, envID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("discarded reservation remains visible to the registration locator: %v", err)
	}
	if err := confirm(address, store.ConfirmEnvironmentRPC); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a native registration version could reopen the retired ID: %v", err)
	}

	newOp, fresh := create(uuid.NewString(), "preview")
	if fresh.GetEnvironmentId() == envID || newOp.GetId() == reserved.GetId() {
		t.Fatal("using the released name resurrected its original ID or operation")
	}
	oldReplay, recovered := create(createKey, "preview")
	if !proto.Equal(reserved, oldReplay) || !proto.Equal(old, recovered) {
		t.Fatal("replaying the original create intent changed its receipt after name reuse")
	}
	catalog := new(ioriv1.ListEnvironmentsResponse)
	query := url.Values{"applicationId": {appID}, "filter": {`name="preview"`}}
	request(ctx, http.MethodGet, environments+"?"+query.Encode(), "", "", fixtureToken).decode(t, catalog)
	var foundFresh bool
	for _, item := range catalog.GetEnvironments() {
		if item.GetId() == envID {
			t.Fatal("the catalog returned a discarded reservation")
		}
		foundFresh = foundFresh || item.GetId() == fresh.GetEnvironmentId()
	}
	if !foundFresh {
		t.Fatal("the catalog did not return the new reservation")
	}
	request(ctx, http.MethodDelete, deletePath, "", key, fixtureToken).decode(t, replayed)
	if !proto.Equal(deleted, replayed) {
		t.Fatal("retry against the old ID after name reuse changed targets")
	}

	address.EnvironmentID = fresh.GetEnvironmentId()
	racePath := target(appID, address.EnvironmentID, "0")
	start := make(chan struct{})
	results := make(chan error, 1)
	go func() {
		<-start
		results <- confirm(address, store.ConfirmEnvironmentRPC)
	}()
	close(start)
	race := request(ctx, http.MethodDelete, racePath, "", uuid.NewString(), fixtureToken)
	if confirmErr := <-results; confirmErr == nil {
		race.fail(t, 409, codes.Aborted, "ENVIRONMENT_NOT_DRAFT")
		request(ctx, http.MethodDelete, racePath, "", uuid.NewString(), fixtureToken).
			fail(t, 409, codes.Aborted, "ENVIRONMENT_NOT_DRAFT")
	} else if errors.Is(confirmErr, store.ErrNotFound) {
		race.decode(t, new(operation.Operation))
	} else {
		t.Fatalf("race did not preserve one canonical outcome: %v, HTTP %d %s", confirmErr, race.status, race.body)
	}

}
