// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	auditorToken       = "history-fixture-auditor"
	otherHistoryClient = "history-fixture-other-client"
	historyPath        = environmentPath + "/specRevisions"
	auditPath          = environmentPath + "/auditEvents"
)

type historyAuthorities struct {
	*testAuthorities
	denyHistory atomic.Bool
	denyAudit   atomic.Bool
}

func (a *historyAuthorities) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	switch bearer {
	case auditorToken:
		return access.Actor{SubjectID: "user:auditor", ClientID: "audit", Level: 1, ExpiresAt: time.Now().Add(time.Minute)}, nil
	case otherHistoryClient:
		actor, err := a.testAuthorities.Authenticate(ctx, fixtureToken)
		actor.ClientID = "other"
		return actor, err
	default:
		return a.testAuthorities.Authenticate(ctx, bearer)
	}
}

func (a *historyAuthorities) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if a.unavailableDecision.Load() {
		return false, access.ErrUnavailable
	}
	if actor.SubjectID == "user:auditor" {
		return object == "iori_environment:"+fixtureEnvironment && relation == "v_readaudit" && !a.denyAudit.Load(), nil
	}
	switch relation {
	case "v_readspechistory":
		return (object == "iori_environment:"+fixtureEnvironment || object == "iori_environment:"+secondEnvironment) && !a.denyHistory.Load(), nil
	case "v_readaudit":
		return (object == "iori_environment:"+fixtureEnvironment || object == "iori_environment:"+secondEnvironment) && !a.denyAudit.Load(), nil
	default:
		return a.testAuthorities.Check(ctx, actor, object, relation)
	}
}

func TestW3HistoryAndAudit(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestW3HistoryAndAudit$' for isolated PostgreSQL")
	}
	ctx := t.Context()
	admin := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := admin.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	mustExec(t, admin, `CREATE ROLE iori_history_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_history_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed) VALUES ($1,$2,$3,'catalog',true)`,
		fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true),($1,$2,$3,$5,'empty',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, secondEnvironment)
	authority := &historyAuthorities{testAuthorities: new(testAuthorities)}
	repo, err := store.New(testPool(t, socket, "iori_history_runtime"), authority)
	if err != nil {
		t.Fatal(err)
	}
	preconditions, err := service.NewPreconditionKeys("pre", map[string][]byte{"pre": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("cursor", map[string][]byte{"cursor": bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, authority, testManifest{authority.testAuthorities}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithHistory(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAudit(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := apihttp.New(svc, authority, false)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	get := func(path, bearer string) httpResult {
		return callHTTP(ctx, server.Client(), server.URL, http.MethodGet, path, "", "", bearer)
	}
	view := func(t *testing.T) *ioriv1.EnvironmentView {
		t.Helper()
		result := new(ioriv1.EnvironmentView)
		get(environmentPath, fixtureToken).decode(t, result)
		return result
	}
	post := func(t *testing.T, spec, base, key string) (*operation.Operation, string) {
		t.Helper()
		op := new(operation.Operation)
		requestID := callHTTP(ctx, server.Client(), server.URL, http.MethodPost,
			environmentPath+":replaceSpec", replaceBody(spec, base), key, fixtureToken).decode(t, op)
		return op, requestID
	}
	readHistory := func(t *testing.T, path string) *ioriv1.ListSpecRevisionsResponse {
		t.Helper()
		page := new(ioriv1.ListSpecRevisionsResponse)
		get(path, fixtureToken).decode(t, page)
		return page
	}
	readAudit := func(t *testing.T, path, bearer string) *ioriv1.ListAuditEventsResponse {
		t.Helper()
		page := new(ioriv1.ListAuditEventsResponse)
		get(path, bearer).decode(t, page)
		return page
	}

	for _, collection := range []struct{ path, field string }{
		{secondPath + "/specRevisions", "specRevisions"},
		{secondPath + "/auditEvents", "auditEvents"},
	} {
		result := get(collection.path, fixtureToken)
		var fields map[string]json.RawMessage
		if result.status != http.StatusOK || json.Unmarshal(result.body, &fields) != nil || string(fields[collection.field]) != "[]" || fields["nextPageToken"] != nil {
			t.Fatalf("empty collection wire format %s: %d %s (%v)", collection.path, result.status, result.body, result.err)
		}
	}
	firstSpec := strings.Replace(webSpec(8080), `"containerPort":8080`, `"args":{"values":[]},"containerPort":8080`, 1)
	first, firstRequest := post(t, firstSpec, view(t).GetWritePrecondition(), "history-first-change-key")
	firstSnapshot := view(t).GetCurrent()
	secondSpec := webSpec(8081)
	second, secondRequest := post(t, secondSpec, view(t).GetWritePrecondition(), "history-second-change-key")
	secondBase := view(t).GetWritePrecondition()
	unchanged, unchangedRequest := post(t, secondSpec, secondBase, "history-no-change-key")
	replayed, _ := post(t, secondSpec, secondBase, "history-no-change-key")
	assertReceipt(t, first, "saved", 1)
	assertReceipt(t, second, "saved", 2)
	assertReceipt(t, unchanged, "already_current", 2)
	if !proto.Equal(replayed, unchanged) {
		t.Fatal("replay returned a different operation")
	}

	page := readHistory(t, historyPath+"?pageSize=1")
	if len(page.SpecRevisions) != 1 || page.SpecRevisions[0].GetRevision() != 2 || page.GetNextPageToken() == "" {
		t.Fatalf("unexpected first revision page: %v", page)
	}
	historyCursor := "?pageSize=1&pageToken=" + url.QueryEscape(page.GetNextPageToken())
	third, thirdRequest := post(t, webSpec(8082), secondBase, "history-third-change-key")
	assertReceipt(t, third, "saved", 3)
	continued := readHistory(t, historyPath+historyCursor)
	if len(continued.SpecRevisions) != 1 || continued.SpecRevisions[0].GetRevision() != 1 || continued.NextPageToken != nil {
		t.Fatalf("history page drifted after append: %v", continued)
	}
	result := get(historyPath+"/1", fixtureToken)
	saved := new(ioriv1.SpecSnapshot)
	result.decode(t, saved)
	if !proto.Equal(firstSnapshot, saved) || !bytes.Contains(result.body, []byte(`"values":[]`)) {
		t.Fatalf("stored historical bytes or explicit empty args lost: %s", result.body)
	}

	want := map[string]struct {
		request, outcome string
		revision         int64
	}{
		first.GetId(): {firstRequest, "saved", 1}, second.GetId(): {secondRequest, "saved", 2},
		unchanged.GetId(): {unchangedRequest, "already_current", 2}, third.GetId(): {thirdRequest, "saved", 3},
	}
	allAudit := readAudit(t, auditPath, auditorToken)
	firstAuditPage := readAudit(t, auditPath+"?pageSize=1", auditorToken)
	if len(allAudit.AuditEvents) != len(want) || allAudit.NextPageToken != nil || len(firstAuditPage.AuditEvents) != 1 || firstAuditPage.GetNextPageToken() == "" {
		t.Fatalf("incorrect audit count or token: %v / %v", allAudit, firstAuditPage)
	}
	auditCursor := "?pageToken=" + url.QueryEscape(firstAuditPage.GetNextPageToken())
	remaining := readAudit(t, auditPath+auditCursor, auditorToken)
	if !slices.EqualFunc(remaining.AuditEvents, allAudit.AuditEvents[1:], func(a, b *ioriv1.AuditEvent) bool { return proto.Equal(a, b) }) {
		t.Fatalf("audit continuation changed event identity, order, or contents: %v", remaining)
	}
	for i, event := range allAudit.AuditEvents {
		id, err := uuid.Parse(event.GetEventId())
		expected, found := want[event.GetOperationId()]
		if err != nil || id.Version() != 4 || id.String() != event.GetEventId() || event.GetEventId() == event.GetRequestId() ||
			!found || event.GetRequestId() != expected.request || event.GetAction() != "ReplaceSpec" || event.GetOutcome() != expected.outcome ||
			event.GetRevision() != expected.revision || event.AssignmentGeneration != nil || event.GetSubjectId() != "dl01" || event.GetClientId() != "dl01" ||
			event.GetAddress().GetAccountId() != fixtureAccount || event.GetAddress().GetProjectId() != fixtureProject ||
			event.GetAddress().GetApplicationId() != fixtureApplication || event.GetAddress().GetEnvironmentId() != fixtureEnvironment ||
			event.GetEventAt().CheckValid() != nil {
			t.Fatalf("invalid audit projection: %v", event)
		}
		if i > 0 {
			previous := allAudit.AuditEvents[i-1]
			when := event.GetEventAt().AsTime()
			previousTime := previous.GetEventAt().AsTime()
			if when.After(previousTime) || when.Equal(previousTime) && event.GetEventId() >= previous.GetEventId() {
				t.Fatalf("audit events not ordered by time and ID: %v then %v", previous, event)
			}
		}
		delete(want, event.GetOperationId())
	}
	assertCounts(t, admin, 3, 4, 4)

	get(historyPath+"/9", fixtureToken).fail(t, http.StatusNotFound, codes.NotFound, "REVISION_NOT_FOUND")
	get(historyPath+"/1", auditorToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	get(environmentPath, auditorToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	get(secondPath+"/auditEvents", auditorToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	get(historyPath+historyCursor, otherHistoryClient).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_CURSOR")
	get(secondPath+"/specRevisions"+historyCursor, fixtureToken).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_CURSOR")
	get(auditPath+historyCursor, fixtureToken).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_CURSOR")
	get(auditPath+auditCursor, fixtureToken).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_CURSOR")
	for _, path := range []string{historyPath + "/01", historyPath + "/0", historyPath + "/9223372036854775808", historyPath + "/1?pageSize=1",
		historyPath + "?page_size=1", historyPath + "?pageSize=1&pageSize=2", auditPath + "?filter=name", auditPath + "?pageSize=101"} {
		get(path, fixtureToken).fail(t, http.StatusBadRequest, codes.InvalidArgument, "BAD_REQUEST")
	}
	for _, suffix := range []string{"/specRevisions", "/specRevisions/1", "/auditEvents"} {
		get(fmt.Sprintf("/iori/v1/environments/%s%s", unknownEnvironment, suffix), fixtureToken).
			fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	}
	if visible := readAudit(t, auditPath, fixtureToken); len(visible.GetAuditEvents()) != len(allAudit.GetAuditEvents()) {
		t.Fatalf("visible auditor with current grant did not receive the same event set: %v", visible)
	}
	authority.denyAudit.Store(true)
	get(auditPath, fixtureToken).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authority.denyAudit.Store(false)
	authority.denyHistory.Store(true)
	get(historyPath+historyCursor, fixtureToken).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authority.unconfirmed.Store(true)
	get(historyPath, fixtureToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	authority.unconfirmed.Store(false)
	authority.denyHistory.Store(false)
	authority.unavailableWAL.Store(true)
	get(historyPath+"/1", fixtureToken).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	get(auditPath, fixtureToken).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
}
