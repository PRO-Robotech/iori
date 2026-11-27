// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	fixtureAccount     = "acc-00000000000000001"
	fixtureProject     = "prj-00000000000000001"
	fixtureApplication = "iap-00000000000000001"
	fixtureEnvironment = "ien-00000000000000001"
	fixtureToken       = "dl01-test-token"
	environmentPath    = "/iori/v1/environments/" + fixtureEnvironment
	specKey            = "dl01-first-write-key"
)

type testAuthorities struct {
	unavailableIdentity atomic.Bool
	unavailableDecision atomic.Bool
	denyWrite           atomic.Bool
	unconfirmed         atomic.Bool
	insufficientACR     atomic.Bool
	unavailableManifest atomic.Bool
	unavailableWAL      atomic.Bool
	manifestCalls       atomic.Int32
	manifestGate        atomic.Pointer[manifestGate]
	walGate             atomic.Pointer[walGate]
}

type manifestGate struct {
	arrived chan struct{}
	release chan struct{}
}

type walGate struct {
	arrived chan struct{}
	release chan struct{}
}

func (a *testAuthorities) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	if a.unavailableIdentity.Load() {
		return access.Actor{}, access.ErrUnavailable
	}
	if bearer != fixtureToken {
		return access.Actor{}, access.ErrUnauthenticated
	}
	level := 1
	if a.insufficientACR.Load() {
		level = 0
	}
	return access.Actor{SubjectID: "user:dl01", ClientID: "dl01", Level: level, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (a *testAuthorities) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if a.unavailableDecision.Load() {
		return false, access.ErrUnavailable
	}
	if actor.SubjectID != "user:dl01" || object != "iori_environment:"+fixtureEnvironment {
		return false, nil
	}
	switch relation {
	case "v_readenvironment":
		return true, nil
	case "v_writespec":
		return !a.denyWrite.Load(), nil
	default:
		return false, nil
	}
}

func (a *testAuthorities) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return !a.unconfirmed.Load() && address == (store.Address{
		AccountID: fixtureAccount, ProjectID: fixtureProject,
		ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment,
	}), nil
}

type testManifest struct{ authorities *testAuthorities }

func (m testManifest) Check(ctx context.Context, target store.Environment, spec *ioriv1.ApplicationSpec) (string, error) {
	a := m.authorities
	a.manifestCalls.Add(1)
	if a.unavailableManifest.Load() {
		return "", errors.New("test registry unavailable")
	}
	if target.Address.EnvironmentID != fixtureEnvironment || len(target.Platforms) != 1 || target.Platforms[0] != "linux/amd64" ||
		len(spec.GetComponents()) != 1 || spec.GetComponents()[0].GetComponentId() != "catalog" ||
		spec.GetComponents()[0].GetImage() != "registry.example.com/shop/catalog@sha256:"+strings.Repeat("a", 64) {
		return "", errors.New("image check was not bound to the expected target and OCI digest")
	}
	if gate := a.manifestGate.Load(); gate != nil {
		select {
		case gate.arrived <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		select {
		case <-gate.release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return "", nil
}

func (a *testAuthorities) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || !primary.FSYNC || !primary.FullPageWrites ||
		primary.Recovery || primary.SystemIdentifier == "" || primary.Timeline == "" {
		return store.WALApproval{}, errors.New("unexpected database serving identity")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "dl01-test-approval"}, nil
}

func (a *testAuthorities) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if a.unavailableWAL.Load() || approval.Generation != 1 || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("test WAL evidence unavailable")
	}
	if gate := a.walGate.Load(); gate != nil {
		gate.arrived <- struct{}{}
		// Hold the response until the client has observed its connection cancellation.
		<-gate.release
	}
	return nil
}

func TestDL01(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh to start the isolated PostgreSQL 18 fixture")
	}
	ctx := t.Context()
	admin := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := admin.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer >= 180000
		AND current_setting('server_version_num')::integer < 190000
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, admin, `CREATE ROLE iori_dl01_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_dl01_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed) VALUES ($1,$2,$3,'catalog',true)`,
		fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	authorities := new(testAuthorities)
	repo, err := store.New(testPool(t, socket, "iori_dl01_runtime"), authorities)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	oldSigningKey := bytes.Repeat([]byte{1}, 32)
	keys, err := service.NewPreconditionKeys("dl01", map[string][]byte{"dl01": oldSigningKey})
	if err != nil {
		t.Fatal(err)
	}
	request := serveDL01(t, repo, authorities, keys, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})

	web := webSpec(8080)
	post := func(t *testing.T, spec, base, key string) httpResult {
		t.Helper()
		return request(t.Context(), http.MethodPost, environmentPath+":replaceSpec", replaceBody(spec, base), key, fixtureToken)
	}
	get := func(t *testing.T) *ioriv1.EnvironmentView {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		request(t.Context(), http.MethodGet, environmentPath, "", "", fixtureToken).decode(t, view)
		return view
	}
	var absentBase, firstBase, firstRequestID string
	first := new(operation.Operation)
	if !t.Run("Get_ValidateSpec_ReplaceSpec_Get", func(t *testing.T) {
		absent := get(t)
		absentBase = absent.GetWritePrecondition()
		if absent.GetSpecState() != "absent" || absent.GetCurrent() != nil || absentBase == "" ||
			absent.GetEnvironment().GetId() != fixtureEnvironment || absent.GetEnvironment().GetProjectId() != fixtureProject {
			t.Fatalf("unexpected absent environment: %v", absent)
		}
		valid := new(ioriv1.ValidateSpecReply)
		request(t.Context(), http.MethodPost, environmentPath+":validateSpec", web, "", fixtureToken).decode(t, valid)
		components := valid.GetSpec().GetComponents()
		if !valid.GetValid() || valid.GetNormalizationVersion() != 1 || len(components) != 1 || components[0].GetReplicas() != 1 ||
			authorities.manifestCalls.Load() != 1 {
			t.Fatalf("declaration not normalized and image-checked: %v", valid)
		}
		assertCounts(t, admin, 0, 0, 0)
		result := post(t, web, absentBase, specKey)
		firstRequestID = result.decode(t, first)
		assertReceipt(t, first, "saved", 1)
		saved := get(t)
		firstBase = saved.GetWritePrecondition()
		snapshot := saved.GetCurrent()
		if saved.GetSpecState() != "present" || firstBase == "" || firstBase == absentBase || snapshot.GetRevision() != 1 ||
			!proto.Equal(snapshot.GetSpec(), valid.GetSpec()) || !strings.HasPrefix(snapshot.GetSpecDigest(), "sha256:") ||
			len(snapshot.GetComponentFingerprints()) != 1 || authorities.manifestCalls.Load() != 2 {
			t.Fatalf("unexpected persisted snapshot: %v", saved)
		}
		assertCounts(t, admin, 1, 1, 1)
	}) {
		return
	}

	t.Run("normalized_replay_and_common_receipt", func(t *testing.T) {
		authorities.unavailableManifest.Store(true)
		defer authorities.unavailableManifest.Store(false)
		rawWithDefault := strings.Replace(web, `"containerPort":`, `"replicas":1,"containerPort":`, 1)
		replayed := new(operation.Operation)
		id := post(t, rawWithDefault, absentBase, specKey).decode(t, replayed)
		if !proto.Equal(first, replayed) || id == firstRequestID || authorities.manifestCalls.Load() != 2 {
			t.Fatalf("replay did not preserve the receipt or independently identify the attempt: %v", replayed)
		}
		known := new(operation.Operation)
		request(t.Context(), http.MethodGet, "/operations/"+first.GetId(), "", "", fixtureToken).decode(t, known)
		if !proto.Equal(first, known) {
			t.Fatalf("common Get returned a different receipt: %v", known)
		}
		post(t, webSpec(8081), absentBase, specKey).fail(t, 409, codes.Aborted, "IDEMPOTENCY_CONFLICT")
		post(t, web, firstBase, specKey).fail(t, 409, codes.Aborted, "IDEMPOTENCY_CONFLICT")
		post(t, web, firstBase, "dl01-dependency-failure").fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		assertCounts(t, admin, 1, 1, 1)
	})

	t.Run("fresh_access_and_dependency_fail_closed", func(t *testing.T) {
		invalid := request(t.Context(), http.MethodGet, environmentPath, "", "", "unknown-token")
		missing := request(t.Context(), http.MethodGet, environmentPath, "", "", "")
		for _, response := range []httpResult{invalid, missing} {
			response.fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
			if !strings.HasPrefix(response.header.Get("WWW-Authenticate"), "Bearer") {
				t.Fatalf("missing bearer challenge: %v", response.header)
			}
		}
		if !bytes.Equal(invalid.body, missing.body) {
			t.Fatalf("missing and invalid credentials exposed distinct response bodies")
		}
		authorities.insufficientACR.Store(true)
		stepUp := request(t.Context(), http.MethodGet, environmentPath, "", "", fixtureToken)
		authorities.insufficientACR.Store(false)
		details := new(rpcstatus.Status)
		if stepUp.err != nil || stepUp.status != http.StatusUnauthorized || protojson.Unmarshal(stepUp.body, details) != nil ||
			details.GetCode() != int32(codes.Unauthenticated) || details.GetMessage() != "authentication level is insufficient" ||
			len(details.GetDetails()) != 0 || !strings.HasPrefix(stepUp.header.Get("WWW-Authenticate"), `Bearer error="insufficient_user_authentication"`) {
			t.Fatalf("unexpected authentication step-up %d %s %v (err=%v)", stepUp.status, stepUp.body, stepUp.header, stepUp.err)
		}

		authorities.denyWrite.Store(true)
		defer authorities.denyWrite.Store(false)
		post(t, web, absentBase, specKey).fail(t, 403, codes.PermissionDenied, "FORBIDDEN_ACTION")
		request(t.Context(), http.MethodGet, "/operations/"+first.GetId(), "", "", fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		if got := get(t).GetCurrent().GetRevision(); got != 1 {
			t.Fatalf("read grant was lost with write grant: %d", got)
		}
		authorities.denyWrite.Store(false)

		authorities.unavailableIdentity.Store(true)
		defer authorities.unavailableIdentity.Store(false)
		request(t.Context(), http.MethodGet, environmentPath, "", "", fixtureToken).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		post(t, web, absentBase, specKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		authorities.unavailableIdentity.Store(false)

		authorities.unavailableDecision.Store(true)
		defer authorities.unavailableDecision.Store(false)
		post(t, web, absentBase, specKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		authorities.unavailableDecision.Store(false)

		authorities.unconfirmed.Store(true)
		defer authorities.unconfirmed.Store(false)
		post(t, web, absentBase, specKey).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.unconfirmed.Store(false)

		authorities.unavailableWAL.Store(true)
		defer authorities.unavailableWAL.Store(false)
		request(t.Context(), http.MethodGet, "/operations/"+first.GetId(), "", "", fixtureToken).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		assertCounts(t, admin, 1, 1, 1)
	})

	t.Run("two_concurrent_keys_and_matching_CAS", func(t *testing.T) {
		// Require both requests to finish the image-check step before either may write.
		gate := &manifestGate{arrived: make(chan struct{}, 2), release: make(chan struct{})}
		authorities.manifestGate.Store(gate)
		defer authorities.manifestGate.Store(nil)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		specs := []string{webSpec(8081), webSpec(8082)}
		results := [2]chan httpResult{make(chan httpResult, 1), make(chan httpResult, 1)}
		for i, candidate := range specs {
			go func() {
				results[i] <- request(ctx, http.MethodPost, environmentPath+":replaceSpec",
					replaceBody(candidate, firstBase), fmt.Sprintf("dl01-race-key-%04d", i), fixtureToken)
			}()
		}
		for range specs {
			select {
			case <-gate.arrived:
			case <-ctx.Done():
				t.Fatal("both mutations did not reach the image check")
			}
		}
		close(gate.release)
		var winner string
		for i := range specs {
			result := <-results[i]
			if result.status != http.StatusOK {
				result.fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
				continue
			}
			if winner != "" {
				t.Fatal("more than one request committed against the same CAS base")
			}
			winner = specs[i]
			saved := new(operation.Operation)
			result.decode(t, saved)
			assertReceipt(t, saved, "saved", 2)
		}
		authorities.manifestGate.Store(nil)
		if winner == "" {
			t.Fatal("no request advanced the revision")
		}
		assertCounts(t, admin, 2, 2, 2)
		current := get(t)
		if current.GetCurrent().GetRevision() != 2 || current.GetWritePrecondition() == firstBase {
			t.Fatalf("winner is not visible at revision 2: %v", current)
		}
		const key = "dl01-matching-state"
		post(t, winner, firstBase, key).fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
		assertCounts(t, admin, 2, 2, 2)
		same := new(operation.Operation)
		post(t, winner, current.GetWritePrecondition(), key).decode(t, same)
		assertReceipt(t, same, "already_current", 2)
		if now := get(t); !proto.Equal(current.GetCurrent(), now.GetCurrent()) || current.GetWritePrecondition() != now.GetWritePrecondition() {
			t.Fatalf("already_current changed the revision or base: %v", now)
		}
		original := new(operation.Operation)
		post(t, web, absentBase, specKey).decode(t, original)
		if !proto.Equal(first, original) {
			t.Fatalf("replay after revision advancement returned a different receipt: %v", original)
		}
		assertCounts(t, admin, 2, 3, 3)
	})

	t.Run("strict_transport_and_unsupported_input", func(t *testing.T) {
		view := get(t)
		request(t.Context(), http.MethodPost, environmentPath+":validateSpec", web+strings.Repeat(" ", 256<<10), "", fixtureToken).
			fail(t, 413, codes.InvalidArgument, "PAYLOAD_TOO_LARGE")
		for _, malformed := range []string{
			strings.Replace(web, `"schemaVersion":`, `"environmentId":"`+fixtureEnvironment+`","schemaVersion":`, 1),
			strings.Replace(web, `"schemaVersion":"1"`, `"schemaVersion":"1","schemaVersion":"1"`, 1),
			strings.Replace(web, `"schemaVersion":"1"`, `"schemaVersion":1`, 1),
		} {
			request(t.Context(), http.MethodPost, environmentPath+":validateSpec", malformed, "", fixtureToken).
				fail(t, 400, codes.InvalidArgument, "INVALID_BODY")
		}
		current, err := protojson.Marshal(view.GetCurrent().GetSpec())
		if err != nil {
			t.Fatal(err)
		}
		for i, item := range []struct{ kind, field, property string }{
			{"route", "/spec/components/0/route", `"route":{"id":"catalog-staging","version":"route-v3"}`},
			{"secret", "/spec/components/0/bindings/0", `"bindings":[{"kind":"secret","envName":"APP_SECRET","ref":{"id":"isc-00000000000000001","version":"1"},"key":"PASSWORD"}]`},
			{"config", "/spec/components/0/bindings/0", `"bindings":[{"kind":"config","envName":"APP_CONFIG","ref":{"id":"icf-00000000000000001","version":"1"},"key":"APP_CONFIG"}]`},
			{"database", "/spec/components/0/bindings/0", `"bindings":[{"kind":"database","envName":"APP_DATABASE","ref":{"id":"staging-db","version":"db-3"},"key":"DATABASE_URL"}]`},
		} {
			t.Run(item.kind, func(t *testing.T) {
				key := "dl01-unsupported-" + item.kind
				nonminimal := strings.Replace(string(current), `"readinessProbe":`, item.property+`,"readinessProbe":`, 1)
				failure := post(t, nonminimal, view.GetWritePrecondition(), key).fail(t, 400, codes.InvalidArgument, "SPEC_INVALID")
				detail := new(errdetails.BadRequest)
				if len(failure.GetDetails()) != 2 || failure.GetDetails()[1].UnmarshalTo(detail) != nil || len(detail.GetFieldViolations()) != 1 {
					t.Fatalf("unsupported reference lacked a typed field violation: %v", failure)
				}
				field := detail.GetFieldViolations()[0]
				if field.GetField() != item.field || field.GetReason() != "UNSUPPORTED" {
					t.Fatalf("wrong unsupported-reference violation: %v", field)
				}
				assertCounts(t, admin, 2, 3+i, 3+i)
				fixed := new(operation.Operation)
				post(t, string(current), view.GetWritePrecondition(), key).decode(t, fixed)
				assertReceipt(t, fixed, "already_current", 2)
				assertCounts(t, admin, 2, 4+i, 4+i)
			})
		}
	})

	t.Run("G01_rule_upgrade_and_key_rotation", func(t *testing.T) {
		rotated, err := service.NewPreconditionKeys("dl01-rotated", map[string][]byte{
			"dl01": oldSigningKey, "dl01-rotated": bytes.Repeat([]byte{2}, 32),
		})
		if err != nil {
			t.Fatal(err)
		}
		normalize := func(request *ioriv1.ApplicationSpec, version int64) (spec.Normalized, error) {
			if version != 2 {
				return spec.NormalizeDL01(request, version)
			}
			candidate := proto.CloneOf(request)
			for _, component := range candidate.GetComponents() {
				if component.GetKind() == "web" && component.Replicas == nil {
					component.Replicas = proto.Int32(2)
				}
			}
			return spec.NormalizeDL01(candidate, spec.Version1)
		}
		upgraded := serveDL01(t, repo, authorities, rotated, service.SpecRules{CurrentVersion: 2, Normalize: normalize})
		upgradedGet := func(path string, response proto.Message) {
			t.Helper()
			upgraded(t.Context(), http.MethodGet, path, "", "", fixtureToken).decode(t, response)
		}
		write := func(ctx context.Context, base, key string) httpResult {
			return upgraded(ctx, http.MethodPost, environmentPath+":replaceSpec", replaceBody(web, base), key, fixtureToken)
		}
		previousCalls := authorities.manifestCalls.Load()
		authorities.unavailableManifest.Store(true)
		defer authorities.unavailableManifest.Store(false)
		replayed := new(operation.Operation)
		newID := write(t.Context(), absentBase, specKey).decode(t, replayed)
		historical := new(operation.Operation)
		upgradedGet("/operations/"+first.GetId(), historical)
		if !proto.Equal(first, replayed) || !proto.Equal(first, historical) || newID == firstRequestID ||
			authorities.manifestCalls.Load() != previousCalls {
			t.Fatalf("G01 replay did not preserve the old receipt across a rule and signing-key change: %v, %v", replayed, historical)
		}
		assertCounts(t, admin, 2, 7, 7)
		authorities.unavailableManifest.Store(false)

		base := get(t).GetWritePrecondition()
		gate := &manifestGate{arrived: make(chan struct{}, 1), release: make(chan struct{})}
		authorities.manifestGate.Store(gate)
		defer authorities.manifestGate.Store(nil)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		const raceKey = "dl01-G01-same-key-race"
		waiting := make(chan httpResult, 1)
		go func() { waiting <- write(ctx, base, raceKey) }()
		select {
		case <-gate.arrived:
		case <-ctx.Done():
			t.Fatal("new-rule writer did not reach D4 after its initial receipt miss")
		}
		authorities.manifestGate.Store(nil)
		winner := new(operation.Operation)
		winnerID := post(t, web, base, raceKey).decode(t, winner)
		assertReceipt(t, winner, "saved", 3)
		close(gate.release)
		concurrent := new(operation.Operation)
		waitingID := (<-waiting).decode(t, concurrent)
		if !proto.Equal(winner, concurrent) || winnerID == waitingID {
			t.Fatalf("new-rule writer after initial miss did not use the winner's receipt: %v, %v", winner, concurrent)
		}
		assertCounts(t, admin, 3, 8, 8)

		current := new(ioriv1.EnvironmentView)
		upgradedGet(environmentPath, current)
		if !strings.HasPrefix(current.GetWritePrecondition(), "v1.dl01-rotated.") || current.GetCurrent().GetNormalizationVersion() != 1 {
			t.Fatalf("fresh key or old-rule snapshot missing: %v", current)
		}
		newIntent := new(operation.Operation)
		write(t.Context(), current.GetWritePrecondition(), "dl01-G01-new-intent").decode(t, newIntent)
		assertReceipt(t, newIntent, "saved", 4)
		updated := new(ioriv1.EnvironmentView)
		upgradedGet(environmentPath, updated)
		snapshot := updated.GetCurrent()
		components := snapshot.GetSpec().GetComponents()
		if snapshot.GetRevision() != 4 || snapshot.GetNormalizationVersion() != 2 || len(components) != 1 || components[0].GetReplicas() != 2 {
			t.Fatalf("new intent did not adopt the new defaults: %v", updated)
		}
		assertCounts(t, admin, 4, 9, 9)
	})

	t.Run("lost_HTTPS_response_after_commit", func(t *testing.T) {
		const key = "dl01-post-commit-loss"
		body := replaceBody(webSpec(8083), get(t).GetWritePrecondition())
		gate := &walGate{arrived: make(chan struct{}, 1), release: make(chan struct{})}
		authorities.walGate.Store(gate)
		release := func() {
			if authorities.walGate.CompareAndSwap(gate, nil) {
				close(gate.release)
			}
		}
		defer release()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		write := func(ctx context.Context) httpResult {
			return request(ctx, http.MethodPost, environmentPath+":replaceSpec", body, key, fixtureToken)
		}
		lost := make(chan httpResult, 1)
		go func() { lost <- write(ctx) }()
		select {
		case <-gate.arrived:
		case result := <-lost:
			t.Fatalf("HTTPS request finished before WAL confirmation pause: %d %s (err=%v)", result.status, result.body, result.err)
		case <-ctx.Done():
			t.Fatal("mutation did not reach post-commit WAL confirmation")
		}

		var originalID, originalRequestID string
		var originalAt time.Time
		var revision int64
		if err := admin.QueryRow(ctx, `SELECT r.operation_id, r.committed_at, r.revision, a.request_id
			FROM iori.operation_receipts AS r JOIN iori.audit_events AS a USING (operation_id)
			WHERE r.environment_id = $1 AND r.idempotency_key = $2`, fixtureEnvironment, key).
			Scan(&originalID, &originalAt, &revision, &originalRequestID); err != nil {
			t.Fatalf("committed receipt was not visible before sending the HTTPS response: %v", err)
		}
		if !ids.IsValid(originalID, "ior") || originalAt.IsZero() || revision != 5 || originalRequestID == "" {
			t.Fatalf("unexpected committed receipt before disconnect: %q %v revision %d (attempt %q)", originalID, originalAt, revision, originalRequestID)
		}
		assertCounts(t, admin, 5, 10, 10)

		cancel()
		if result := <-lost; !errors.Is(result.err, context.Canceled) || result.status != 0 || len(result.body) != 0 {
			t.Fatalf("client did not lose the response: %d %s (err=%v)", result.status, result.body, result.err)
		}
		release()

		replayed := new(operation.Operation)
		retryRequestID := write(t.Context()).decode(t, replayed)
		assertReceipt(t, replayed, "saved", revision)
		receipt := new(ioriv1.ReplaceSpecReceipt)
		if err := replayed.GetResponse().UnmarshalTo(receipt); err != nil {
			t.Fatal(err)
		}
		if replayed.GetId() != originalID || retryRequestID == originalRequestID ||
			!replayed.GetCreatedAt().AsTime().Equal(originalAt) || !receipt.GetCommittedAt().AsTime().Equal(originalAt) {
			t.Fatalf("retry did not recover the original receipt: %v (attempt %q)", replayed, retryRequestID)
		}
		assertCounts(t, admin, 5, 10, 10)
	})
}

func serveDL01(t *testing.T, repo *store.Store, authorities *testAuthorities, keys *service.PreconditionKeys,
	rules service.SpecRules) func(context.Context, string, string, string, string, string) httpResult {
	t.Helper()
	svc, err := service.New(repo, authorities, authorities, testManifest{authorities}, keys, rules)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := apihttp.New(svc, authorities, true)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 8 * time.Second
	return func(ctx context.Context, method, path, body, key, bearer string) httpResult {
		return callHTTP(ctx, client, server.URL, method, path, body, key, bearer)
	}
}

func testPool(t *testing.T, socket, user string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("user=" + user + " dbname=postgres host=" + socket + " port=5432 sslmode=disable connect_timeout=5")
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns = 6
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func mustExec(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func assertCounts(t *testing.T, pool *pgxpool.Pool, revision, receipt, audit int) {
	t.Helper()
	var got [3]int
	err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM iori.spec_revisions), (SELECT count(*) FROM iori.operation_receipts),
		(SELECT count(*) FROM iori.audit_events)`).Scan(&got[0], &got[1], &got[2])
	if want := [3]int{revision, receipt, audit}; err != nil || got != want {
		t.Fatalf("rows [revision receipt audit] = %v, want %v (err=%v)", got, want, err)
	}
}

func assertReceipt(t *testing.T, response *operation.Operation, result string, revision int64) {
	t.Helper()
	receipt := new(ioriv1.ReplaceSpecReceipt)
	if !response.GetDone() || !ids.IsValid(response.GetId(), "ior") || response.GetResponse() == nil ||
		response.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != result || receipt.GetRevision() != revision ||
		receipt.GetAddress().GetEnvironmentId() != fixtureEnvironment || receipt.GetCommittedAt() == nil || !receipt.GetCommittedAt().IsValid() {
		t.Fatalf("unexpected operation, wanted %q revision %d: %v", result, revision, response)
	}
}

func webSpec(port int) string {
	return fmt.Sprintf(`{"schemaVersion":"1","components":[{"componentId":"catalog","kind":"web","image":"registry.example.com/shop/catalog@sha256:%s","containerPort":%d,"readinessProbe":{"port":%d,"path":"/healthz"}}]}`,
		strings.Repeat("a", 64), port, port)
}

func replaceBody(spec, base string) string {
	return fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, base, spec)
}

type httpResult struct {
	status int
	header http.Header
	body   []byte
	err    error
}

func callHTTP(ctx context.Context, client *http.Client, origin, method, path, body, key, bearer string) httpResult {
	req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
	if err != nil {
		return httpResult{err: err}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpResult{err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return httpResult{status: resp.StatusCode, header: resp.Header, body: data, err: err}
}

func (r httpResult) decode(t *testing.T, message proto.Message) string {
	t.Helper()
	if r.err != nil || r.status != http.StatusOK {
		t.Fatalf("wanted 200, got %d %s (err=%v)", r.status, r.body, r.err)
	}
	if err := protojson.Unmarshal(r.body, message); err != nil {
		t.Fatalf("invalid protobuf JSON %s: %v", r.body, err)
	}
	if id := r.header.Get("X-Request-Id"); id != "" {
		return id
	}
	t.Fatal("missing X-Request-Id")
	return ""
}

func (r httpResult) fail(t *testing.T, status int, code codes.Code, reason string) *rpcstatus.Status {
	t.Helper()
	if r.err != nil || r.status != status {
		t.Fatalf("wanted %d %s, got %d %s (err=%v)", status, reason, r.status, r.body, r.err)
	}
	if r.header.Get("X-Request-Id") == "" {
		t.Fatal("missing X-Request-Id on failure response")
	}
	result := new(rpcstatus.Status)
	info := new(errdetails.ErrorInfo)
	if err := protojson.Unmarshal(r.body, result); err != nil || result.GetCode() != int32(code) || len(result.GetDetails()) == 0 ||
		result.GetDetails()[0].UnmarshalTo(info) != nil || info.GetDomain() != "iori.kacho.cloud" || info.GetReason() != reason {
		t.Fatalf("wanted gRPC %v with ErrorInfo %s, got %s (err=%v)", code, reason, r.body, err)
	}
	return result
}
