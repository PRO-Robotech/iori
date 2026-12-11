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
	"github.com/jackc/pgx/v5"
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
	secondEnvironment  = "ien-00000000000000002"
	unknownEnvironment = "ien-00000000000000003"
	fixtureToken       = "dl01-test-token"
	ciToken            = "dl01-ci-test-token"
	ciSubject          = "service_account:dl01-ci"
	environmentPath    = "/iori/v1/environments/" + fixtureEnvironment
	secondPath         = "/iori/v1/environments/" + secondEnvironment
	specKey            = "dl01-first-write-key"
)

type testAuthorities struct {
	unavailableIdentity      atomic.Bool
	unavailableDecision      atomic.Bool
	unavailableRegister      atomic.Bool
	lateIdentityRefusal      atomic.Bool
	ciRead                   atomic.Bool
	denyWrite                atomic.Bool
	allowDatabaseOrder       atomic.Bool
	unavailableDatabaseOrder atomic.Bool
	databaseOrderChecks      atomic.Int32
	unconfirmed              atomic.Bool
	insufficientACR          atomic.Bool
	unavailableManifest      atomic.Bool
	retirementFixture        atomic.Bool
	unavailableWAL           atomic.Bool
	manifestCalls            atomic.Int32
	permissionCalls          atomic.Int32
	registrationCalls        atomic.Int32
	manifestGate             atomic.Pointer[manifestGate]
	walGate                  atomic.Pointer[walGate]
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
	if bearer == ciToken {
		return access.Actor{SubjectID: ciSubject, ClientID: "dl01-ci", ExpiresAt: time.Now().Add(time.Minute)}, nil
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
	a.permissionCalls.Add(1)
	if a.lateIdentityRefusal.Load() {
		return false, access.ErrUnauthenticated
	}
	if a.unavailableDecision.Load() {
		return false, access.ErrUnavailable
	}
	if (actor.SubjectID != "user:dl01" && actor.SubjectID != ciSubject) ||
		(object != "iori_environment:"+fixtureEnvironment && object != "iori_environment:"+secondEnvironment) {
		return false, nil
	}
	switch relation {
	case "v_readenvironment":
		return actor.SubjectID != ciSubject || a.ciRead.Load(), nil
	case "v_writespec":
		return !a.denyWrite.Load(), nil
	case "v_requestdatabase":
		a.databaseOrderChecks.Add(1)
		if a.unavailableDatabaseOrder.Load() {
			return false, access.ErrUnavailable
		}
		return a.allowDatabaseOrder.Load() && actor.SubjectID == "user:dl01" && actor.ClientID == "dl01" && actor.AccountID == "", nil
	default:
		return false, nil
	}
}

func (a *testAuthorities) Confirmed(_ context.Context, address store.Address) (bool, error) {
	a.registrationCalls.Add(1)
	if a.unavailableRegister.Load() {
		return false, access.ErrUnavailable
	}
	return !a.unconfirmed.Load() && address.AccountID == fixtureAccount && address.ProjectID == fixtureProject &&
		address.ApplicationID == fixtureApplication && (address.EnvironmentID == fixtureEnvironment || address.EnvironmentID == secondEnvironment), nil
}

type testManifest struct{ authorities *testAuthorities }

func (m testManifest) CheckWithEvidence(ctx context.Context, target store.Environment, spec *ioriv1.ApplicationSpec) (string, time.Time, error) {
	a := m.authorities
	a.manifestCalls.Add(1)
	if a.unavailableManifest.Load() {
		return "", time.Time{}, errors.New("test registry unavailable")
	}
	components := spec.GetComponents()
	image := "registry.example.com/shop/catalog@sha256:" + strings.Repeat("a", 64)
	supportedComponents := len(components) == 1 || (a.retirementFixture.Load() && len(components) == 2 &&
		components[1].GetComponentId() == "obsolete" && components[1].GetImage() == image)
	if (target.Address.EnvironmentID != fixtureEnvironment && target.Address.EnvironmentID != secondEnvironment) ||
		len(target.Platforms) != 1 || target.Platforms[0] != "linux/amd64" ||
		!supportedComponents || components[0].GetComponentId() != "catalog" || components[0].GetImage() != image {
		return "", time.Time{}, errors.New("image check was not bound to the expected target and OCI digest")
	}
	if gate := a.manifestGate.Load(); gate != nil {
		select {
		case gate.arrived <- struct{}{}:
		case <-ctx.Done():
			return "", time.Time{}, ctx.Err()
		}
		select {
		case <-gate.release:
		case <-ctx.Done():
			return "", time.Time{}, ctx.Err()
		}
	}
	return "", time.Time{}, nil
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
	const database = "iori_dl01_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_dl01_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_dl01_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed) VALUES ($1,$2,$3,'catalog',true)`,
		fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'preview',false)`, fixtureAccount, fixtureProject, fixtureApplication, secondEnvironment)

	authorities := new(testAuthorities)
	repo, err := store.New(testPoolInDB(t, socket, "iori_dl01_runtime", database), authorities)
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
		assertPublicTerminalOperation(t, func(method, path string) httpResult {
			return request(t.Context(), method, path, "", "", fixtureToken)
		}, first)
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
		assertPublicHiddenOperation(t, func(method, path string) httpResult {
			return request(t.Context(), method, path, "", "", fixtureToken)
		}, first.GetId())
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
		path := "/operations/" + first.GetId()
		assertPublicOperationUnavailable(t, request(t.Context(), http.MethodGet, path, "", "", fixtureToken))
		assertPublicOperationUnavailable(t, request(t.Context(), http.MethodPost, path+":cancel", "", "", fixtureToken))
		post(t, web, absentBase, specKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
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

		authorities.unavailableWAL.Store(true)
		defer authorities.unavailableWAL.Store(false)
		path := "/operations/" + originalID
		assertPublicOperationUnavailable(t, request(t.Context(), http.MethodGet, path, "", "", fixtureToken))
		assertPublicOperationUnavailable(t, request(t.Context(), http.MethodPost, path+":cancel", "", "", fixtureToken))
		assertPublicOperationUnavailable(t, write(t.Context()))
		assertCounts(t, admin, 5, 10, 10)
		authorities.unavailableWAL.Store(false)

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

	t.Run("G02_writer_only_uses_transferred_base", func(t *testing.T) {
		reader := get(t)
		base := reader.GetWritePrecondition()
		path := "/iori/v1/environments/" + reader.GetEnvironment().GetId()
		if path != environmentPath || base == "" || reader.GetCurrent().GetRevision() != 5 {
			t.Fatalf("reader did not obtain the exact target and current base: %v", reader)
		}
		readAsCI := func(path string) httpResult {
			return request(t.Context(), http.MethodGet, path, "", "", ciToken)
		}
		writeAsCI := func(path, document, base, key string) httpResult {
			return request(t.Context(), http.MethodPost, path+":replaceSpec", replaceBody(document, base), key, ciToken)
		}
		hidden := readAsCI(path)
		hidden.fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		missing := readAsCI("/iori/v1/environments/" + unknownEnvironment)
		missing.fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		if !bytes.Equal(hidden.body, missing.body) {
			t.Fatal("writer-only read reveals whether the target exists")
		}

		const key = "dl01-g02-transferred-key"
		document := webSpec(8084)
		pending := writeAsCI(secondPath, document, base, key).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		info := new(errdetails.ErrorInfo)
		if pending.GetDetails()[0].UnmarshalTo(info) != nil || info.GetMetadata()["nextAction"] != "complete_registration" {
			t.Fatalf("pending registration did not explain the next action: %v", pending)
		}
		assertCounts(t, admin, 5, 10, 10)
		mustExec(t, admin, `UPDATE iori.environments SET confirmed = true WHERE environment_id = $1`, secondEnvironment)
		wrong := writeAsCI(secondPath, document, base, key).fail(t, 400, codes.InvalidArgument, "INVALID_PRECONDITION")
		violation := new(errdetails.BadRequest)
		if len(wrong.GetDetails()) != 2 || wrong.GetDetails()[1].UnmarshalTo(violation) != nil || len(violation.GetFieldViolations()) != 1 ||
			violation.GetFieldViolations()[0].GetField() != "/writePrecondition" {
			t.Fatalf("wrong-target base lacked a typed field violation: %v", wrong)
		}
		assertCounts(t, admin, 5, 10, 10)

		saved := new(operation.Operation)
		writeAsCI(path, document, base, key).decode(t, saved)
		assertReceipt(t, saved, "saved", 6)
		if saved.GetPrincipalType() != "service_account" || saved.GetPrincipalId() != "dl01-ci" {
			t.Fatalf("write was attributed to the reader instead of CI: %v", saved)
		}
		known := new(operation.Operation)
		request(t.Context(), http.MethodGet, "/operations/"+saved.GetId(), "", "", ciToken).decode(t, known)
		if !proto.Equal(saved, known) {
			t.Fatalf("writer-only operation Get returned a different receipt: %v", known)
		}
		readDenied := readAsCI(path)
		readDenied.fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		if !bytes.Equal(readDenied.body, missing.body) {
			t.Fatal("successful write or operation Get leaked the resulting declaration to CI")
		}
		assertCounts(t, admin, 6, 11, 11)

		nextDocument := webSpec(8085)
		writeAsCI(path, nextDocument, base, "dl01-g02-stale-base").fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
		assertCounts(t, admin, 6, 11, 11)
		refreshed := get(t)
		if refreshed.GetWritePrecondition() == base || refreshed.GetCurrent().GetRevision() != 6 {
			t.Fatalf("reader did not refresh the original target after CAS conflict: %v", refreshed)
		}
		fresh := new(operation.Operation)
		writeAsCI(path, nextDocument, refreshed.GetWritePrecondition(), "dl01-g02-fresh-base").decode(t, fresh)
		assertReceipt(t, fresh, "saved", 7)
		readAsCI(path).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		defer authorities.ciRead.Store(false)
		authorities.ciRead.Store(true)
		visible := new(ioriv1.EnvironmentView)
		readAsCI(path).decode(t, visible)
		if visible.GetCurrent().GetRevision() != 7 || !proto.Equal(visible, get(t)) {
			t.Fatalf("adding only read permission did not reveal the saved target: %v", visible)
		}
		assertCounts(t, admin, 7, 12, 12)
	})

	t.Run("W01_late_revocation_and_hidden_registration_outage", func(t *testing.T) {
		base := get(t).GetWritePrecondition()
		if base == "" {
			t.Fatal("fresh write requires a current, readable base")
		}
		attempts := func() []httpResult {
			return []httpResult{
				request(t.Context(), http.MethodGet, environmentPath, "", "", fixtureToken),
				post(t, webSpec(8086), base, "dl01-late-check-new-write"),
				post(t, web, absentBase, specKey),
				request(t.Context(), http.MethodGet, "/operations/"+first.GetId(), "", "", fixtureToken),
			}
		}
		early := request(t.Context(), http.MethodGet, environmentPath, "", "", "")
		early.fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
		permissions := authorities.permissionCalls.Load()
		registrations := authorities.registrationCalls.Load()
		defer authorities.lateIdentityRefusal.Store(false)
		authorities.lateIdentityRefusal.Store(true)
		for _, response := range attempts() {
			response.fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
			if !bytes.Equal(response.body, early.body) || response.header.Get("WWW-Authenticate") != early.header.Get("WWW-Authenticate") {
				t.Fatalf("late revocation did not use the neutral authentication refusal: %s", response.body)
			}
		}
		if authorities.permissionCalls.Load() != permissions+4 || authorities.registrationCalls.Load() != registrations {
			t.Fatal("late revocation did not stop all four admitted credentials at the permission authority")
		}
		authorities.lateIdentityRefusal.Store(false)
		assertCounts(t, admin, 7, 12, 12)

		defer authorities.unavailableDecision.Store(false)
		authorities.unavailableDecision.Store(true)
		for _, response := range attempts() {
			response.fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
			if response.header.Get("WWW-Authenticate") != "" {
				t.Fatal("late authority outage sent an authentication challenge")
			}
		}
		if authorities.permissionCalls.Load() != permissions+8 || authorities.registrationCalls.Load() != registrations {
			t.Fatal("late authority outage did not stop all four admitted credentials at the permission authority")
		}
		authorities.unavailableDecision.Store(false)

		hidden := request(t.Context(), http.MethodGet, environmentPath, "", "", ciToken)
		hidden.fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		defer authorities.unavailableRegister.Store(false)
		authorities.unavailableRegister.Store(true)
		outage := request(t.Context(), http.MethodGet, environmentPath, "", "", ciToken)
		outage.fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		if !bytes.Equal(hidden.body, outage.body) || authorities.registrationCalls.Load() != registrations {
			t.Fatal("hidden reads exposed the registration outage or reached its authority")
		}
		allowed := request(t.Context(), http.MethodGet, environmentPath, "", "", fixtureToken)
		allowed.fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		if allowed.header.Get("WWW-Authenticate") != "" || authorities.registrationCalls.Load() != registrations+1 {
			t.Fatal("registration outage control did not reach its authority or exposed an authentication challenge")
		}
		assertCounts(t, admin, 7, 12, 12)
	})

	t.Run("two_concurrent_keys_on_absent_base", func(t *testing.T) {
		read := func() *ioriv1.EnvironmentView {
			view := new(ioriv1.EnvironmentView)
			request(t.Context(), http.MethodGet, secondPath, "", "", fixtureToken).decode(t, view)
			return view
		}
		before := read()
		base := before.GetWritePrecondition()
		if before.GetEnvironment().GetId() != secondEnvironment || before.GetSpecState() != "absent" || before.GetCurrent() != nil || base == "" {
			t.Fatalf("expected no declaration before the two first writers: %v", before)
		}
		gate := &manifestGate{arrived: make(chan struct{}, 2), release: make(chan struct{})}
		authorities.manifestGate.Store(gate)
		defer authorities.manifestGate.Store(nil)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		ports := [2]int{8090, 8091}
		results := [2]chan httpResult{make(chan httpResult, 1), make(chan httpResult, 1)}
		for i, port := range ports {
			go func() {
				results[i] <- request(ctx, http.MethodPost, secondPath+":replaceSpec", replaceBody(webSpec(port), base),
					fmt.Sprintf("dl01-absent-base-%d", i), fixtureToken)
			}()
		}
		for range ports {
			select {
			case <-gate.arrived:
			case <-ctx.Done():
				t.Fatal("both writers did not reach D4 on the absent base")
			}
		}
		close(gate.release)
		winnerPort := 0
		for i, result := range results {
			response := <-result
			if response.status != http.StatusOK {
				response.fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
				continue
			}
			if winnerPort != 0 {
				t.Fatal("both absent-base writers created a first revision")
			}
			winnerPort = ports[i]
			receipt := new(operation.Operation)
			response.decode(t, receipt)
			assertTargetReceipt(t, receipt, secondEnvironment, "saved", 1)
		}
		authorities.manifestGate.Store(nil)
		current := read().GetCurrent()
		components := current.GetSpec().GetComponents()
		if winnerPort == 0 || current.GetRevision() != 1 || len(components) != 1 || components[0].GetContainerPort() != int32(winnerPort) {
			t.Fatalf("first revision does not match the winning writer: %v", current)
		}
		assertCounts(t, admin, 8, 13, 13)
	})

	t.Run("rollback_after_revision_and_head_before_receipt", func(t *testing.T) {
		const key = "dl01-after-head-rollback"
		before := get(t)
		if before.GetCurrent().GetRevision() != 7 || before.GetWritePrecondition() == "" {
			t.Fatalf("unexpected base before rollback injection: %v", before)
		}
		mustExec(t, admin, `CREATE FUNCTION iori.dl01_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $test$
			BEGIN
				IF EXISTS (SELECT 1 FROM iori.spec_heads AS h JOIN iori.spec_revisions AS r
					USING (account_id, project_id, application_id, environment_id, revision)
					WHERE (h.account_id, h.project_id, h.application_id, h.environment_id, h.revision) =
						(NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision)) THEN
					RAISE check_violation USING MESSAGE = 'DL01 forced failure after the new revision and head';
				END IF;
				RETURN NEW;
			END;
			$test$`)
		removeTrigger := func() {
			mustExec(t, admin, `DROP TRIGGER IF EXISTS dl01_fail_receipt ON iori.operation_receipts`)
			mustExec(t, admin, `DROP FUNCTION IF EXISTS iori.dl01_fail_receipt()`)
		}
		defer removeTrigger()
		mustExec(t, admin, `CREATE TRIGGER dl01_fail_receipt BEFORE INSERT ON iori.operation_receipts
			FOR EACH ROW WHEN (NEW.idempotency_key = 'dl01-after-head-rollback') EXECUTE FUNCTION iori.dl01_fail_receipt()`)

		document, base := webSpec(8086), before.GetWritePrecondition()
		post(t, document, base, key).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		assertCounts(t, admin, 8, 13, 13)
		if after := get(t); !proto.Equal(before, after) {
			t.Fatalf("failed transaction changed the previously readable head: %v", after)
		}
		removeTrigger()
		recovered := new(operation.Operation)
		post(t, document, base, key).decode(t, recovered)
		assertReceipt(t, recovered, "saved", 8)
		if saved := get(t); saved.GetCurrent().GetRevision() != 8 || saved.GetWritePrecondition() == base {
			t.Fatalf("same key did not advance the head after removing the trigger: %v", saved)
		}
		assertCounts(t, admin, 9, 14, 14)
	})

	t.Run("A44_same_intent_after_local_registration_confirmation", func(t *testing.T) {
		read := func() httpResult {
			return request(t.Context(), http.MethodGet, secondPath, "", "", fixtureToken)
		}
		before := new(ioriv1.EnvironmentView)
		read().decode(t, before)
		base := before.GetWritePrecondition()
		if before.GetEnvironment().GetId() != secondEnvironment || before.GetCurrent().GetRevision() != 1 || base == "" {
			t.Fatalf("expected a valid base for the exact, already saved environment: %v", before)
		}
		const key = "dl01-a44-same-intent"
		body := replaceBody(webSpec(8092), base)
		write := func() httpResult {
			return request(t.Context(), http.MethodPost, secondPath+":replaceSpec", body, key, ciToken)
		}
		mustExec(t, admin, `UPDATE iori.environments SET confirmed = false WHERE environment_id = $1`, secondEnvironment)
		write().fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		registrations := authorities.registrationCalls.Load()
		defer authorities.unavailableRegister.Store(false)
		authorities.unavailableRegister.Store(true)
		read().fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		if authorities.registrationCalls.Load() != registrations {
			t.Fatal("read of a locally pending target reached the unavailable registration authority")
		}
		authorities.unavailableRegister.Store(false)
		assertCounts(t, admin, 9, 14, 14)

		mustExec(t, admin, `UPDATE iori.environments SET confirmed = true WHERE environment_id = $1`, secondEnvironment)
		saved := new(operation.Operation)
		write().decode(t, saved)
		assertTargetReceipt(t, saved, secondEnvironment, "saved", 2)
		after := new(ioriv1.EnvironmentView)
		read().decode(t, after)
		if after.GetCurrent().GetRevision() != 2 || after.GetWritePrecondition() == base {
			t.Fatalf("same intent did not become readable after registration was confirmed: %v", after)
		}
		assertCounts(t, admin, 10, 15, 15)
	})
}

func serveDL01(t *testing.T, repo *store.Store, authorities *testAuthorities, keys *service.PreconditionKeys,
	rules service.SpecRules) func(context.Context, string, string, string, string, string) httpResult {
	t.Helper()
	svc, err := service.New(repo, authorities, authorities, testManifest{authorities}, keys, rules)
	if err != nil {
		t.Fatal(err)
	}
	return serveHTTP(t, svc, authorities)
}

func serveHTTP(t *testing.T, svc *service.Service, authorities access.Authority) func(context.Context, string, string, string, string, string) httpResult {
	t.Helper()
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
	return testPoolInDB(t, socket, user, "postgres")
}

func newTestDatabase(t *testing.T, socket, name string) *pgxpool.Pool {
	t.Helper()
	cluster := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	quotedName := pgx.Identifier{name}.Sanitize()
	mustExec(t, cluster, `CREATE DATABASE `+quotedName)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, `DROP DATABASE `+quotedName); err != nil {
			t.Errorf("drop PostgreSQL fixture database: %v", err)
		}
	})
	admin := testPoolInDB(t, socket, "iori_dl01_admin", name)
	if err := store.Migrate(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	return admin
}

func testPoolInDB(t *testing.T, socket, user, database string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("user=" + user + " dbname=" + database + " host=" + socket + " port=5432 sslmode=disable connect_timeout=5")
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
	assertTargetReceipt(t, response, fixtureEnvironment, result, revision)
}

func assertTargetReceipt(t *testing.T, response *operation.Operation, environment, result string, revision int64) {
	t.Helper()
	receipt := new(ioriv1.ReplaceSpecReceipt)
	if !response.GetDone() || !ids.IsValid(response.GetId(), "ior") || response.GetResponse() == nil ||
		response.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != result || receipt.GetRevision() != revision ||
		receipt.GetAddress().GetEnvironmentId() != environment || receipt.GetCommittedAt() == nil || !receipt.GetCommittedAt().IsValid() {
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
