// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	joinedEffectController  = "controller"
	joinedEffectSubject     = "service_account:" + joinedEffectController
	joinedEffectGuardBearer = "guard-current"
	joinedEffectOwnerBearer = "effect-current"
	joinedEffectGuardClient = "guard-client"
	joinedEffectOwnerClient = "effect-client"
	joinedEffectTargetID    = "target-a"
	joinedEffectComponentID = "web"
	joinedEffectGeneration  = 1
	joinedEffectRevision    = 1
)

type joinedEffectServiceFixture struct {
	Controller            *service.Controller
	Address               store.Address
	TargetID, ComponentID string
	Generation, Revision  int64
	authority             *joinedEffectServiceAuthority
	admin                 *pgxpool.Pool
}

type joinedEffectServiceCounters struct {
	GuardChecks, EffectChecks, DeniedChecks    int64
	Registrations, PlacementReads, QuotaDebits int64
}

type joinedEffectQuotaSnapshot struct {
	Present    bool
	Credit     int64
	RefilledAt time.Time
}

// openJoinedEffectService uses the official DL01 PostgreSQL fixture and the
// production Controller and repository. Registration, current IAM permission,
// placement and standby confirmation are explicit test authorities. The
// Effect process supplies the physical read and its own fence journal.
func openJoinedEffectService(t *testing.T) *joinedEffectServiceFixture {
	t.Helper()
	ctx := t.Context()
	admin, runtime := openJoinedEffectPostgres(t)
	address := store.Address{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: joinedEffectTargetID}})
	if !ok {
		t.Fatal("invalid joined Effect target")
	}
	authority := &joinedEffectServiceAuthority{address: address, targets: targets, targetsDigest: digest}
	repo, err := store.New(runtime, authority)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	authority.specDigest = seedJoinedEffectAssignment(t, admin, repo, address, targets, digest)

	preconditionKey := sha256.Sum256([]byte("joined Effect fixture precondition"))
	preconditions, err := service.NewPreconditionKeys("fixture", map[string][]byte{"fixture": preconditionKey[:]})
	if err != nil {
		t.Fatal(err)
	}
	cursorKey := sha256.Sum256([]byte("joined Effect fixture cursor"))
	cursors, err := service.NewCursorKeys("fixture", map[string][]byte{"fixture": cursorKey[:]})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, authority, authority, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeV1})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authority)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAssignments(repo, authority, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithRequestQuota(func(ctx context.Context, subject string, scope store.Address, mutation bool) (time.Duration, error) {
		if subject != joinedEffectSubject || scope != (store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID}) || mutation {
			return 0, errors.New("unexpected joined Effect quota scope")
		}
		delay, err := repo.SpendRequestQuota(ctx, subject, scope, false, true)
		if err == nil && delay == 0 {
			authority.quotaDebits.Add(1)
		}
		return delay, err
	})
	if err != nil {
		t.Fatal(err)
	}
	controller := svc.Controller(authority)
	if controller == nil {
		t.Fatal("joined Effect controller was not installed")
	}
	return &joinedEffectServiceFixture{
		Controller: controller, Address: address, TargetID: joinedEffectTargetID, ComponentID: joinedEffectComponentID,
		Generation: joinedEffectGeneration, Revision: joinedEffectRevision, authority: authority, admin: admin,
	}
}

func (f *joinedEffectServiceFixture) Verifier(t *testing.T, guardURI, effectURI string) (ControllerVerifier, ControllerProfile, ControllerProfile) {
	t.Helper()
	if guardURI == effectURI {
		t.Fatal("joined Effect roles require separate TLS identities")
	}
	guard := ControllerProfile{PeerURI: guardURI, SubjectID: joinedEffectSubject, ClientID: joinedEffectGuardClient, AccountID: f.Address.AccountID}
	effect := ControllerProfile{PeerURI: effectURI, SubjectID: joinedEffectSubject, ClientID: joinedEffectOwnerClient, AccountID: f.Address.AccountID}
	profiles := joinedEffectProfiles{guardURI: guard, effectURI: effect}
	verifier, err := NewBoundControllerVerifier(f.authority, profiles, ControllerAudiences{Public: "joined-effect-public", Private: f.authority.Audience()})
	if err != nil || !guard.Valid() || !effect.Valid() {
		t.Fatalf("invalid joined Effect controller profiles: %v", err)
	}
	return verifier, guard, effect
}

// Revoke changes the current relation for the assigned subject. Its bearer
// remains authenticated, so the late request must reach the service check.
func (f *joinedEffectServiceFixture) Revoke(revoked bool) { f.authority.revoked.Store(revoked) }

func (f *joinedEffectServiceFixture) Counters() joinedEffectServiceCounters {
	a := f.authority
	return joinedEffectServiceCounters{
		GuardChecks: a.guardChecks.Load(), EffectChecks: a.effectChecks.Load(), DeniedChecks: a.deniedChecks.Load(),
		Registrations: a.registrations.Load(), PlacementReads: a.placementReads.Load(), QuotaDebits: a.quotaDebits.Load(),
	}
}

func (f *joinedEffectServiceFixture) OrdinaryQuota(ctx context.Context) (joinedEffectQuotaSnapshot, error) {
	var quota joinedEffectQuotaSnapshot
	err := f.admin.QueryRow(ctx, `SELECT credit, refilled_at FROM iori.request_quotas
		WHERE account_id = $1 AND project_id = $2 AND subject_id = $3 AND NOT mutation`,
		f.Address.AccountID, f.Address.ProjectID, joinedEffectSubject).Scan(&quota.Credit, &quota.RefilledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return joinedEffectQuotaSnapshot{}, nil
	}
	if err != nil {
		return joinedEffectQuotaSnapshot{}, err
	}
	quota.Present = true
	quota.RefilledAt = quota.RefilledAt.UTC()
	return quota, nil
}

type joinedEffectProfiles map[string]ControllerProfile

func (p joinedEffectProfiles) ReadControllerProfile(ctx context.Context, peer string) (ControllerProfile, bool, error) {
	if ctx.Err() != nil {
		return ControllerProfile{}, false, ctx.Err()
	}
	profile, found := p[peer]
	return profile, found, nil
}

type joinedEffectServiceAuthority struct {
	address                     store.Address
	targets                     []store.FenceTarget
	targetsDigest, specDigest   string
	revoked                     atomic.Bool
	guardChecks, effectChecks   atomic.Int64
	deniedChecks, registrations atomic.Int64
	placementReads, quotaDebits atomic.Int64
}

func (*joinedEffectServiceAuthority) Audience() string { return "joined-effect-private" }

func (a *joinedEffectServiceAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if ctx.Err() != nil {
		return access.Actor{}, ctx.Err()
	}
	var client string
	switch bearer {
	case joinedEffectGuardBearer:
		client = joinedEffectGuardClient
	case joinedEffectOwnerBearer:
		client = joinedEffectOwnerClient
	default:
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: joinedEffectSubject, ClientID: client, AccountID: a.address.AccountID, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (a *joinedEffectServiceAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if actor.SubjectID != joinedEffectSubject || actor.AccountID != a.address.AccountID || !time.Now().Before(actor.ExpiresAt) ||
		object != "iori_environment:"+a.address.EnvironmentID || relation != "v_readcontrollertarget" {
		return false, errors.New("unexpected joined Effect permission check")
	}
	switch actor.ClientID {
	case joinedEffectGuardClient:
		a.guardChecks.Add(1)
	case joinedEffectOwnerClient:
		a.effectChecks.Add(1)
	default:
		return false, access.ErrUnauthenticated
	}
	if a.revoked.Load() {
		a.deniedChecks.Add(1)
		return false, nil
	}
	return true, nil
}

func (a *joinedEffectServiceAuthority) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	a.registrations.Add(1)
	return address == a.address, ctx.Err()
}

func (a *joinedEffectServiceAuthority) ResolveProject(ctx context.Context, id string) (service.ProjectReference, bool, error) {
	return service.ProjectReference{AccountID: a.address.AccountID, ProjectID: a.address.ProjectID}, id == a.address.ProjectID, ctx.Err()
}

func (a *joinedEffectServiceAuthority) ApplicationConfirmed(ctx context.Context, address store.Address) (bool, error) {
	want := a.address
	want.EnvironmentID = ""
	return address == want, ctx.Err()
}

func (*joinedEffectServiceAuthority) CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
	return "", time.Time{}, errors.New("unexpected manifest lookup in the joined Effect fixture")
}

func (a *joinedEffectServiceAuthority) PlanAssignment(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	a.placementReads.Add(1)
	if ctx.Err() != nil || query.Address != a.address || query.ControllerSubjectID != joinedEffectController ||
		query.Generation != joinedEffectGeneration || query.Revision != joinedEffectRevision ||
		query.PinnedTargetsDigest != a.targetsDigest || query.Current == nil || query.Current.Digest != a.specDigest ||
		query.Latest == nil || query.Active == nil || query.Active.ActivatedAt == nil ||
		query.Latest.Generation != joinedEffectGeneration || query.Active.Generation != joinedEffectGeneration {
		return service.AssignmentPlan{}, errors.New("unexpected joined Effect placement query")
	}
	return service.AssignmentPlan{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID,
		Generation: query.Generation, Revision: query.Revision, Targets: a.targets}, nil
}

func (*joinedEffectServiceAuthority) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if ctx.Err() != nil || primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.Recovery ||
		!primary.FSYNC || !primary.FullPageWrites || primary.SystemIdentifier == "" || primary.Timeline == "" {
		return store.WALApproval{}, errors.New("unexpected joined Effect PostgreSQL identity")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "joined-effect-fixture"}, nil
}

func (*joinedEffectServiceAuthority) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if ctx.Err() != nil || approval.Generation != 1 || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("unexpected joined Effect WAL boundary")
	}
	return nil
}

func openJoinedEffectPostgres(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	const adminRole = "iori_dl01_admin"
	socket := os.Getenv("IORI_DL01_SOCKET")
	if !filepath.IsAbs(socket) {
		t.Fatal("joined Effect service requires the absolute IORI_DL01_SOCKET of the isolated PostgreSQL 18 fixture")
	}
	cluster := joinedEffectPool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	database := "iori_d6_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	role := database + "_runtime"
	quotedDB, quotedRole := pgx.Identifier{database}.Sanitize(), pgx.Identifier{role}.Sanitize()
	joinedEffectExec(t, cluster, "CREATE DATABASE "+quotedDB)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, "DROP DATABASE "+quotedDB); err != nil {
			t.Errorf("remove joined Effect fixture database: %v", err)
		}
		if _, err := cluster.Exec(ctx, "DROP ROLE IF EXISTS "+quotedRole); err != nil {
			t.Errorf("remove joined Effect fixture login: %v", err)
		}
	})
	admin := joinedEffectPool(t, socket, adminRole, database)
	if err := store.Migrate(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	joinedEffectExec(t, cluster, "CREATE ROLE "+quotedRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	joinedEffectExec(t, cluster, "GRANT iori_runtime TO "+quotedRole)
	return admin, joinedEffectPool(t, socket, role, database)
}

func joinedEffectPool(t *testing.T, socket, user, database string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("user=iori_dl01_admin dbname=postgres host=localhost port=5432 sslmode=disable connect_timeout=5")
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Host, config.ConnConfig.User, config.ConnConfig.Database = socket, user, database
	config.ConnConfig.Password, config.ConnConfig.Fallbacks = "", nil
	config.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func joinedEffectExec(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func seedJoinedEffectAssignment(t *testing.T, admin *pgxpool.Pool, repo *store.Store, address store.Address, targets []store.FenceTarget, digest string) string {
	t.Helper()
	ctx := t.Context()
	const declaration = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web","image":"registry.example.com/joined/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","containerPort":8080,"readinessProbe":{"path":"/healthz","port":8080}}]}`
	var input ioriv1.ApplicationSpec
	if err := protojson.Unmarshal([]byte(declaration), &input); err != nil {
		t.Fatal(err)
	}
	normalized, err := spec.NormalizeV1(&input, spec.Version1)
	if err != nil {
		t.Fatal(err)
	}
	fingerprints, err := json.Marshal(normalized.ComponentFingerprints)
	if err != nil {
		t.Fatal(err)
	}
	scope := []any{address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID}
	joinedEffectExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'joined-effect',true)`, scope[:3]...)
	joinedEffectExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'joined-effect',true)`, scope...)
	joinedEffectExec(t, admin, `INSERT INTO iori.spec_revisions
		(account_id, project_id, application_id, environment_id, revision, normalization_version, created_at, digest, spec, component_fingerprints)
		VALUES ($1,$2,$3,$4,$5,$6,date_trunc('second', clock_timestamp()),$7,$8::jsonb,$9::jsonb)`,
		append(scope, joinedEffectRevision, spec.Version1, normalized.Digest, string(normalized.JSON), string(fingerprints))...)
	joinedEffectExec(t, admin, `INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
		VALUES ($1,$2,$3,$4,$5)`, append(scope, joinedEffectRevision)...)

	assignHash := sha256.Sum256([]byte("joined Effect assignment"))
	pending, err := repo.RequestAssignment(ctx, store.AssignmentRequest{
		Receipt: store.Receipt{ID: "ior-00000000000000011", Key: "joined-effect-request", SubjectID: "fixture-user", SubjectKind: "user",
			ClientID: "fixture-client", Address: address, RequestHash: assignHash[:], RuleVersion: 1},
		RequestID: "joined-effect-assignment", ControllerSubjectID: joinedEffectController,
		ExpectedRevision: joinedEffectRevision, Targets: targets, TargetsDigest: digest,
	})
	if err != nil || pending == nil || pending.AssignmentGeneration != joinedEffectGeneration {
		t.Fatalf("store did not persist the joined Effect assignment: %v", err)
	}
	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || state.Latest == nil || state.Latest.Generation != joinedEffectGeneration {
		t.Fatalf("joined Effect assignment did not read back from PostgreSQL: %v", err)
	}
	observed := max(time.Now().UTC().Truncate(time.Millisecond).UnixMilli(), state.Latest.RequestedBoundary.UnixMilli())
	observedAt := time.UnixMilli(observed).UTC()
	issued := observedAt.Truncate(time.Second)
	barrierHash := sha256.Sum256([]byte("joined Effect activation"))
	receipt, err := repo.ActivateAssignment(ctx, store.BarrierRequest{
		Receipt: store.Receipt{ID: "ior-00000000000000012", Key: "joined-effect-barrier", SubjectID: joinedEffectSubject, SubjectKind: "service_account",
			ClientID: joinedEffectGuardClient, Address: address, RequestHash: barrierHash[:], RuleVersion: 1},
		RequestID: "joined-effect-activation", ControllerSubjectID: joinedEffectController, Generation: joinedEffectGeneration,
		ExpectedRevision: joinedEffectRevision, TargetsDigest: digest, ObservedAt: observedAt,
		// This seed is fixture evidence for PostgreSQL's verified-barrier input.
		// It carries no claim about the test's native Effect fence or signer.
		Evidence: []store.BarrierEvidence{{Kind: "workloads", TargetID: joinedEffectTargetID, Mechanism: "fenced_at_owner",
			EvidenceRef: "fixture-readback", Issuer: "fixture-issuer", KeyID: "fixture-key", JTI: uuid.NewString(),
			Attestation: "fixture-attestation-verified-by-service", ClaimsDigest: barrierHash, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}},
	})
	if err != nil || receipt == nil || receipt.AssignmentGeneration != joinedEffectGeneration || receipt.Result != store.ResultActivated {
		t.Fatalf("store did not persist the joined Effect activation receipt: %v", err)
	}
	state, err = repo.ReadAssignment(ctx, address)
	if err != nil || state.Active == nil || state.Active.ActivatedAt == nil || state.Active.Generation != joinedEffectGeneration ||
		state.Current == nil || state.Current.Revision != joinedEffectRevision || state.Current.Digest != normalized.Digest {
		t.Fatalf("joined Effect activation and canonical spec did not read back: %v", err)
	}
	return normalized.Digest
}
