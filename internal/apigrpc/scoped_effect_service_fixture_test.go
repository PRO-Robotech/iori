// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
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
	requestedAt           time.Time
	ActivationCredentials joinedEffectActivationCredentials
}

type joinedEffectServiceSeed struct {
	scope                 statusevidence.Scope
	targetID, componentID string
	targets               []store.FenceTarget
	normalizationVersion  int64
	declaration           spec.Normalized
}

type joinedEffectServiceCounters struct {
	GuardChecks, EffectChecks, DeniedChecks    int64
	Registrations, PlacementReads, QuotaDebits int64
	MutationQuotaDebits                        int64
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
	return openJoinedEffectServiceWithSeed(t, joinedEffectDefaultSeed(t))
}

func joinedEffectDefaultSeed(t *testing.T) joinedEffectServiceSeed {
	t.Helper()
	address := store.Address{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: joinedEffectTargetID}})
	if !ok {
		t.Fatal("invalid joined Effect target")
	}
	const declaration = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web","image":"registry.example.com/joined/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","containerPort":8080,"readinessProbe":{"path":"/healthz","port":8080}}]}`
	var input ioriv1.ApplicationSpec
	if err := protojson.Unmarshal([]byte(declaration), &input); err != nil {
		t.Fatal("invalid joined Effect declaration")
	}
	normalized, err := spec.NormalizeV1(&input, spec.Version1)
	if err != nil {
		t.Fatal("cannot normalize the joined Effect declaration")
	}
	return joinedEffectServiceSeed{
		scope: statusevidence.Scope{Address: address, AssignmentGeneration: joinedEffectGeneration,
			SpecRevision: joinedEffectRevision, ProtectedTargetsDigest: digest},
		targetID: joinedEffectTargetID, componentID: joinedEffectComponentID, targets: targets,
		normalizationVersion: spec.Version1, declaration: normalized,
	}
}

func openJoinedEffectServiceWithSeed(t *testing.T, seed joinedEffectServiceSeed) *joinedEffectServiceFixture {
	t.Helper()
	return openJoinedEffectServiceFixture(t, seed, nil)
}

func openJoinedEffectServiceFixture(t *testing.T, seed joinedEffectServiceSeed, barrier *fenceproof.Verifier) *joinedEffectServiceFixture {
	t.Helper()
	ctx := t.Context()
	admin, runtime := openJoinedEffectPostgres(t)
	address := seed.scope.Address
	authority := &joinedEffectServiceAuthority{
		address: address, targets: seed.targets, targetsDigest: seed.scope.ProtectedTargetsDigest,
		specDigest: seed.declaration.Digest, generation: seed.scope.AssignmentGeneration, revision: seed.scope.SpecRevision,
	}
	if barrier != nil {
		authority.activation = newJoinedEffectActivationCredentials(t, address.AccountID, authority.Audience())
	}
	repo, err := store.New(runtime, authority)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	requestedAt := seedJoinedEffectAssignment(t, admin, repo, seed, barrier != nil)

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
		service.SpecRules{CurrentVersion: seed.normalizationVersion, Normalize: spec.NormalizeV1})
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
	if barrier != nil {
		svc, err = svc.WithAssignmentBarriers(repo, barrier)
		if err != nil {
			t.Fatal(err)
		}
	}
	svc, err = svc.WithRequestQuota(func(ctx context.Context, subject string, scope store.Address, mutation bool) (time.Duration, error) {
		if subject != joinedEffectSubject || scope != (store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID}) || (mutation && barrier == nil) {
			return 0, errors.New("unexpected joined Effect quota scope")
		}
		delay, err := repo.SpendRequestQuota(ctx, subject, scope, mutation, true)
		if err == nil && delay == 0 {
			if mutation {
				authority.mutationQuotaDebits.Add(1)
			} else {
				authority.quotaDebits.Add(1)
			}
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
		Controller: controller, Address: address, TargetID: seed.targetID, ComponentID: seed.componentID,
		Generation: seed.scope.AssignmentGeneration, Revision: seed.scope.SpecRevision, authority: authority, admin: admin,
		requestedAt: requestedAt, ActivationCredentials: authority.activation,
	}
}

func (f *joinedEffectServiceFixture) Verifier(t *testing.T, guardURI, effectURI string) (ControllerVerifier, ControllerProfile, ControllerProfile) {
	t.Helper()
	return f.verifier(t, guardURI, effectURI, "")
}

func (f *joinedEffectServiceFixture) verifier(t *testing.T, guardURI, effectURI, reporterURI string) (ControllerVerifier, ControllerProfile, ControllerProfile) {
	t.Helper()
	if guardURI == effectURI || (reporterURI != "" && (reporterURI == guardURI || reporterURI == effectURI)) {
		t.Fatal("joined Effect roles require separate TLS identities")
	}
	guard := ControllerProfile{PeerURI: guardURI, SubjectID: joinedEffectSubject, ClientID: joinedEffectGuardClient, AccountID: f.Address.AccountID}
	effect := ControllerProfile{PeerURI: effectURI, SubjectID: joinedEffectSubject, ClientID: joinedEffectOwnerClient, AccountID: f.Address.AccountID}
	profiles := joinedEffectProfiles{guardURI: guard, effectURI: effect}
	if reporterURI != "" {
		reporter := ControllerProfile{PeerURI: reporterURI, SubjectID: joinedEffectSubject, ClientID: joinedEffectReporterClient, AccountID: f.Address.AccountID}
		if !reporter.Valid() {
			t.Fatal("invalid joined Effect reporter profile")
		}
		profiles[reporterURI] = reporter
	}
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
		MutationQuotaDebits: a.mutationQuotaDebits.Load(),
	}
}

func (f *joinedEffectServiceFixture) OrdinaryQuota(ctx context.Context) (joinedEffectQuotaSnapshot, error) {
	return f.quota(ctx, false)
}

func (f *joinedEffectServiceFixture) quota(ctx context.Context, mutation bool) (joinedEffectQuotaSnapshot, error) {
	var quota joinedEffectQuotaSnapshot
	err := f.admin.QueryRow(ctx, `SELECT credit, refilled_at FROM iori.request_quotas
		WHERE account_id = $1 AND project_id = $2 AND subject_id = $3 AND mutation = $4`,
		f.Address.AccountID, f.Address.ProjectID, joinedEffectSubject, mutation).Scan(&quota.Credit, &quota.RefilledAt)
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
	generation, revision        int64
	activation                  joinedEffectActivationCredentials
	revoked                     atomic.Bool
	guardChecks, effectChecks   atomic.Int64
	deniedChecks, registrations atomic.Int64
	placementReads, quotaDebits atomic.Int64
	mutationQuotaDebits         atomic.Int64
}

func (*joinedEffectServiceAuthority) Audience() string { return "joined-effect-private" }

func (a *joinedEffectServiceAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if ctx.Err() != nil {
		return access.Actor{}, ctx.Err()
	}
	if !a.activation.expiresAt.IsZero() {
		return a.activation.authenticate(bearer, a.address.AccountID)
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
	if actor.SubjectID != joinedEffectSubject || actor.AccountID != a.address.AccountID || !time.Now().Before(actor.ExpiresAt) {
		return false, errors.New("unexpected joined Effect permission check")
	}
	if object == "project:"+a.address.ProjectID && relation == "v_get" {
		reader := actor.ClientID == joinedEffectGuardClient || actor.ClientID == joinedEffectOwnerClient
		reporter := !a.activation.expiresAt.IsZero() && actor.ClientID == joinedEffectReporterClient
		return (reader || reporter) && !a.revoked.Load(), nil
	}
	if object != "iori_environment:"+a.address.EnvironmentID {
		return false, errors.New("unexpected joined Effect permission check")
	}
	if !a.activation.expiresAt.IsZero() && relation == "v_reportassignmentbarrier" {
		return actor.ClientID == joinedEffectReporterClient && !a.revoked.Load(), nil
	}
	if relation != "v_readcontrollertarget" {
		return false, errors.New("unexpected joined Effect permission check")
	}
	if !a.activation.expiresAt.IsZero() && actor.ClientID == joinedEffectReporterClient {
		return false, nil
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
		query.Generation != a.generation || query.Revision != a.revision ||
		query.PinnedTargetsDigest != a.targetsDigest || query.Current == nil || query.Current.Digest != a.specDigest ||
		query.Latest == nil || query.Latest.Generation != a.generation || !a.validPlacementAssignment(query.Latest, query.Active) {
		return service.AssignmentPlan{}, errors.New("unexpected joined Effect placement query")
	}
	return service.AssignmentPlan{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID,
		Generation: query.Generation, Revision: query.Revision, Targets: a.targets}, nil
}

func (a *joinedEffectServiceAuthority) validPlacementAssignment(latest, active *store.AssignmentRecord) bool {
	if !a.activation.expiresAt.IsZero() && latest.ActivatedAt == nil {
		return active == nil
	}
	return active != nil && active.ActivatedAt != nil && active.Generation == a.generation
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

func seedJoinedEffectAssignment(t *testing.T, admin *pgxpool.Pool, repo *store.Store, seed joinedEffectServiceSeed, leavePending bool) time.Time {
	t.Helper()
	ctx := t.Context()
	address := seed.scope.Address
	generation, revision, digest := seed.scope.AssignmentGeneration, seed.scope.SpecRevision, seed.scope.ProtectedTargetsDigest
	scope := []any{address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID}
	err := pgx.BeginTxFunc(ctx, admin, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
			VALUES ($1,$2,$3,'joined-effect',true)`, scope[:3]...); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
			VALUES ($1,$2,$3,$4,'joined-effect',true)`, scope...); err != nil {
			return err
		}
		// The installed schema requires each declaration head to advance by one.
		for previous := range revision {
			next := previous + 1
			normalized, err := joinedEffectDeclarationAt(seed, next)
			if err != nil {
				return err
			}
			fingerprints, err := json.Marshal(normalized.ComponentFingerprints)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO iori.spec_revisions
				(account_id, project_id, application_id, environment_id, revision, normalization_version, created_at, digest, spec, component_fingerprints)
				VALUES ($1,$2,$3,$4,$5,$6,date_trunc('second', clock_timestamp()),$7,$8::jsonb,$9::jsonb)`,
				append(scope, next, seed.normalizationVersion, normalized.Digest, string(normalized.JSON), string(fingerprints))...); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
				VALUES ($1,$2,$3,$4,$5) ON CONFLICT (account_id, project_id, application_id, environment_id)
				DO UPDATE SET revision = EXCLUDED.revision`, append(scope, next)...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("cannot seed the canonical joined Effect declaration in PostgreSQL")
	}

	// RequestAssignment advances exactly one generation. Only the requested
	// release generation is activated.
	for previous := range generation {
		requestID := fmt.Sprintf("joined-effect-assignment-%d", previous+1)
		assignHash := sha256.Sum256([]byte(requestID))
		pending, err := repo.RequestAssignment(ctx, store.AssignmentRequest{
			Receipt: store.Receipt{ID: ids.NewID("ior"), Key: requestID, SubjectID: "fixture-user", SubjectKind: "user",
				ClientID: "fixture-client", Address: address, RequestHash: assignHash[:], RuleVersion: 1},
			RequestID: requestID, ControllerSubjectID: joinedEffectController, ExpectedGeneration: previous,
			ExpectedRevision: revision, Targets: seed.targets, TargetsDigest: digest,
		})
		if err != nil || pending == nil || pending.AssignmentGeneration != previous+1 {
			t.Fatalf("store did not persist joined Effect assignment generation %d", previous+1)
		}
	}
	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || state.Latest == nil || state.Latest.Generation != generation || state.Latest.ActivatedAt != nil ||
		state.Active != nil || state.Latest.TargetsDigest != digest || !slices.Equal(state.Latest.Targets, seed.targets) {
		t.Fatal("joined Effect pending assignment did not read back from PostgreSQL")
	}
	requestedAt := state.Latest.RequestedBoundary
	if leavePending {
		return requestedAt
	}
	observed := max(time.Now().UTC().Truncate(time.Millisecond).UnixMilli(), state.Latest.RequestedBoundary.UnixMilli())
	observedAt := time.UnixMilli(observed).UTC()
	issued := observedAt.Truncate(time.Second)
	barrierHash := sha256.Sum256([]byte("joined Effect activation"))
	receipt, err := repo.ActivateAssignment(ctx, store.BarrierRequest{
		Receipt: store.Receipt{ID: ids.NewID("ior"), Key: "joined-effect-barrier", SubjectID: joinedEffectSubject, SubjectKind: "service_account",
			ClientID: joinedEffectGuardClient, Address: address, RequestHash: barrierHash[:], RuleVersion: 1},
		RequestID: "joined-effect-activation", ControllerSubjectID: joinedEffectController, Generation: generation,
		ExpectedRevision: revision, TargetsDigest: digest, ObservedAt: observedAt,
		// This seed is fixture evidence for PostgreSQL's verified-barrier input.
		// It carries no claim about the test's native Effect fence or signer.
		Evidence: []store.BarrierEvidence{{Kind: "workloads", TargetID: seed.targetID, Mechanism: "fenced_at_owner",
			EvidenceRef: "fixture-readback", Issuer: "fixture-issuer", KeyID: "fixture-key", JTI: uuid.NewString(),
			Attestation: "fixture-attestation-verified-by-service", ClaimsDigest: barrierHash, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}},
	})
	if err != nil || receipt == nil || receipt.AssignmentGeneration != generation || receipt.Result != store.ResultActivated {
		t.Fatal("store did not persist the joined Effect activation receipt")
	}
	state, err = repo.ReadAssignment(ctx, address)
	if err != nil || state.Active == nil || state.Active.ActivatedAt == nil || state.Active.Generation != generation ||
		state.Active.TargetsDigest != digest || !slices.Equal(state.Active.Targets, seed.targets) || state.Current == nil ||
		state.Current.Revision != revision || state.Current.NormalizationVersion != seed.normalizationVersion || state.Current.Digest != seed.declaration.Digest {
		t.Fatal("joined Effect activation and canonical spec did not read back")
	}
	return requestedAt
}

func joinedEffectDeclarationAt(seed joinedEffectServiceSeed, revision int64) (spec.Normalized, error) {
	if revision == seed.scope.SpecRevision {
		return seed.declaration, nil
	}
	// Alternate historical replica counts so each preceding head represents a
	// changed declaration. The final head uses the renderer's exact declaration.
	historical := proto.CloneOf(seed.declaration.Spec)
	for _, component := range historical.GetComponents() {
		if component.GetComponentId() == seed.componentID {
			replicas := int32(1 + (seed.scope.SpecRevision-revision)%2)
			if component.GetReplicas() == 2 {
				replicas = 3 - replicas
			}
			component.Replicas = proto.Int32(replicas)
			return spec.NormalizeV1(historical, seed.normalizationVersion)
		}
	}
	return spec.Normalized{}, errors.New("joined Effect declaration has no protected component")
}
