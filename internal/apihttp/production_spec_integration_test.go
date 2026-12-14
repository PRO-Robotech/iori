// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	productionSecret = "ise-00000000000000001"
	productionConfig = "icf-00000000000000001"
)

type productionSpecAuthority struct {
	*testAuthorities
	denyUse    atomic.Int32
	proofTTL   atomic.Int64
	proofUntil atomic.Pointer[time.Time]
}

func (a *productionSpecAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if object == "iori_secret:"+productionSecret && relation == "v_usesecret" {
		return actor.SubjectID == "user:dl01" && a.denyUse.Load() != 1, nil
	}
	if object == "iori_config:"+productionConfig && relation == "v_useconfig" {
		return actor.SubjectID == "user:dl01" && a.denyUse.Load() != 2, nil
	}
	return a.testAuthorities.Check(ctx, actor, object, relation)
}

type productionManifest struct{ authority *productionSpecAuthority }

func (m productionManifest) CheckWithEvidence(_ context.Context, target store.Environment, declaration *ioriv1.ApplicationSpec) (string, time.Time, error) {
	a := m.authority
	a.manifestCalls.Add(1)
	if a.unavailableManifest.Load() || target.Address.EnvironmentID != fixtureEnvironment || !slices.Equal(target.Platforms, []string{"linux/amd64"}) {
		return "", time.Time{}, access.ErrUnavailable
	}
	const registryImage = "registry.example.com/shop/catalog@sha256:"
	for _, component := range declaration.GetComponents() {
		if component.GetImage() != registryImage+strings.Repeat("a", 64) &&
			(component.GetKind() != "web" || component.GetImage() != registryImage+strings.Repeat("b", 64)) {
			return component.GetComponentId(), time.Time{}, nil
		}
	}
	var usableUntil time.Time
	if ttl := time.Duration(a.proofTTL.Load()); ttl > 0 && target.TrustedBuild != (store.TrustedBuildPolicy{}) {
		usableUntil = time.Now().Add(ttl)
		a.proofUntil.Store(&usableUntil)
	}
	return "", usableUntil, nil
}

type productionBindings struct {
	mode          atomic.Int32
	calls         atomic.Int32
	configVersion atomic.Int32
}

type observedProductionBindings struct {
	*productionBindings
	afterCheck func(context.Context) error
}

func (b observedProductionBindings) CheckBindings(ctx context.Context, actor access.Actor, queries []service.BindingQuery) ([]service.BindingResult, error) {
	result, err := b.productionBindings.CheckBindings(ctx, actor, queries)
	if err != nil {
		return nil, err
	}
	return result, b.afterCheck(ctx)
}

func (b *productionBindings) CheckBindings(_ context.Context, actor access.Actor, queries []service.BindingQuery) ([]service.BindingResult, error) {
	b.calls.Add(1)
	if actor.SubjectID != "user:dl01" || actor.ClientID != "dl01" || len(queries) < 2 {
		return nil, access.ErrUnavailable
	}
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	rpc := queries[0].RPC
	if rpc != ioriv1.EnvironmentService_ValidateSpec_FullMethodName && rpc != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName {
		return nil, access.ErrUnavailable
	}
	want := []service.BindingQuery{
		{Address: address, RPC: rpc, ComponentID: "worker", Kind: "secret", EnvName: "Z_TOKEN", SourceID: productionSecret, Version: "1", Key: "token"},
		{Address: address, RPC: rpc, ComponentID: "worker", Kind: "config", EnvName: "A_FEATURE", SourceID: productionConfig, Version: "2", Key: "flag"},
		{Address: address, RPC: rpc, ComponentID: "worker", Kind: "database", EnvName: "DATABASE_URL", SourceID: "db-catalog", Version: "primary.v1", Key: "url"},
	}
	switch b.configVersion.Load() {
	case -1:
		want = slices.Delete(want, 1, 2)
	case 3:
		want[1].Version = "3"
	}
	if !slices.Equal(want, queries) {
		return nil, access.ErrUnavailable
	}
	mode := b.mode.Load()
	if mode == 6 {
		return nil, access.ErrUnavailable
	}
	if mode == 7 {
		return nil, access.ErrUnauthenticated
	}
	// Return a different order to exercise correlation by exact identity.
	results := make([]service.BindingResult, 0, len(queries))
	for i := len(queries) - 1; i >= 0; i-- {
		results = append(results, service.BindingResult{Query: queries[i], Available: mode != int32(i+1)})
	}
	switch mode {
	case 4:
		results[0].Query.Address.EnvironmentID = secondEnvironment
	case 5:
		results[1] = results[0]
	}
	return results, nil
}

func productionSpecBody(webDigest, jobKey, jobArgs string) string {
	const registryImage = "registry.example.com/shop/catalog@sha256:"
	image := registryImage + strings.Repeat("a", 64)
	return fmt.Sprintf(`{"schemaVersion":"1","components":[
		{"componentId":"worker","kind":"worker","image":%q,"readinessProbe":{"path":"/worker-ready","port":9090},"bindings":[
			{"kind":"secret","envName":"Z_TOKEN","ref":{"id":%q,"version":"1"},"key":"token"},
			{"kind":"config","envName":"A_FEATURE","ref":{"id":%q,"version":"2"},"key":"flag"},
			{"kind":"database","envName":"DATABASE_URL","ref":{"id":"db-catalog","version":"primary.v1"},"key":"url"}]},
		{"componentId":"catalog","kind":"web","image":%q,"containerPort":8082,"readinessProbe":{"path":"/ready","port":8082}},
		{"componentId":"migrate","kind":"job","image":%q,"runKey":%q,"command":{"values":["/migrate"]},"args":{"values":%s}}]}`,
		image, productionSecret, productionConfig, registryImage+strings.Repeat(webDigest, 64), image, jobKey, jobArgs)
}

func assertProductionField(t *testing.T, failure *rpcstatus.Status, expected string) {
	t.Helper()
	detail := new(errdetails.BadRequest)
	if len(failure.GetDetails()) != 2 || failure.GetDetails()[1].UnmarshalTo(detail) != nil || len(detail.GetFieldViolations()) != 1 ||
		detail.GetFieldViolations()[0].GetField() != expected {
		t.Fatalf("expected field %s, got %v", expected, failure)
	}
}

func TestW3SpecDeclarations(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	cluster := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	const database, runtime = "iori_w3_specs_test", "iori_w3_specs_runtime"
	mustExec(t, cluster, `CREATE DATABASE iori_w3_specs_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_w3_specs_test`); err != nil {
			t.Errorf("drop declaration fixture database: %v", err)
		}
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_w3_specs_runtime`); err != nil {
			t.Errorf("drop declaration fixture role: %v", err)
		}
	})
	admin := testPoolInDB(t, socket, "iori_dl01_admin", database)
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, cluster, `CREATE ROLE iori_w3_specs_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, cluster, `GRANT iori_runtime TO iori_w3_specs_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'declarations',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	auth := &productionSpecAuthority{testAuthorities: new(testAuthorities)}
	repository, err := store.New(testPoolInDB(t, socket, runtime, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("w3-specs", map[string][]byte{"w3-specs": bytes.Repeat([]byte{0x73}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	newService := func(version int64) *service.Service {
		t.Helper()
		svc, err := service.New(repository, auth, auth, productionManifest{auth}, keys,
			service.SpecRules{CurrentVersion: version, Normalize: spec.NormalizeV1})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	read := func(call func(context.Context, string, string, string, string, string) httpResult) *ioriv1.EnvironmentView {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		call(ctx, http.MethodGet, environmentPath, "", "", fixtureToken).decode(t, view)
		return view
	}
	const replacePath = environmentPath + ":replaceSpec"
	const validatePath = environmentPath + ":validateSpec"
	callV1 := serveHTTP(t, newService(spec.Version1), auth)
	callV2 := serveHTTP(t, newService(spec.Version2), auth)
	legacyBody := replaceBody(webSpec(8080), read(callV1).GetWritePrecondition())
	const legacyKey = "w3-spec-legacy-rule-one"
	legacy := new(operation.Operation)
	callV1(ctx, http.MethodPost, replacePath, legacyBody, legacyKey, fixtureToken).decode(t, legacy)
	assertReceipt(t, legacy, "saved", 1)
	v2Body := replaceBody(webSpec(8081), read(callV2).GetWritePrecondition())
	const v2Key = "w3-spec-legacy-rule-two"
	v2 := new(operation.Operation)
	callV2(ctx, http.MethodPost, replacePath, v2Body, v2Key, fixtureToken).decode(t, v2)
	assertReceipt(t, v2, "saved", 2)

	bindings := new(productionBindings)
	v3Service, err := newService(spec.Version3).WithBindingReferences(bindings)
	if err != nil {
		t.Fatal(err)
	}
	callV3 := serveHTTP(t, v3Service, auth)
	write := func(body, base, key string) httpResult {
		return callV3(ctx, http.MethodPost, replacePath, replaceBody(body, base), key, fixtureToken)
	}
	validate := func(body string) httpResult {
		return callV3(ctx, http.MethodPost, validatePath, body, "", fixtureToken)
	}
	base := read(callV3).GetWritePrecondition()
	unchanged := new(operation.Operation)
	write(webSpec(8081), base, "w3-spec-preserve-web-bytes").decode(t, unchanged)
	assertReceipt(t, unchanged, "already_current", 2)
	auth.unavailableManifest.Store(true)
	manifestCalls := auth.manifestCalls.Load()
	for _, saved := range []struct {
		body, key string
		operation *operation.Operation
	}{{legacyBody, legacyKey, legacy}, {v2Body, v2Key, v2}} {
		replay := new(operation.Operation)
		callV3(ctx, http.MethodPost, replacePath, saved.body, saved.key, fixtureToken).decode(t, replay)
		if !proto.Equal(saved.operation, replay) {
			t.Fatalf("saved legacy rule no longer replays: %v", replay)
		}
	}
	if auth.manifestCalls.Load() != manifestCalls {
		t.Fatal("legacy replay reread image metadata")
	}
	auth.unavailableManifest.Store(false)

	const key = "w3-spec-first-production"
	mixed := productionSpecBody("a", "attempt-1", `[]`)
	withoutOwner := serveHTTP(t, newService(spec.Version3), auth)
	withoutOwner(ctx, http.MethodPost, validatePath, mixed, "", fixtureToken).
		fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	for i := int32(1); i <= 2; i++ {
		auth.denyUse.Store(i)
		assertProductionField(t, validate(mixed).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET"),
			fmt.Sprintf("/components/0/bindings/%d", i-1))
		assertProductionField(t, write(mixed, base, key).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET"),
			fmt.Sprintf("/spec/components/0/bindings/%d", i-1))
	}
	const removedField = `"componentId":"worker","parameters":{"FEATURE":"fixture-value"}`
	legacyParameters := strings.Replace(mixed, `"componentId":"worker"`, removedField, 1)
	validate(legacyParameters).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_BODY")
	if bindings.calls.Load() != 0 {
		t.Fatal("a denied source permission reached the metadata owner")
	}
	auth.denyUse.Store(0)
	for i := int32(1); i <= 3; i++ {
		bindings.mode.Store(i)
		assertProductionField(t, write(mixed, base, key).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET"),
			fmt.Sprintf("/spec/components/0/bindings/%d", i-1))
	}
	for _, mode := range []int32{4, 5, 6} {
		bindings.mode.Store(mode)
		write(mixed, base, key).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	}
	bindings.mode.Store(7)
	write(mixed, base, key).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	assertCounts(t, admin, 2, 3, 3)

	bindings.mode.Store(0)
	validated := new(ioriv1.ValidateSpecReply)
	validate(mixed).decode(t, validated)
	components := validated.GetSpec().GetComponents()
	if !validated.GetValid() || validated.GetNormalizationVersion() != spec.Version3 || len(components) != 3 ||
		components[0].GetKind() != "web" || components[1].GetKind() != "job" || components[1].GetArgs() == nil ||
		components[2].GetKind() != "worker" || components[2].GetReplicas() != 1 || components[2].GetReadinessProbe().GetPort() != 9090 ||
		components[2].GetBindings()[0].GetEnvName() != "A_FEATURE" {
		t.Fatalf("unexpected normalized declaration: %v", validated)
	}
	first := new(operation.Operation)
	write(mixed, base, key).decode(t, first)
	assertReceipt(t, first, "saved", 3)
	current := read(callV3)
	if !proto.Equal(current.GetCurrent().GetSpec(), validated.GetSpec()) || len(current.GetCurrent().GetComponentFingerprints()) != 3 {
		t.Fatalf("saved declaration differs from validated declaration: %v", current.GetCurrent())
	}
	baseAfterMixed := current.GetWritePrecondition()
	const editKey = "w3-spec-edit-long-lived"
	assertProductionField(t, write(productionSpecBody("b", "attempt-1", `["--different"]`), baseAfterMixed, editKey).
		fail(t, http.StatusBadRequest, codes.FailedPrecondition, "RUN_KEY_CONFLICT"), "/spec/components/2/runKey")
	assertCounts(t, admin, 3, 4, 4)
	assertSaved := func(body, base, key string, revision int64) {
		t.Helper()
		saved := new(operation.Operation)
		write(body, base, key).decode(t, saved)
		assertReceipt(t, saved, "saved", revision)
	}
	assertSaved(productionSpecBody("b", "attempt-1", `[]`), baseAfterMixed, editKey, 4)
	assertSaved(productionSpecBody("b", "attempt-2", `[]`), read(callV3).GetWritePrecondition(), "w3-spec-advance-run-key", 5)
	rollback := productionSpecBody("a", "attempt-2", `[]`)
	assertSaved(rollback, read(callV3).GetWritePrecondition(), "w3-spec-rollback-keep-job", 6)
	restored := read(callV3).GetCurrent()
	if restored.GetRevision() != 6 || restored.GetSpec().GetComponents()[0].GetImage() != components[0].GetImage() ||
		restored.GetSpec().GetComponents()[1].GetRunKey() != "attempt-2" {
		t.Fatalf("rollback did not restore the old web image and retain the current Job: %v", restored)
	}
	unchanged = new(operation.Operation)
	write(rollback, read(callV3).GetWritePrecondition(), "w3-spec-current-job-noop").decode(t, unchanged)
	assertReceipt(t, unchanged, "already_current", 6)
	assertProductionField(t, write(mixed, read(callV3).GetWritePrecondition(), "w3-spec-reject-retired-key").
		fail(t, http.StatusBadRequest, codes.FailedPrecondition, "RUN_KEY_CONFLICT"), "/spec/components/2/runKey")
	oldConfig := fmt.Sprintf(`{"kind":"config","envName":"A_FEATURE","ref":{"id":%q,"version":"2"},"key":"flag"}`, productionConfig)
	newConfig := strings.Replace(oldConfig, `"version":"2"`, `"version":"3"`, 1)
	changedBinding := strings.Replace(rollback, oldConfig, newConfig, 1)
	bindings.configVersion.Store(3)
	assertSaved(changedBinding, read(callV3).GetWritePrecondition(), "w3-spec-bind-new-config-version", 7)
	changed := read(callV3).GetCurrent().GetSpec().GetComponents()[2].GetBindings()
	if changed[0].GetRef().GetVersion() != "3" || restored.GetSpec().GetComponents()[2].GetBindings()[0].GetRef().GetVersion() != "2" {
		t.Fatalf("binding did not advance to the exact new version: %v", changed)
	}
	detached := strings.Replace(changedBinding, newConfig+",", "", 1)
	bindings.configVersion.Store(-1)
	assertSaved(detached, read(callV3).GetWritePrecondition(), "w3-spec-detach-config", 8)
	if count := len(read(callV3).GetCurrent().GetSpec().GetComponents()[2].GetBindings()); count != 2 {
		t.Fatalf("detached configuration is still present among %d bindings", count)
	}
	bindingCalls := bindings.calls.Load()
	auth.unavailableManifest.Store(true)
	bindings.mode.Store(6)
	replay := new(operation.Operation)
	write(mixed, base, key).decode(t, replay)
	if !proto.Equal(first, replay) || bindings.calls.Load() != bindingCalls {
		t.Fatalf("retiring the original job key broke exact receipt replay: %v", replay)
	}
	auth.denyWrite.Store(true)
	write(mixed, base, key).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	if bindings.calls.Load() != bindingCalls {
		t.Fatal("denied replay reached an external binding owner")
	}
	assertCounts(t, admin, 8, 10, 10)

	t.Run("trusted_build_admission", func(t *testing.T) {
		auth.denyWrite.Store(false)
		auth.unavailableManifest.Store(false)
		bindings.mode.Store(0)
		const policy = "catalog-builds"
		// Recreate pre-transition catalogue updates to exercise the existing
		// ValidateSpec and ReplaceSpec evidence and replay contracts.
		setRevision := func(ctx context.Context, revision string) error {
			const update = `UPDATE iori.environments SET trusted_build_policy_id = $1, trusted_build_policy_revision = $2,
				trusted_build_generation = trusted_build_generation + 1
				WHERE (account_id, project_id, application_id, environment_id) = ($3, $4, $5, $6)`
			return pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `ALTER TABLE iori.environments DISABLE TRIGGER advance_trusted_build_generation`); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, update, policy, revision, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `ALTER TABLE iori.environments ENABLE TRIGGER advance_trusted_build_generation`)
				return err
			})
		}
		if err := setRevision(t.Context(), "p1"); err != nil {
			t.Fatal(err)
		}
		precondition := read(callV3).GetWritePrecondition()
		const protectedKey = "w3-spec-protected-new-write"
		const catalogImage = `"componentId":"catalog","kind":"web","image":"registry.example.com/shop/catalog@sha256:`
		declaration := strings.Replace(detached, catalogImage+strings.Repeat("a", 64), catalogImage+strings.Repeat("b", 64), 1)
		body := replaceBody(declaration, precondition)
		writeProtected := func(call func(context.Context, string, string, string, string, string) httpResult) httpResult {
			return call(ctx, http.MethodPost, replacePath, body, protectedKey, fixtureToken)
		}
		failDependency := func(result httpResult) {
			result.fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		}
		serveObserved := func(afterCheck func(context.Context) error) func(context.Context, string, string, string, string, string) httpResult {
			t.Helper()
			svc, err := newService(spec.Version3).WithBindingReferences(observedProductionBindings{bindings, afterCheck})
			if err != nil {
				t.Fatal(err)
			}
			return serveHTTP(t, svc, auth)
		}

		failDependency(writeProtected(callV3))
		auth.proofTTL.Store(int64(time.Second))
		var waited atomic.Int64
		callExpiresDuringD5 := serveObserved(func(ctx context.Context) error {
			deadline := auth.proofUntil.Load()
			if deadline == nil {
				return fmt.Errorf("D5 started without a confirmed manifest proof")
			}
			wait := time.NewTimer(time.Until(*deadline))
			defer wait.Stop()
			select {
			case <-wait.C:
				waited.Add(1)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		failDependency(callExpiresDuringD5(ctx, http.MethodPost, validatePath, declaration, "", fixtureToken))
		failDependency(writeProtected(callExpiresDuringD5))
		if waited.Load() != 2 {
			t.Fatal("both manifest proofs must expire while waiting for D5")
		}

		auth.proofTTL.Store(int64(5 * time.Second))
		rotateDuringD5 := func(revision string) func(context.Context, string, string, string, string, string) httpResult {
			return serveObserved(func(ctx context.Context) error {
				return setRevision(ctx, revision)
			})
		}
		failDependency(rotateDuringD5("p2")(ctx, http.MethodPost, validatePath, declaration, "", fixtureToken))
		failDependency(writeProtected(rotateDuringD5("p3")))
		callReactivatesPolicy := serveObserved(func(ctx context.Context) error {
			for _, revision := range []string{"p4", "p3"} {
				if err := setRevision(ctx, revision); err != nil {
					return err
				}
			}
			return nil
		})
		failDependency(writeProtected(callReactivatesPolicy))
		assertCounts(t, admin, 8, 10, 10)

		validated := new(ioriv1.ValidateSpecReply)
		callV3(ctx, http.MethodPost, validatePath, declaration, "", fixtureToken).decode(t, validated)
		if !validated.GetValid() {
			t.Fatal("the current policy and an unexpired proof must validate")
		}
		saved := new(operation.Operation)
		writeProtected(callV3).decode(t, saved)
		assertReceipt(t, saved, "saved", 9)
		if err := setRevision(t.Context(), "p4"); err != nil {
			t.Fatal(err)
		}
		auth.unavailableManifest.Store(true)
		checked := auth.manifestCalls.Load()
		replayed := new(operation.Operation)
		writeProtected(callV3).decode(t, replayed)
		if !proto.Equal(saved, replayed) || auth.manifestCalls.Load() != checked {
			t.Fatal("exact replay must retain its original receipt without new evidence")
		}
		assertCounts(t, admin, 9, 11, 11)
	})
}
