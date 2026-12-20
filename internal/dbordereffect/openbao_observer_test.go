// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type bindingObserverFixture struct {
	cfg         OpenBaoBindingObserverConfig
	order       dborderowner.EffectOrder
	target      OpenBaoBindingTarget
	plan        dborderowner.EffectPlan
	record      dborderowner.EffectRecord
	issuance    OpenBaoBindingIssuance
	auditSource OpenBaoAuditSource
	read        OpenBaoBindingRead
	requestedAt time.Time
	completedAt time.Time
	records     [][]byte
	complete    bool
	readCount   int
	issueQuery  OpenBaoBindingIssuanceQuery
}

func testAuditHash(char string) string { return "hmac-sha256:" + strings.Repeat(char, 64) }

func newBindingObserverFixture(t *testing.T) *bindingObserverFixture {
	t.Helper()
	return bindingObserverFixtureForMode(t, false)
}

func bindingObserverFixtureForMode(t *testing.T, scoped bool) *bindingObserverFixture {
	t.Helper()
	f := new(bindingObserverFixture)
	scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	vault := vaultkv.Endpoint{Origin: "https://bao.example.test", Namespace: "quarter/owner", KVMount: "infra/binding",
		AuthMode: vaultkv.AuthProtectedOAuth}
	if scoped {
		vault.Namespace = openBaoEnvironmentNamespace(scope)
	}
	f.auditSource = OpenBaoAuditSource{Vault: vault, DeviceID: "enrolled-audit", DeviceEpoch: brokerTestUID(1),
		NamespaceID: "namespace", MountAccessor: "kv_audit_fixture"}
	f.order = dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"},
		AttemptID: brokerTestUID(2), DecisionID: brokerTestUID(3)}
	const prefix = "infra/binding/data/account/owner"
	source := "db-" + strings.Repeat("a", 64)
	if scoped {
		a := scope.Address
		source = databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, f.order.Key.RequestID)
	}
	binding := dborderowner.Binding{SourceID: source, LogicalVersion: "initial",
		Reference: workloaddelivery.Reference{Path: prefix + "/" + source, Version: "1"}}
	f.target = OpenBaoBindingTarget{Vault: vault, Binding: binding}
	identity := OpenBaoBrokerIdentity{Principal: "database-publisher", UID: brokerTestUID(4)}
	expectedBinding := func(key dborderowner.Key) (dborderowner.Binding, error) {
		if key != f.order.Key {
			return dborderowner.Binding{}, dborderowner.ErrDenied
		}
		return binding, nil
	}
	f.cfg = OpenBaoBindingObserverConfig{
		Scope: scope, Audit: f.auditSource, VaultPathPrefix: prefix, Identity: identity, EnvironmentScoped: scoped,
		FingerprintKeyID: "fingerprint-v1", Timeout: time.Second, ExpectedBinding: expectedBinding,
		ResolvePlan: func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error) { return f.plan, nil },
		ReadDispatch: func(_ context.Context, order dborderowner.EffectOrder, operation dborderowner.EffectOperation) (dborderowner.EffectRecord, error) {
			if order != f.order || operation != dborderowner.CreateBinding {
				return dborderowner.EffectRecord{}, dborderowner.ErrDenied
			}
			return f.record, nil
		},
		ReadIssuance: func(_ context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingIssuance, error) {
			f.issueQuery = query
			return f.issuance, nil
		},
		ReadAudit: func(_ context.Context, query OpenBaoBindingAuditQuery) (OpenBaoBindingAuditBatch, error) {
			if query.Target != f.target || query.Source != f.cfg.Audit || query.BrokerRequestID != f.record.Dispatch.RequestID ||
				query.AccessorHash != f.issuance.AccessorHash || query.CorrelationHash != f.issuance.CorrelationHash {
				return OpenBaoBindingAuditBatch{}, dborderowner.ErrDenied
			}
			return OpenBaoBindingAuditBatch{Source: f.auditSource, Complete: f.complete, Records: f.records}, nil
		},
		ReadCurrent: func(_ context.Context, query OpenBaoBindingReadQuery) (OpenBaoBindingRead, error) {
			f.readCount++
			if query != (OpenBaoBindingReadQuery{Target: f.target, Source: f.cfg.Audit, Order: f.order,
				FingerprintKeyID: f.cfg.FingerprintKeyID}) {
				return OpenBaoBindingRead{}, dborderowner.ErrDenied
			}
			result := f.read
			if result.MeasuredAt.IsZero() {
				result.MeasuredAt = time.Now()
			}
			if scoped && result.ValidUntil.IsZero() {
				result.ValidUntil = result.MeasuredAt.Add(time.Second)
			}
			return result, nil
		},
	}
	describer := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: scope, Vault: vault, VaultPathPrefix: prefix,
		Identity: identity, FingerprintKeyID: f.cfg.FingerprintKeyID, ExpectedBinding: expectedBinding}}
	descriptor, err := describer.Describe(f.order)
	if err != nil {
		t.Fatal(err)
	}
	f.plan = dborderowner.EffectPlan{Order: f.order, Operations: []dborderowner.EffectDescriptor{descriptor}}
	for _, operation := range []dborderowner.EffectOperation{
		dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole,
	} {
		d := descriptor
		d.Operation = operation
		f.plan.Operations = append(f.plan.Operations, d)
	}
	providerPlan, err := dborderowner.CanonicalEffectPlanDigest(f.plan)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := domainDigest("fixture", []byte("binding-payload"))
	intent := dborderowner.EffectIntent{Order: f.order, Operation: dborderowner.CreateBinding, ProviderPlanDigest: providerPlan,
		TargetDigest: descriptor.TargetDigest, PlanDigest: descriptor.PlanDigest, Principal: identity.Principal, PrincipalUID: identity.UID,
		BindingPayloadDigest: payloadDigest}
	consumed := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	permit := dborderowner.EffectPermit{ID: brokerTestUID(5), RequestID: brokerTestUID(6), Intent: intent, ExpiresAt: consumed.Add(time.Second)}
	f.record.Dispatch = dborderowner.EffectDispatch{Permit: permit, RequestID: permit.RequestID, ConsumedAt: consumed,
		ProofDigest: domainDigest("fixture", []byte("permit proof"))}
	claim := OpenBaoBindingClaim{Target: f.target, Request: dborderowner.EffectRequest{RequestID: permit.RequestID, Intent: intent}}
	f.issuance = OpenBaoBindingIssuance{Query: OpenBaoBindingIssuanceQuery{Source: f.auditSource, Claim: claim},
		PermitID: permit.ID, PermitProofDigest: f.record.Dispatch.ProofDigest,
		AccessorHash: testAuditHash("a"), CorrelationHash: testAuditHash("b"),
		IssuedAt: consumed.Add(-time.Second), ExpiresAt: consumed.Add(time.Second)}
	f.requestedAt = consumed.Add(100 * time.Millisecond)
	f.completedAt = consumed.Add(3 * time.Second) // The single native request may finish after the broker expires.
	f.read = OpenBaoBindingRead{Query: OpenBaoBindingReadQuery{Target: f.target, Source: f.auditSource, Order: f.order,
		FingerprintKeyID: f.cfg.FingerprintKeyID}, Version: "1", CurrentVersion: "1", CredentialsVerified: true,
		PayloadDigest: payloadDigest, CreatedTimeHash: testAuditHash("c"), CAHash: testAuditHash("d"), DSNHash: testAuditHash("e"),
		CreatedAt: f.requestedAt.Add(50 * time.Millisecond)}
	if scoped {
		f.issuance.Enrollment = openBaoScopedEnrollment(f.auditSource, brokerTestUID(7))
		f.read.Enrollment = f.issuance.Enrollment
	}
	f.complete = true
	f.records = [][]byte{f.audit(t, "request", f.requestedAt, nil), f.audit(t, "response", f.completedAt, nil)}
	return f
}

func TestOpenBaoBindingObserverRequiresTheLiveIssuanceIncarnation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		alter      func(*bindingObserverFixture)
		pointReads int
	}{
		{name: "current exact version and pin", pointReads: 1},
		{name: "missing issuance pin", alter: func(f *bindingObserverFixture) { f.issuance.Enrollment = databaseidentity.OpenBaoEnrollment{} }},
		{name: "wrong mount in issuance", alter: func(f *bindingObserverFixture) { f.issuance.Enrollment.MountAccessor = "kv_replacement" }},
		{name: "wrong namespace in issuance", alter: func(f *bindingObserverFixture) { f.issuance.Enrollment.NamespaceID = "recreated" }},
		{name: "wrong live generation", pointReads: 1, alter: func(f *bindingObserverFixture) { f.read.Enrollment.Generation = brokerTestUID(8) }},
		{name: "wrong live namespace", pointReads: 1, alter: func(f *bindingObserverFixture) { f.read.Enrollment.NamespaceID = "recreated" }},
		{name: "wrong live mount", pointReads: 1, alter: func(f *bindingObserverFixture) { f.read.Enrollment.MountAccessor = "kv_replacement" }},
		{name: "wrong live version", pointReads: 1, alter: func(f *bindingObserverFixture) { f.read.Version = "2" }},
		{name: "expired live proof", pointReads: 1, alter: func(f *bindingObserverFixture) { f.read.ValidUntil = time.Now().Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bindingObserverFixtureForMode(t, true)
			if tc.alter != nil {
				tc.alter(f)
			}
			observer, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveApplied(t.Context(), f.order)
			if f.readCount != tc.pointReads {
				t.Fatalf("unexpected exact point reads: %d", f.readCount)
			}
			if tc.alter != nil {
				if got != (OpenBaoBindingObservation{}) || !errors.Is(err, ErrUnresolvedOpenBaoBinding) {
					t.Fatalf("a different incarnation produced an applied outcome: %v", err)
				}
				return
			}
			if err != nil || got.Enrollment != f.issuance.Enrollment || got.Version != "1" || !time.Now().Before(got.ValidUntil) {
				t.Fatalf("applied outcome lost its exact version or incarnation: %v", err)
			}
			f.record.Resolution = &dborderowner.EffectResolution{Outcome: got.Outcome, ResolvedAt: f.completedAt}
			f.read.ValidUntil = time.Now().Add(2 * time.Second)
			if replay, err := observer.ObserveApplied(t.Context(), f.order); err != nil || replay.Outcome != got.Outcome || !replay.ValidUntil.Equal(f.read.ValidUntil) {
				t.Fatalf("historical resolution could not be read with a fresh proof: %v", err)
			}
			// A replacement generation with matching live and issuance pins still
			// cannot confirm an earlier resolution from the immutable journal.
			f.issuance.Enrollment.Generation = brokerTestUID(8)
			f.read.Enrollment = f.issuance.Enrollment
			if got, err := observer.ObserveApplied(t.Context(), f.order); got != (OpenBaoBindingObservation{}) || !errors.Is(err, ErrUnresolvedOpenBaoBinding) {
				t.Fatalf("applied native digest accepted a changed generation: %v", err)
			}
		})
	}
}

func (f *bindingObserverFixture) audit(t *testing.T, kind string, at time.Time, mutate func(map[string]any)) []byte {
	t.Helper()
	request := map[string]any{"id": brokerTestNativeID, "operation": "create", "mount_type": "kv", "mount_accessor": f.cfg.Audit.MountAccessor,
		"path": f.target.Binding.Reference.Path, "client_token_accessor": f.issuance.AccessorHash,
		"namespace": map[string]any{"id": f.cfg.Audit.NamespaceID, "path": f.target.Vault.Namespace + "/"},
		"headers":   map[string]any{"x-iori-database-effect-request": []string{f.issuance.CorrelationHash}},
		"data": map[string]any{"options": map[string]any{"cas": 0}, "data": map[string]any{
			"ca": testAuditHash("d"), "dsn": testAuditHash("e"),
		}},
	}
	event := map[string]any{"type": kind, "time": at.UTC().Format(time.RFC3339Nano), "request": request,
		"auth": map[string]any{"accessor": f.issuance.AccessorHash}}
	if kind == "response" {
		event["response"] = map[string]any{"data": map[string]any{"created_time": testAuditHash("c"), "version": 1,
			"custom_metadata": nil, "deletion_time": testAuditHash("f"), "destroyed": false}}
	}
	if mutate != nil {
		mutate(event)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOpenBaoBindingObserverCorrelatesAnAppliedExpiredDispatch(t *testing.T) {
	f := newBindingObserverFixture(t)
	ob, err := NewOpenBaoBindingObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ob.ObserveApplied(context.Background(), f.order)
	if err != nil || got.NativeRequestID != brokerTestNativeID || got.Version != "1" || !got.CreatedAt.Equal(f.read.CreatedAt) ||
		got.Outcome.RequestID != f.record.Dispatch.RequestID || got.Outcome.PermitID != f.record.Dispatch.Permit.ID ||
		got.Outcome.Intent != f.record.Dispatch.Permit.Intent || got.Outcome.Disposition != dborderowner.EffectApplied ||
		!workloaddelivery.ValidMaterialDigest(got.Outcome.NativeDigest) || f.issueQuery != f.issuance.Query || f.readCount != 1 {
		t.Fatalf("unexpected outcome: %+v (%v), current reads=%d", got, err, f.readCount)
	}
	f.record.Resolution = &dborderowner.EffectResolution{Outcome: got.Outcome}
	again, err := ob.ObserveApplied(context.Background(), f.order)
	if err != nil || again.Outcome != got.Outcome || f.readCount != 2 {
		t.Fatalf("false conflict replaying the same native proof: %+v (%v)", again, err)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), f.issuance.AccessorHash) || strings.Contains(string(raw), f.read.DSNHash) ||
		strings.Contains(string(raw), f.issuance.CorrelationHash) {
		t.Fatal("observer returned provider verification material")
	}
}

func TestOpenBaoBindingObserverLeavesMismatchedAuthorityUnresolved(t *testing.T) {
	cases := map[string]func(*bindingObserverFixture){
		"unadmitted order":     func(f *bindingObserverFixture) { f.order.DecisionID = brokerTestUID(9) },
		"wrong WAL request ID": func(f *bindingObserverFixture) { f.record.Dispatch.Permit.RequestID = brokerTestUID(8) },
		"wrong stable template": func(f *bindingObserverFixture) {
			f.record.Dispatch.Permit.Intent.PlanDigest = f.record.Dispatch.ProofDigest
		},
		"wrong whole plan": func(f *bindingObserverFixture) {
			f.record.Dispatch.Permit.Intent.ProviderPlanDigest = f.record.Dispatch.ProofDigest
		},
		"uncommitted late body": func(f *bindingObserverFixture) { f.record.Dispatch.Permit.Intent.BindingPayloadDigest = "" },
		"wrong issuer claim":    func(f *bindingObserverFixture) { f.issuance.Query.Claim.Request.RequestID = brokerTestUID(8) },
		"missing issuance": func(f *bindingObserverFixture) {
			f.cfg.ReadIssuance = func(context.Context, OpenBaoBindingIssuanceQuery) (OpenBaoBindingIssuance, error) {
				return OpenBaoBindingIssuance{}, errors.New("private credential details must stay private")
			}
		},
		"unauthorized issuance time": func(f *bindingObserverFixture) {
			f.issuance.IssuedAt = f.record.Dispatch.ConsumedAt.Add(time.Nanosecond)
		},
		"raw accessor":             func(f *bindingObserverFixture) { f.issuance.AccessorHash = "unredacted-accessor" },
		"rotated audit epoch":      func(f *bindingObserverFixture) { f.auditSource.DeviceEpoch = brokerTestUID(9) },
		"unavailable audit batch":  func(f *bindingObserverFixture) { f.complete = false },
		"duplicate audit response": func(f *bindingObserverFixture) { f.records = append(f.records, f.records[1]) },
		"current version alone":    func(f *bindingObserverFixture) { f.records = nil },
		"wrong current payload":    func(f *bindingObserverFixture) { f.read.PayloadDigest = f.record.Dispatch.ProofDigest },
		"wrong actual audit DSN":   func(f *bindingObserverFixture) { f.read.DSNHash = testAuditHash("f") },
		"recreated v1":             func(f *bindingObserverFixture) { f.read.CreatedTimeHash = testAuditHash("f") },
		"superseded v1":            func(f *bindingObserverFixture) { f.read.CurrentVersion = "2" },
		"scheduled deletion":       func(f *bindingObserverFixture) { f.read.DeletionTime = time.Now().Add(time.Minute) },
		"invalid credentials":      func(f *bindingObserverFixture) { f.read.CredentialsVerified = false },
		"stale read":               func(f *bindingObserverFixture) { f.read.MeasuredAt = time.Now().Add(-time.Second) },
		"previous resolution conflicts": func(f *bindingObserverFixture) {
			f.record.Resolution = &dborderowner.EffectResolution{Outcome: dborderowner.EffectOutcome{Disposition: dborderowner.EffectRejected}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			mutate(f)
			ob, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ob.ObserveApplied(context.Background(), f.order)
			if !errors.Is(err, ErrUnresolvedOpenBaoBinding) || got != (OpenBaoBindingObservation{}) {
				t.Fatalf("correlation incorrectly settled: %+v, %v", got, err)
			}
		})
	}
}

func TestOpenBaoBindingObserverRequiresOneExactNativeCASZeroPair(t *testing.T) {
	for _, name := range []string{"other native ID", "wrong accessor", "duplicate header", "other path", "other namespace", "other mount",
		"before spend", "after credential expiry", "clock uncertainty", "CAS overwrite", "CAS conflict", "response version 2", "malformed response", "overlong input"} {
		t.Run(name, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			switch name {
			case "before spend":
				f.requestedAt = f.record.Dispatch.ConsumedAt.Add(-time.Nanosecond)
			case "after credential expiry":
				f.requestedAt = f.issuance.ExpiresAt
			case "clock uncertainty":
				f.cfg.AuditClockUncertainty = 110 * time.Millisecond
			}
			f.records[0] = f.audit(t, "request", f.requestedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				switch name {
				case "wrong accessor":
					request["client_token_accessor"] = testAuditHash("f")
				case "duplicate header":
					request["headers"].(map[string]any)[OpenBaoEffectRequestHeader] = []string{f.issuance.CorrelationHash}
				case "CAS overwrite":
					request["data"].(map[string]any)["options"] = map[string]any{"cas": 1}
				}
			})
			f.records[1] = f.audit(t, "response", f.completedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				switch name {
				case "other native ID":
					request["id"] = "00000080-0000-0000-0000-000000000003"
				case "other path":
					request["path"] = f.target.Binding.Reference.Path + "-other"
				case "other namespace":
					request["namespace"] = map[string]any{"id": f.cfg.Audit.NamespaceID, "path": "other/"}
				case "other mount":
					request["mount_accessor"] = "kv_other"
				case "CAS conflict":
					event["error"] = "check-and-set parameter did not match the current version"
				case "response version 2":
					event["response"].(map[string]any)["data"].(map[string]any)["version"] = 2
				}
			})
			if name == "malformed response" {
				f.records[1] = []byte(strings.Replace(string(f.records[1]), `"version":1`, `"version":1,"version":1`, 1))
			}
			if name == "overlong input" {
				f.records[1] = []byte(strings.Repeat(" ", maxOpenBaoBindingAuditRecord+1) + string(f.records[1]))
			}
			ob, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ob.ObserveApplied(context.Background(), f.order)
			if !errors.Is(err, ErrUnresolvedOpenBaoBinding) || f.readCount != 0 {
				t.Fatalf("unverified native audit reached current read: err=%v, reads=%d", err, f.readCount)
			}
		})
	}
}
