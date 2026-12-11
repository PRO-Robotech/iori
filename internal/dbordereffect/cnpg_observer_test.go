// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type observerFixture struct {
	cfg        CNPGCreateObserverConfig
	target     CreateTarget
	plan       CreatePlan
	record     dborderowner.EffectRecord
	event      map[string]any
	current    map[string]any
	batch      CNPGCreateAuditBatch
	annotation string
	calls      [5]int
}

func newObserverFixture(t *testing.T) *observerFixture {
	t.Helper()
	f := &observerFixture{target: fixtureTarget()}
	now := time.Now().UTC().Truncate(time.Microsecond)
	consumed := now.Add(-2 * time.Minute)
	body := fixtureBody(f.target, `{"instances":1}`)
	planDigest, err := CreateBodyDigest(f.target, body)
	if err != nil {
		t.Fatal(err)
	}
	writer := WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: uid(2)}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: f.target.Scope, RequestID: "notes"}, AttemptID: uid(6), DecisionID: uid(7)}
	const operation = dborderowner.CreateCluster
	providerDigest := domainDigest("fixture/provider-plan", []byte("frozen whole plan"))
	targetDigest := TargetDigest(f.target, operation)
	intent := dborderowner.EffectIntent{Order: order, Operation: operation, TargetDigest: targetDigest, PlanDigest: planDigest,
		ProviderPlanDigest: providerDigest, Principal: writer.Username, PrincipalUID: writer.UID}
	f.plan = CreatePlan{Order: order, Operation: operation, Writer: writer,
		TargetDigest: targetDigest, PlanDigest: planDigest, ProviderPlanDigest: providerDigest}
	f.record.Dispatch = dborderowner.EffectDispatch{RequestID: uid(4), ConsumedAt: consumed,
		Permit:      dborderowner.EffectPermit{ID: uid(8), RequestID: uid(4), CNPGAttemptID: cnpgFixtureAttemptID, Intent: intent, ExpiresAt: consumed.Add(time.Minute)},
		ProofDigest: domainDigest("fixture/consumption", []byte("proof"))}
	f.annotation, err = ConsumptionAuditValue(CreateClaim{Target: f.target,
		Request: dborderowner.EffectRequest{Intent: intent, RequestID: f.record.Dispatch.RequestID, CNPGAttemptID: cnpgFixtureAttemptID}}, f.record.Dispatch)
	if err != nil {
		t.Fatal(err)
	}
	const webhook = "cnpg-create.iori.example"
	response := jsonObject(body)
	meta := response["metadata"].(map[string]any)
	meta["uid"], meta["resourceVersion"], meta["generation"] = uid(30), "12", 1
	meta["creationTimestamp"] = consumed.Format(time.RFC3339)
	f.event = map[string]any{
		"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "RequestResponse", "stage": "ResponseComplete",
		"auditID": uid(20), "verb": "create", "requestURI": "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/clusters?fieldManager=iori-db-create-v1-" +
			cnpgFixtureAttemptID + "&fieldValidation=Strict",
		"requestReceivedTimestamp": consumed.Add(-time.Second).Format(time.RFC3339Nano),
		"stageTimestamp":           consumed.Add(time.Second).Format(time.RFC3339Nano),
		"user":                     writer,
		"objectRef": map[string]any{"apiGroup": cnpgGroup, "apiVersion": cnpgVersion,
			"resource": f.target.Resource, "namespace": f.target.Namespace, "name": f.target.Name},
		"responseStatus": map[string]any{"code": 201}, "responseObject": response,
		"annotations": map[string]any{webhook + "/" + AuditAnnotationKey: f.annotation,
			webhook + "/" + AuditAnnotationKeyForRequest(f.record.Dispatch.RequestID): f.annotation},
	}
	persisted, _ := json.Marshal(response)
	f.current = jsonObject(persisted)
	f.current["status"] = map[string]any{"phase": "Cluster in healthy state"}
	actualMeta := f.current["metadata"].(map[string]any)
	actualMeta["resourceVersion"] = "15"
	actualMeta["finalizers"] = []string{"postgresql.cnpg.io/cluster"}
	f.batch.Namespace = f.target.NamespaceTarget
	f.cfg = CNPGCreateObserverConfig{Namespace: f.target.NamespaceTarget, Writer: writer, WebhookName: webhook,
		VerifyNamespace: func(_ context.Context, target NamespaceTarget) error {
			f.calls[0]++
			if target != f.target.NamespaceTarget {
				t.Fatal("namespace reader received the wrong enrollment")
			}
			return nil
		},
		ResolvePlan: func(_ context.Context, target CreateTarget, actor WriterIdentity) (CreatePlan, error) {
			f.calls[1]++
			if target != f.target || actor != writer {
				t.Fatal("plan lookup lost the installed target or writer")
			}
			return f.plan, nil
		},
		ReadDispatch: func(_ context.Context, got dborderowner.EffectOrder, op dborderowner.EffectOperation) (dborderowner.EffectRecord, error) {
			f.calls[2]++
			if got != order || op != operation {
				t.Fatal("journal lookup used the wrong accepted order or operation")
			}
			return f.record, nil
		},
		ReadAudit: func(_ context.Context, query CNPGCreateAuditQuery) (CNPGCreateAuditBatch, error) {
			f.calls[3]++
			if query.Target != f.target || query.WebhookName != webhook || query.AdmissionUID != f.record.Dispatch.RequestID ||
				query.CNPGAttemptID != f.record.Dispatch.Permit.CNPGAttemptID {
				t.Fatal("audit lookup did not use the exact dispatch correlation key")
			}
			if f.batch.Events == nil {
				encoded, _ := json.Marshal(f.event)
				return CNPGCreateAuditBatch{Namespace: f.batch.Namespace, Events: [][]byte{encoded}}, nil
			}
			return f.batch, nil
		},
		ReadItem: func(_ context.Context, query CNPGCreateItemQuery) (CNPGCreateItemRead, error) {
			f.calls[4]++
			if query.Target != f.target || query.UID != uid(30) {
				t.Fatal("native item read lacked the response object's UID")
			}
			encoded, _ := json.Marshal(f.current)
			return CNPGCreateItemRead{Target: f.target, Object: encoded, MeasuredAt: time.Now().UTC()}, nil
		},
	}
	return f
}

func observeFixture(t *testing.T, f *observerFixture) (CNPGCreateObservation, error) {
	t.Helper()
	observer, err := NewCNPGCreateObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return observer.ObserveApplied(t.Context(), f.target, f.plan.Order, dborderowner.CreateCluster)
}

func TestCNPGCreateObserverCorrelatesExpiredDispatchAndCurrentUID(t *testing.T) {
	f := newObserverFixture(t)
	observation, err := observeFixture(t, f)
	if err != nil || observation.AuditID != uid(20) || observation.ObjectUID != uid(30) ||
		observation.Outcome.RequestID != uid(4) || observation.Outcome.PermitID != uid(8) ||
		observation.Outcome.Intent != f.record.Dispatch.Permit.Intent || observation.Outcome.Disposition != dborderowner.EffectApplied ||
		observation.CompletedAt.IsZero() || observation.Outcome.NativeDigest == "" || f.calls != [5]int{2, 1, 1, 1, 1} {
		t.Fatalf("historical native CREATE did not produce one applied outcome: %v", err)
	}
	f.record.Resolution = &dborderowner.EffectResolution{Outcome: observation.Outcome}
	f.current["metadata"].(map[string]any)["resourceVersion"] = "25"
	f.current["status"] = map[string]any{"phase": "running"}
	again, err := observeFixture(t, f)
	if err != nil || again != observation {
		t.Fatalf("changed resource status made a different historical proof: %v", err)
	}
}

func TestCNPGCreateObserverRejectsAmbiguousOrInvalidAudit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*observerFixture)
	}{
		{"missing", func(f *observerFixture) { f.batch.Events = [][]byte{} }},
		{"duplicate matching event", func(f *observerFixture) {
			raw, _ := json.Marshal(f.event)
			f.batch.Events = [][]byte{raw, raw}
		}},
		{"duplicate exact annotation property", func(f *observerFixture) {
			raw, _ := json.Marshal(f.event)
			key := f.cfg.WebhookName + "/" + AuditAnnotationKeyForRequest(f.record.Dispatch.RequestID)
			field, _ := json.Marshal(map[string]string{key: f.annotation})
			entry := field[1 : len(field)-1]
			f.batch.Events = [][]byte{bytes.Replace(raw, entry, bytes.Join([][]byte{entry, entry}, []byte(",")), 1)}
		}},
		{"foreign audit stream", func(f *observerFixture) { f.batch.Namespace.ClusterID = "another-cluster" }},
		{"audit ID confused with admission UID", func(f *observerFixture) { f.event["auditID"] = f.record.Dispatch.RequestID }},
		{"wrong original user UID", func(f *observerFixture) {
			f.event["user"] = WriterIdentity{Username: f.cfg.Writer.Username, UID: uid(50)}
		}},
		{"wrong original user name", func(f *observerFixture) {
			f.event["user"] = WriterIdentity{Username: "system:serviceaccount:db-infra:other", UID: f.cfg.Writer.UID}
		}},
		{"impersonated writer", func(f *observerFixture) { f.event["impersonatedUser"] = f.cfg.Writer }},
		{"wrong resource", func(f *observerFixture) { f.event["objectRef"].(map[string]any)["resource"] = "databases" }},
		{"wrong group", func(f *observerFixture) { f.event["objectRef"].(map[string]any)["apiGroup"] = "another.group" }},
		{"wrong name", func(f *observerFixture) { f.event["objectRef"].(map[string]any)["name"] = "other-db" }},
		{"wrong namespace", func(f *observerFixture) { f.event["objectRef"].(map[string]any)["namespace"] = "other-namespace" }},
		{"wrong verb", func(f *observerFixture) { f.event["verb"] = "patch" }},
		{"dry-run URI", func(f *observerFixture) {
			f.event["requestURI"] = "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/clusters?dryRun=All"
		}},
		{"wrong writer attempt URI", func(f *observerFixture) {
			f.event["requestURI"] = "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/clusters?" + cnpgCreateQuery(uid(48))
		}},
		{"no writer-attempt field manager", func(f *observerFixture) {
			f.event["requestURI"] = "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/clusters?fieldValidation=Strict"
		}},
		{"duplicate writer-attempt field manager", func(f *observerFixture) {
			f.event["requestURI"] = f.event["requestURI"].(string) + "&fieldManager=iori-db-create-v1-" + cnpgFixtureAttemptID
		}},
		{"duplicate validation query", func(f *observerFixture) {
			f.event["requestURI"] = f.event["requestURI"].(string) + "&fieldValidation=Strict"
		}},
		{"incomplete audit", func(f *observerFixture) { f.event["stage"] = "ResponseStarted" }},
		{"audit policy lacks response", func(f *observerFixture) { f.event["level"] = "Metadata" }},
		{"completed before dispatch", func(f *observerFixture) {
			f.event["stageTimestamp"] = f.record.Dispatch.ConsumedAt.Add(-4 * time.Second).Format(time.RFC3339Nano)
		}},
		{"non-success code", func(f *observerFixture) { f.event["responseStatus"] = map[string]any{"code": 409} }},
		{"missing response UID", func(f *observerFixture) {
			delete(f.event["responseObject"].(map[string]any)["metadata"].(map[string]any), "uid")
		}},
		{"different objectRef UID", func(f *observerFixture) { f.event["objectRef"].(map[string]any)["uid"] = uid(31) }},
		{"wrong response plan", func(f *observerFixture) {
			f.event["responseObject"].(map[string]any)["spec"].(map[string]any)["instances"] = 2
		}},
		{"wrong consumption marker", func(f *observerFixture) {
			f.event["annotations"].(map[string]any)[f.cfg.WebhookName+"/"+AuditAnnotationKeyForRequest(f.record.Dispatch.RequestID)] = "unrelated"
		}},
		{"another request under same webhook", func(f *observerFixture) {
			f.event["annotations"].(map[string]any)[f.cfg.WebhookName+"/"+AuditAnnotationKeyForRequest(uid(42))] = f.annotation
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newObserverFixture(t)
			tc.alter(f)
			observation, err := observeFixture(t, f)
			if !errors.Is(err, ErrUnresolvedCNPGCreate) || observation != (CNPGCreateObservation{}) || f.calls[4] != 0 {
				t.Fatalf("ambiguous audit produced a native GET or outcome: %v", err)
			}
		})
	}
}

func TestCNPGCreateObserverRejectsWrongPlanOrUnavailableNativeRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*observerFixture)
		reads int
	}{
		{"changed provider plan", func(f *observerFixture) { f.plan.ProviderPlanDigest = domainDigest("fixture", []byte("other plan")) }, 0},
		{"changed journal proof", func(f *observerFixture) {
			f.record.Dispatch.ProofDigest = domainDigest("fixture", []byte("other proof"))
		}, 0},
		{"journal unavailable", func(f *observerFixture) {
			f.cfg.ReadDispatch = func(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error) {
				return dborderowner.EffectRecord{}, dborderowner.ErrUnavailable
			}
		}, 0},
		{"native replacement UID", func(f *observerFixture) { f.current["metadata"].(map[string]any)["uid"] = uid(31) }, 1},
		{"native deleting resource", func(f *observerFixture) {
			f.current["metadata"].(map[string]any)["deletionTimestamp"] = "2026-12-11T00:00:00Z"
		}, 1},
		{"native changed spec", func(f *observerFixture) { f.current["spec"].(map[string]any)["instances"] = 2 }, 1},
		{"native prior cache sample", func(f *observerFixture) {
			read := f.cfg.ReadItem
			f.cfg.ReadItem = func(ctx context.Context, query CNPGCreateItemQuery) (CNPGCreateItemRead, error) {
				item, err := read(ctx, query)
				item.MeasuredAt = time.Now().Add(-time.Minute)
				return item, err
			}
		}, 1},
		{"native node unavailable", func(f *observerFixture) {
			read := f.cfg.ReadItem
			f.cfg.ReadItem = func(ctx context.Context, query CNPGCreateItemQuery) (CNPGCreateItemRead, error) {
				_, _ = read(ctx, query)
				return CNPGCreateItemRead{}, context.DeadlineExceeded
			}
		}, 1},
		{"current namespace ended", func(f *observerFixture) {
			verify := f.cfg.VerifyNamespace
			f.cfg.VerifyNamespace = func(ctx context.Context, ns NamespaceTarget) error {
				if f.calls[4] != 0 {
					return dborderowner.ErrNotFound
				}
				return verify(ctx, ns)
			}
		}, 1},
		{"historical adverse disposition differs", func(f *observerFixture) {
			f.record.Resolution = &dborderowner.EffectResolution{Outcome: dborderowner.EffectOutcome{Disposition: dborderowner.EffectRejected}}
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newObserverFixture(t)
			tc.alter(f)
			observation, err := observeFixture(t, f)
			if !errors.Is(err, ErrUnresolvedCNPGCreate) || observation != (CNPGCreateObservation{}) || f.calls[4] != tc.reads {
				t.Fatalf("uncertain current evidence produced a terminal outcome: %v", err)
			}
		})
	}
}
