//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGNativeAuditSourceFeedsCreateObservation(t *testing.T) {
	f := newObserverFixture(t)
	f.event["requestObject"] = jsonObject(fixtureBody(f.target, `{"instances":1}`))
	complete := encodeCNPGNativeAuditTestEvent(t, f.event)
	opening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(f.event))
	configuration, _ := cnpgNativeAuditTestConfig(t, f.target.NamespaceTarget, cnpgNativeAuditTestPrefix(opening, complete))
	source, err := NewCNPGNativeAuditSource(configuration)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.ReadAudit = source.ReadCreateAudit
	observer, err := NewCNPGCreateObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := observer.ObserveApplied(t.Context(), f.target, f.plan.Order, f.plan.Operation)
	if err != nil || observation.AuditID != f.event["auditID"] || observation.ObjectUID != uid(30) ||
		observation.Outcome.RequestID != f.record.Dispatch.RequestID || observation.Outcome.Disposition != dborderowner.EffectApplied {
		t.Fatalf("audit did not establish the exact native CREATE: %v %+v", err, observation)
	}
}

func TestCNPGNativeAuditSourceKeepsCreateCandidatesByEitherSelector(t *testing.T) {
	f := newObserverFixture(t)
	query := CNPGCreateAuditQuery{Target: f.target, WebhookName: f.cfg.WebhookName, AdmissionUID: f.record.Dispatch.RequestID,
		CNPGAttemptID: f.record.Dispatch.Permit.CNPGAttemptID}
	f.event["responseStatus"] = map[string]int{"code": 403}
	delete(f.event, "responseObject")
	managerOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(f.event))
	manager := encodeCNPGNativeAuditTestEvent(t, f.event)
	f.event["auditID"] = uid(943)
	f.event["requestURI"] = cnpgNativeAuditNamespacePath(query.Target.Namespace) + query.Target.Resource + "?" + cnpgCreateQuery(uid(942))
	annotationOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(f.event))
	annotation := encodeCNPGNativeAuditTestEvent(t, f.event)
	delete(f.event, "annotations")
	f.event["auditID"] = uid(944)
	unrelatedOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(f.event))
	f.event["auditID"] = uid(945)
	f.event["requestURI"] = cnpgNativeAuditNamespacePath(query.Target.Namespace) + "databases?" + cnpgCreateQuery(query.CNPGAttemptID)
	otherCollectionOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(f.event))
	configuration, _ := cnpgNativeAuditTestConfig(t, query.Target.NamespaceTarget,
		cnpgNativeAuditTestPrefix(annotationOpening, managerOpening, unrelatedOpening, otherCollectionOpening, manager, annotation))
	source, err := NewCNPGNativeAuditSource(configuration)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := source.ReadCreateAudit(t.Context(), query)
	if err != nil || batch.Namespace != query.Target.NamespaceTarget || len(batch.Events) != 2 ||
		!bytes.Equal(batch.Events[0], manager) || !bytes.Equal(batch.Events[1], annotation) {
		t.Fatalf("the adapter did not preserve both conflicting selectors: %v (%d events)", err, len(batch.Events))
	}
}

func TestCNPGNativeAuditSourceKeepsQualificationCandidatesByEitherSelector(t *testing.T) {
	query := cnpgNativeAuditTestQualificationQuery()
	event := cnpgNativeAuditTestQualificationEvent(query)
	opening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(event))
	complete := encodeCNPGNativeAuditTestEvent(t, event)
	event["auditID"] = uid(953)
	event["responseStatus"] = map[string]int{"code": 403}
	delete(event, "responseObject")
	managerOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(event))
	manager := encodeCNPGNativeAuditTestEvent(t, event)
	event["auditID"], event["level"], event["requestURI"] = uid(954), "Metadata", "/api/v1/namespaces/db-infra/secrets"
	delete(event, "requestObject")
	unrelated := encodeCNPGNativeAuditTestEvent(t, event)
	oldQuery := query
	oldQuery.AuditID, oldQuery.StartedAt, oldQuery.FinishedAt = uid(955), query.StartedAt.Add(-time.Minute), query.FinishedAt.Add(-time.Minute)
	old := cnpgNativeAuditTestQualificationEvent(oldQuery)
	prefix := cnpgNativeAuditTestPrefix(encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(old)), encodeCNPGNativeAuditTestEvent(t, old),
		unrelated, managerOpening, opening, complete, manager)
	configuration, _ := cnpgNativeAuditTestConfig(t, query.Target.NamespaceTarget, prefix)
	// The next event may be in progress after the authority has closed this cut.
	if err := os.WriteFile(configuration.Path, append(bytes.Clone(prefix), []byte(`{"kind":"Event"`)...), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := NewCNPGNativeAuditSource(configuration)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := source.ReadQualificationAudit(t.Context(), query)
	if err != nil || batch.Namespace != query.Target.NamespaceTarget || len(batch.Events) != 2 ||
		!bytes.Equal(batch.Events[0], complete) || !bytes.Equal(batch.Events[1], manager) {
		t.Fatalf("qualification audit lost exact evidence or admitted an unrelated event: %v (%d events)", err, len(batch.Events))
	}
}

func TestCNPGNativeAuditSourceRejectsIncompleteOrCrossScopeEvidence(t *testing.T) {
	query := cnpgNativeAuditTestQualificationQuery()
	for _, tc := range []struct {
		name  string
		amend func(*testing.T, map[string]any, []byte, []byte) []byte
	}{
		{"partial line", func(_ *testing.T, _ map[string]any, _, complete []byte) []byte { return complete }},
		{"duplicate header", func(_ *testing.T, _ map[string]any, opening, complete []byte) []byte {
			return cnpgNativeAuditTestPrefix(opening, append([]byte(`{"auditID":"other",`), complete[1:]...))
		}},
		{"match outside audited collection", func(t *testing.T, event map[string]any, opening, complete []byte) []byte {
			event["requestURI"] = "/api/v1/namespaces/db-infra/secrets"
			event["requestObject"] = map[string]any{"apiVersion": "v1", "kind": "Secret", "data": map[string]string{"value": "fixture-only"}}
			return cnpgNativeAuditTestPrefix(opening, complete, encodeCNPGNativeAuditTestEvent(t, event))
		}},
		{"foreign body on the native path", func(t *testing.T, event map[string]any, opening, _ []byte) []byte {
			event["requestObject"] = map[string]any{"apiVersion": "v1", "kind": "Secret", "data": map[string]string{"value": "fixture-only"}}
			return cnpgNativeAuditTestPrefix(opening, encodeCNPGNativeAuditTestEvent(t, event))
		}},
		{"explicit Kubernetes truncation", func(t *testing.T, event map[string]any, opening, _ []byte) []byte {
			event["annotations"] = map[string]string{"audit.k8s.io/truncated": "true"}
			return cnpgNativeAuditTestPrefix(opening, encodeCNPGNativeAuditTestEvent(t, event))
		}},
		{"missing request body on success", func(t *testing.T, event map[string]any, opening, _ []byte) []byte {
			delete(event, "requestObject")
			return cnpgNativeAuditTestPrefix(opening, encodeCNPGNativeAuditTestEvent(t, event))
		}},
		{"unfinished replay", func(t *testing.T, event map[string]any, opening, complete []byte) []byte {
			event["auditID"] = uid(954)
			return cnpgNativeAuditTestPrefix(opening, complete, encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(event)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := cnpgNativeAuditTestQualificationEvent(query)
			prefix := tc.amend(t, event, encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(event)), encodeCNPGNativeAuditTestEvent(t, event))
			configuration, _ := cnpgNativeAuditTestConfig(t, query.Target.NamespaceTarget, prefix)
			source, err := NewCNPGNativeAuditSource(configuration)
			if err != nil {
				t.Fatal(err)
			}
			if batch, err := source.ReadQualificationAudit(t.Context(), query); err == nil || len(batch.Events) != 0 {
				t.Fatalf("unavailable evidence escaped: %v (%d events)", err, len(batch.Events))
			}
		})
	}
}

func TestCNPGNativeAuditRequiresUnambiguousStages(t *testing.T) {
	query := cnpgNativeAuditTestQualificationQuery()
	cut := CNPGNativeAuditCut{Query: CNPGNativeAuditCutQuery{Qualification: query},
		CoveredFrom: query.StartedAt.Add(-cnpgAuditClockSkew), CoveredThrough: query.FinishedAt.Add(cnpgAuditClockSkew)}
	for _, tc := range []struct {
		name   string
		stages func(opening, completed map[string]any) []map[string]any
	}{
		{"completion only", func(_, completed map[string]any) []map[string]any { return []map[string]any{completed} }},
		{"opening only", func(opening, _ map[string]any) []map[string]any { return []map[string]any{opening} }},
		{"reversed stage order", func(opening, completed map[string]any) []map[string]any {
			return []map[string]any{completed, opening}
		}},
		{"duplicate opening", func(opening, completed map[string]any) []map[string]any {
			return []map[string]any{opening, opening, completed}
		}},
		{"duplicate completion", func(opening, completed map[string]any) []map[string]any {
			return []map[string]any{opening, completed, completed}
		}},
		{"reused Audit-ID in another namespace", func(opening, completed map[string]any) []map[string]any {
			other := maps.Clone(opening)
			other["requestURI"] = "/apis/postgresql.cnpg.io/v1/namespaces/elsewhere/clusters"
			return []map[string]any{opening, completed, other}
		}},
		{"old opening for reused Audit-ID", func(opening, completed map[string]any) []map[string]any {
			opening["requestReceivedTimestamp"], opening["stageTimestamp"] = query.StartedAt.Add(-time.Hour), query.StartedAt.Add(-time.Hour)
			return []map[string]any{opening, completed}
		}},
		{"different Audit-ID at opening", func(opening, completed map[string]any) []map[string]any {
			opening["auditID"] = uid(956)
			return []map[string]any{opening, completed}
		}},
		{"different exact URI at opening", func(opening, completed map[string]any) []map[string]any {
			opening["requestURI"] = query.RequestURI + "&extra=true"
			return []map[string]any{opening, completed}
		}},
		{"different authenticated identity at opening", func(opening, completed map[string]any) []map[string]any {
			opening["user"] = map[string]any{"username": "synthetic-writer", "uid": "another-uid", "groups": []string{"system:authenticated"}}
			return []map[string]any{opening, completed}
		}},
		{"different resource identity at opening", func(opening, completed map[string]any) []map[string]any {
			opening["objectRef"].(map[string]any)["namespace"] = "somewhere-else"
			return []map[string]any{opening, completed}
		}},
		{"completion timestamp before opening", func(opening, completed map[string]any) []map[string]any {
			completed["stageTimestamp"] = query.StartedAt.Add(-time.Nanosecond)
			return []map[string]any{opening, completed}
		}},
		{"panic with scope known only by Audit-ID", func(opening, completed map[string]any) []map[string]any {
			panicked := maps.Clone(completed)
			panicked["stage"], panicked["requestURI"] = "Panic", "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/clusters"
			return []map[string]any{opening, panicked, completed}
		}},
		{"response started for short request", func(opening, completed map[string]any) []map[string]any {
			started := maps.Clone(completed)
			started["stage"] = "ResponseStarted"
			return []map[string]any{opening, started, completed}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			completed := cnpgNativeAuditTestQualificationEvent(query)
			var encoded [][]byte
			for _, event := range tc.stages(cnpgNativeAuditTestOpening(completed), completed) {
				encoded = append(encoded, encodeCNPGNativeAuditTestEvent(t, event))
			}
			if events, err := cnpgNativeAuditCandidates(t.Context(), cnpgNativeAuditTestPrefix(encoded...), cut); err != dborderowner.ErrUnavailable || len(events) != 0 {
				t.Fatalf("ambiguous stages returned %d events: %v", len(events), err)
			}
		})
	}
}

func TestCNPGNativeAuditSourceRequiresOriginalActiveFileAndFreshCut(t *testing.T) {
	query := cnpgNativeAuditTestQualificationQuery()
	event := cnpgNativeAuditTestQualificationEvent(query)
	prefix := cnpgNativeAuditTestPrefix(encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(event)), encodeCNPGNativeAuditTestEvent(t, event))
	for _, tc := range []struct {
		name  string
		amend func(*testing.T, *CNPGNativeAuditSourceConfig, ed25519.PrivateKey)
	}{
		{"signature from unenrolled authority", func(t *testing.T, cfg *CNPGNativeAuditSourceConfig, _ ed25519.PrivateKey) {
			public, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cfg.CutPublicKey = public
		}},
		{"different challenge", func(_ *testing.T, cfg *CNPGNativeAuditSourceConfig, _ ed25519.PrivateKey) {
			read := cfg.ReadCut
			cfg.ReadCut = func(ctx context.Context, query CNPGNativeAuditCutQuery) (CNPGNativeAuditCut, []byte, error) {
				query.Challenge = uid(955)
				return read(ctx, query)
			}
		}},
		{"incomplete time coverage", func(t *testing.T, cfg *CNPGNativeAuditSourceConfig, key ed25519.PrivateKey) {
			read := cfg.ReadCut
			cfg.ReadCut = func(ctx context.Context, query CNPGNativeAuditCutQuery) (CNPGNativeAuditCut, []byte, error) {
				cut, _, err := read(ctx, query)
				if err != nil {
					return cut, nil, err
				}
				cut.CoveredThrough = query.Qualification.FinishedAt
				raw, err := json.Marshal(cut)
				if err != nil {
					t.Fatal(err)
				}
				message := append([]byte("iori/database/cnpg/native-audit-cut/v1\x00"), raw...)
				return cut, ed25519.Sign(key, message), nil
			}
		}},
		{"wrong bytes at the certified path", func(t *testing.T, cfg *CNPGNativeAuditSourceConfig, _ ed25519.PrivateKey) {
			if err := os.WriteFile(cfg.Path, append([]byte{' '}, prefix...), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"group writable audit file", func(t *testing.T, cfg *CNPGNativeAuditSourceConfig, _ ed25519.PrivateKey) {
			if err := os.Chmod(cfg.Path, 0660); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink to the correct bytes", func(t *testing.T, cfg *CNPGNativeAuditSourceConfig, _ ed25519.PrivateKey) {
			existing := cfg.Path + ".read-only"
			if err := os.Rename(cfg.Path, existing); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(existing, cfg.Path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configuration, key := cnpgNativeAuditTestConfig(t, query.Target.NamespaceTarget, prefix)
			tc.amend(t, &configuration, key)
			source, err := NewCNPGNativeAuditSource(configuration)
			if err != nil {
				t.Fatal(err)
			}
			if batch, err := source.ReadQualificationAudit(t.Context(), query); err == nil || len(batch.Events) != 0 {
				t.Fatalf("untrusted evidence escaped: %v (%d events)", err, len(batch.Events))
			}
		})
	}
}

func cnpgNativeAuditTestConfig(t *testing.T, target NamespaceTarget, prefix []byte) (CNPGNativeAuditSourceConfig, ed25519.PrivateKey) {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "iori-cnpg-native-audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(directory, "audit.jsonl")
	if err := os.WriteFile(path, prefix, 0600); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return CNPGNativeAuditSourceConfig{
		APIServer: CNPGWriterGuardAPIServer{Origin: "https://kind.test", UID: uid(950), SPKISHA256: sha256.Sum256([]byte("kind"))},
		Namespace: target, Path: path, CutPublicKey: public,
		ReadCut: func(_ context.Context, query CNPGNativeAuditCutQuery) (CNPGNativeAuditCut, []byte, error) {
			now := time.Now().UTC()
			cut := CNPGNativeAuditCut{Query: query, CoveredFrom: now.Add(-time.Hour), CoveredThrough: now, ObservedAt: now,
				PrefixBytes: len(prefix), PrefixSHA256: sha256.Sum256(prefix)}
			message, err := CNPGNativeAuditCutProofBody(cut)
			if err != nil {
				return cut, nil, err
			}
			return cut, ed25519.Sign(private, message), nil
		},
	}, private
}

func cnpgNativeAuditTestQualificationQuery() CNPGQualificationAuditQuery {
	target := fixtureTarget()
	request := CNPGQualificationRequest{Target: target, Operation: dborderowner.CreateCluster, Nonce: uid(951),
		Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: target.Scope}}}
	now := time.Now().UTC().Add(-10 * time.Second)
	return CNPGQualificationAuditQuery{Target: target, RequestURI: request.RequestURI(), AuditID: uid(952),
		StartedAt: now, FinishedAt: now.Add(time.Second)}
}

func cnpgNativeAuditTestQualificationEvent(query CNPGQualificationAuditQuery) map[string]any {
	return map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "RequestResponse", "stage": "ResponseComplete",
		"verb": "create", "auditID": query.AuditID, "requestURI": query.RequestURI,
		"requestReceivedTimestamp": query.StartedAt, "stageTimestamp": query.FinishedAt,
		"user": map[string]any{"username": "synthetic-writer", "uid": "synthetic-uid", "groups": []string{"system:authenticated"}},
		"objectRef": map[string]any{"namespace": query.Target.Namespace, "apiGroup": cnpgGroup, "apiVersion": cnpgVersion,
			"resource": query.Target.Resource, "name": query.Target.Name},
		"requestObject":  jsonObject(fixtureBody(query.Target, `{"instances":1}`)),
		"responseObject": jsonObject(fixtureBody(query.Target, `{"instances":1}`)),
		"responseStatus": map[string]int{"code": 201}}
}

func cnpgNativeAuditTestOpening(completed map[string]any) map[string]any {
	received := maps.Clone(completed)
	received["stage"], received["stageTimestamp"] = "RequestReceived", received["requestReceivedTimestamp"]
	for _, key := range []string{"requestObject", "responseObject", "responseStatus", "annotations", "impersonatedUser", "authenticationMetadata"} {
		delete(received, key)
	}
	ref, _ := received["objectRef"].(map[string]any)
	ref = maps.Clone(ref)
	for _, key := range []string{"name", "uid", "resourceVersion"} {
		delete(ref, key)
	}
	received["objectRef"] = ref
	return received
}

func encodeCNPGNativeAuditTestEvent(t *testing.T, object map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func cnpgNativeAuditTestPrefix(events ...[]byte) []byte {
	var prefix []byte
	for _, event := range events {
		prefix = append(prefix, event...)
		prefix = append(prefix, '\n')
	}
	return prefix
}
