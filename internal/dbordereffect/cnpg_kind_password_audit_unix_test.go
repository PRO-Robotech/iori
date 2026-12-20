//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGKindRuntimePasswordAudit(t *testing.T) {
	fixture := newCNPGNativeAuditCoverageFixture(t)
	epoch := fixture.start.Epoch
	epoch.Namespace.Namespace = cnpgInfrastructureNamespace
	now := time.Now().UTC().Truncate(time.Microsecond)
	writer := WriterIdentity{Username: CNPGKindPasswordOperator, UID: uid(8001)}
	order := dborderowner.EffectOrder{AttemptID: uid(8002), DecisionID: uid(8003)}
	order.Key.Scope, order.Key.RequestID = epoch.Namespace.Scope, "first-database"
	cluster, err := cnpgOrderPlanClusterName(epoch.Namespace, order)
	if err != nil {
		t.Fatal(err)
	}
	role := cluster + cnpgRuntimeSuffix
	source := CNPGMaterialSourceProof{Order: order, Namespace: epoch.Namespace, ObservedAt: now,
		Target:         CNPGMaterialTarget{ClusterName: cluster, RuntimeRoleName: role},
		Cluster:        CNPGMaterialRevision{Item: CNPGMaterialItem{Name: cluster}},
		RuntimeRole:    CNPGMaterialRevision{Item: CNPGMaterialItem{Name: role, UID: uid(8004)}},
		PasswordSecret: CNPGMaterialRevision{Item: CNPGMaterialItem{Name: role + "-password", UID: uid(8005)}, ResourceVersion: "190"},
	}
	annotation := strings.Join([]string{source.Namespace.NamespaceUID, source.RuntimeRole.Item.UID, source.PasswordSecret.Item.UID, ""}, "/")
	newEvent := func(id int, elapsed time.Duration, verb, name, value string, code int) map[string]any {
		when := now.Add(elapsed)
		path := "/api/v1/namespaces/" + epoch.Namespace.Namespace + "/secrets"
		if verb != "create" {
			path += "/" + name
		}
		return map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": uid(id), "level": "Metadata",
			"stage": "ResponseComplete", "verb": verb, "requestURI": path, "requestReceivedTimestamp": when,
			"stageTimestamp": when.Add(time.Millisecond), "objectRef": map[string]any{
				"namespace": epoch.Namespace.Namespace, "name": name, "resource": "secrets", "apiVersion": "v1"},
			"user": map[string]any{"username": writer.Username, "uid": writer.UID}, "responseStatus": map[string]any{"code": code},
			"annotations": map[string]any{cnpgPasswordWriteIdentity: value}}
	}
	for _, scenario := range []string{"operator and rotation", "forged annotation", "missing annotation", "impostor", "mutated", "stale revision",
		"duplicate create", "missing create", "pre-existing Secret", "denied competitor", "secret body"} {
		t.Run(scenario, func(t *testing.T) {
			name := source.PasswordSecret.Item.Name
			unrelated := newEvent(8006, -3*time.Second, "create", "cnpg-webhook-cert", "", 201)
			fixture.write(t, cnpgNativeAuditTestOpening(unrelated), unrelated)
			sample := CNPGKindAuditSample{Epoch: epoch, ProcessStart: now.Add(-time.Hour), MetadataRequests: 1}
			sample.Events = 2
			window, err := OpenCNPGKindAuditWindow(t.Context(), epoch, fixture.path, func(context.Context) (CNPGKindAuditSample, error) { return sample, nil })
			if err != nil {
				t.Fatal(err)
			}
			defer window.Close()
			create := newEvent(8007, -2*time.Second, "create", name, annotation+"created", 201)
			patch := newEvent(8008, -time.Second, "patch", name, annotation+"180", 200)
			events := []map[string]any{unrelated, create, patch}
			valid := scenario == "operator and rotation" || scenario == "denied competitor"
			switch scenario {
			case "forged annotation":
				patch["annotations"] = map[string]any{cnpgPasswordWriteIdentity: strings.Replace(annotation, source.RuntimeRole.Item.UID, uid(8023), 1) + "180"}
			case "missing annotation":
				delete(patch, "annotations")
			case "impostor":
				patch["user"] = map[string]any{"username": writer.Username, "uid": uid(8010)}
			case "mutated":
				patch["annotations"].(map[string]any)["mutation.webhook.admission.k8s.io/round_0_index_0"] = `{"mutated":true}`
			case "stale revision":
				patch["annotations"] = map[string]any{cnpgPasswordWriteIdentity: annotation + "190"}
			case "duplicate create":
				events = append(events, newEvent(8011, -time.Second, "create", name, annotation+"created", 201))
			case "missing create":
				events = []map[string]any{unrelated, patch}
			case "pre-existing Secret":
				delete(create, "annotations")
			case "denied competitor":
				events = append(events, newEvent(8012, -time.Second, "patch", name, "", 403))
			case "secret body":
				patch["requestObject"] = map[string]any{"kind": "Secret", "data": map[string]any{"password": "synthetic"}}
			}
			var rows []map[string]any
			for _, event := range events {
				opening := cnpgNativeAuditTestOpening(event)
				if event["verb"] != "create" {
					opening["objectRef"] = event["objectRef"]
				}
				rows = append(rows, opening, event)
			}
			fixture.write(t, rows...)
			sample.MetadataRequests, sample.Events = uint64(len(events)), uint64(len(rows))
			observed, err := window.ConfirmRuntimePasswordWrites(t.Context(), source, writer)
			if valid && (err != nil || observed.Before(now)) || !valid && (err == nil || !observed.IsZero()) {
				t.Fatalf("writer accepted = %t, want %t: %v", err == nil, valid, err)
			}
		})
	}
}
