// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMaterialCreateWriterRequiresExactPositiveNativeEvidence(t *testing.T) {
	f := setupMaterial(t)
	now := time.Now().UTC()
	cut := CNPGNativeAuditCut{CoveredFrom: now.Add(-time.Minute), CoveredThrough: now.Add(time.Second)}
	accepted := now.Add(-time.Second)
	writer := WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: uid(991)}
	specification := map[string]any{"destination": "frozen"}
	marks := []*CNPGMaterialObject{&f.current.Cluster.CNPGMaterialObject, &f.current.Database.CNPGMaterialObject, &f.current.RuntimeRole.CNPGMaterialObject}
	names := []string{"Cluster", "Database", "DatabaseRole"}
	operations := []dborderowner.EffectOperation{dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateRuntimeRole}
	const hook = CNPGKindWriterFenceWebhook
	var plan dborderowner.EffectPlan
	build := func(fault string) []byte {
		plan.Operations = nil
		var raw bytes.Buffer
		rows := json.NewEncoder(&raw)
		for index, mark := range marks {
			mark.Generation, mark.SpecDigest = 1, objectSpecDigest(specification)
			kind, id := names[index], uid(200+index)
			item := mark.Revision.Item
			target := CreateTarget{NamespaceTarget: f.current.Namespace, Kind: kind, Name: item.Name, Resource: cnpgResource(kind)}
			ref := map[string]any{"namespace": target.Namespace, "name": target.Name, "resource": target.Resource, "apiGroup": cnpgGroup, "apiVersion": cnpgVersion}
			event := map[string]any{
				"apiVersion": "audit.k8s.io/v1", "kind": "Event", "verb": "create", "level": "RequestResponse",
				"auditID": id, "stage": "RequestReceived", "stageTimestamp": now, "requestReceivedTimestamp": now, "objectRef": ref,
				"requestURI": cnpgNativeAuditNamespacePath(target.Namespace) + target.Resource + "?" + cnpgCreateQuery(uid(211+index)),
				"user":       map[string]any{"username": writer.Username, "uid": writer.UID},
			}
			if index == 0 && fault == "other writer" {
				event["user"] = map[string]any{"username": writer.Username, "uid": uid(22)}
			}
			if index == 0 && fault == "dry-run" {
				event["requestURI"] = cnpgNativeAuditNamespacePath(target.Namespace) + target.Resource + "?dryRun=All&" + cnpgCreateQuery(uid(211+index))
			}
			if (index != 0 || fault != "missing stage") && rows.Encode(event) != nil {
				t.Fatal("encoding audit fixture")
			}
			event["stage"], event["stageTimestamp"], event["responseStatus"] = "ResponseComplete", now.Add(time.Millisecond), map[string]any{"code": 201}
			if index == 0 && fault == "other uid" {
				item.UID = uid(32)
			}
			value := map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": kind, "spec": specification,
				"metadata": map[string]any{"name": item.Name, "namespace": target.Namespace, "resourceVersion": "121", "uid": item.UID, "generation": 1}}
			rawValue, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			digest, ok := bodyDigest(target, jsonObject(rawValue))
			if !ok {
				t.Fatal("invalid frozen body in fixture")
			}
			if index == 1 && fault == "other frozen body" {
				digest = materialTestPlan
			}
			plan.Operations = append(plan.Operations, dborderowner.EffectDescriptor{Operation: operations[index], PlanDigest: digest,
				TargetDigest: TargetDigest(target, operations[index]), Principal: writer.Username, PrincipalUID: writer.UID})
			event["requestObject"], event["responseObject"] = value, value
			if index != 0 || fault != "no consumption" {
				event["annotations"] = map[string]any{hook + "/" + AuditAnnotationKey: materialTestPlan,
					hook + "/" + AuditAnnotationKeyForRequest(uid(240+index)): materialTestPlan}
			}
			if index == 0 && fault == "new spec" {
				mark.SpecDigest = objectSpecDigest(map[string]any{"destination": "changed"})
			}
			if index == 0 && fault == "new generation" {
				mark.Generation++
			}
			if err := rows.Encode(event); err != nil {
				t.Fatal(err)
			}
			if index == 0 && fault == "duplicate" {
				if err := rows.Encode(event); err != nil {
					t.Fatal(err)
				}
			}
		}
		return raw.Bytes()
	}
	if raw := build(""); confirmMaterialCreateWriters(t.Context(), cut, raw, f.current, accepted, plan, writer, hook) != nil {
		t.Fatal("complete scoped native CREATE evidence was denied")
	}
	for _, fault := range []string{"other writer", "other uid", "missing stage", "dry-run", "no consumption", "new generation", "new spec", "other frozen body", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			if raw := build(fault); confirmMaterialCreateWriters(t.Context(), cut, raw, f.current, accepted, plan, writer, hook) == nil {
				t.Fatal("unproved native writer was accepted")
			}
		})
	}
}
