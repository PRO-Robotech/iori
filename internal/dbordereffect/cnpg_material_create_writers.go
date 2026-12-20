// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ConfirmMaterialCreateWriters requires native positive CREATE evidence for
// each observed UID. Matching generation and spec excludes changes after the
// guarded creation. The caller independently checks the exact accepted,
// frozen order and the current native status and credentials.
func (w *CNPGKindAuditWindow) ConfirmMaterialCreateWriters(ctx context.Context, current CNPGMaterialCurrent,
	order dborderowner.AcceptedOrder, frozen dborderowner.FrozenEffectPlan, writer WriterIdentity, webhook string,
) error {
	digest, err := dborderowner.CanonicalEffectPlanDigest(frozen.Plan)
	key := dborderowner.EffectOrder{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID}
	if w == nil || !cnpgNativeAuditCoversNamespace(w.epoch.Namespace, current.Namespace) ||
		order.Key.Scope != current.Namespace.Scope || order.AcceptedAt.IsZero() || webhook != CNPGKindWriterFenceWebhook ||
		!validMaterialReader(writer) || writer == current.Reader || err != nil || frozen.Plan.Order != key ||
		frozen.FrozenAt.Before(order.AcceptedAt) || digest != frozen.Digest {
		return dborderowner.ErrDenied
	}
	cut, raw, err := w.snapshot(ctx, time.Time{})
	if err != nil {
		return err
	}
	defer clear(raw)
	return confirmMaterialCreateWriters(ctx, cut, raw, current, frozen.FrozenAt, frozen.Plan, writer, webhook)
}

func confirmMaterialCreateWriters(ctx context.Context, cut CNPGNativeAuditCut, raw []byte, current CNPGMaterialCurrent,
	frozenAt time.Time, plan dborderowner.EffectPlan, writer WriterIdentity, webhook string,
) error {
	type observed struct {
		kind string
		item CNPGMaterialObject
		op   dborderowner.EffectOperation
	}
	targets := map[string]observed{
		"clusters":      {"Cluster", current.Cluster.CNPGMaterialObject, dborderowner.CreateCluster},
		"databases":     {"Database", current.Database.CNPGMaterialObject, dborderowner.CreateDatabase},
		"databaseroles": {"DatabaseRole", current.RuntimeRole.CNPGMaterialObject, dborderowner.CreateRuntimeRole},
	}
	descriptors := make(map[dborderowner.EffectOperation]dborderowner.EffectDescriptor)
	for _, descriptor := range plan.Operations {
		descriptors[descriptor.Operation] = descriptor
	}
	path := cnpgNativeAuditNamespacePath(current.Namespace.Namespace)
	selector := cnpgNativeAuditSelector{namespace: current.Namespace.Namespace,
		coveredFrom: cut.CoveredFrom, coveredThrough: cut.CoveredThrough}
	pending := make(map[string][]byte)
	found := make(map[string]bool)
	for len(raw) != 0 && ctx.Err() == nil {
		line, rest, complete := bytes.Cut(raw, []byte{'\n'})
		if !complete {
			return dborderowner.ErrUnavailable
		}
		raw = rest
		header, ok := readCNPGNativeAuditHeader(line)
		if !ok {
			return dborderowner.ErrUnavailable
		}
		if header.verb != "create" || !strings.HasPrefix(header.uri, path) {
			continue
		}
		collection, _, _ := strings.Cut(strings.TrimPrefix(header.uri, path), "?")
		target, selected := targets[collection]
		if !selected {
			continue
		}
		if header.stage == "RequestReceived" {
			if pending[header.id] != nil {
				return dborderowner.ErrDenied
			}
			pending[header.id] = line
			continue
		}
		if header.stage != "ResponseComplete" {
			continue
		}
		before := pending[header.id]
		delete(pending, header.id)
		event := completeCNPGNativeAuditEvent(line, collection)
		if event == nil {
			return dborderowner.ErrUnavailable
		}
		ref, _ := event["objectRef"].(map[string]any)
		status, _ := event["responseStatus"].(map[string]any)
		if ref["name"] != target.item.Revision.Item.Name || status["code"] != json.Number("201") {
			continue
		}
		object, _ := event["responseObject"].(map[string]any)
		coords := CreateTarget{NamespaceTarget: current.Namespace, Kind: target.kind, Resource: collection, Name: target.item.Revision.Item.Name}
		uid, spec, ok := nativeCNPGObject(object, coords)
		if !ok || uid != target.item.Revision.Item.UID {
			continue
		}
		meta, _ := object["metadata"].(map[string]any)
		generation, _ := meta["generation"].(json.Number)
		value, err := generation.Int64()
		body, validBody := bodyDigest(coords, object)
		descriptor := descriptors[target.op]
		start, finish := selector.pairTimestamps(&cnpgNativeAuditExchange{received: before, completed: line, resource: collection})
		actor, _ := event["user"].(map[string]any)
		if found[collection] || err != nil || value != 1 || target.item.Generation != value || target.item.Deleting ||
			target.item.SpecDigest != objectSpecDigest(spec) || start.IsZero() || start.Before(frozenAt) ||
			start.Before(cut.CoveredFrom) || finish.After(cut.CoveredThrough) || !jwsv1.ValidJTI(header.id) ||
			event["impersonatedUser"] != nil || event["level"] != "RequestResponse" || !validBody ||
			descriptor.TargetDigest != TargetDigest(coords, target.op) || descriptor.PlanDigest != body ||
			descriptor.Principal != writer.Username || descriptor.PrincipalUID != writer.UID ||
			actor["username"] != writer.Username || actor["uid"] != writer.UID || !materialCreateConsumed(header, coords, webhook) {
			return dborderowner.ErrDenied
		}
		found[collection] = true
	}
	if len(found) != len(targets) || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func materialCreateConsumed(header cnpgNativeAuditHeader, target CreateTarget, webhook string) bool {
	uri, err := url.ParseRequestURI(header.uri)
	if err != nil {
		return false
	}
	nonce, ok := strings.CutPrefix(uri.Query().Get("fieldManager"), cnpgCreateFieldManagerPrefix)
	if !ok || !cnpgCreateAuditURI(header.uri, target, nonce) {
		return false
	}
	prefix := webhook + "/"
	consumed := header.annotations[prefix+AuditAnnotationKey]
	if !workloaddelivery.ValidMaterialDigest(consumed) {
		return false
	}
	found := false
	requestPrefix := prefix + AuditAnnotationKeyForRequest("")
	for key, value := range header.annotations {
		id, ok := strings.CutPrefix(key, requestPrefix)
		if ok {
			if found || !jwsv1.ValidJTI(id) || id == header.id || consumed != value {
				return false
			}
			found = true
		}
	}
	return found
}
