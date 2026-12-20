// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	CNPGKindPasswordPolicy    = "iori-cnpg-runtime-password"
	CNPGKindPasswordOperator  = "system:serviceaccount:prt-cnpg:cnpg"
	cnpgPasswordWriteIdentity = CNPGKindPasswordPolicy + "/authorized-write-v1"
)

func cnpgSecretMetadataReceipt(header cnpgNativeAuditHeader, event map[string]any, namespace string) (cnpgNativeAuditCoverageEvent, bool) {
	var none cnpgNativeAuditCoverageEvent
	uri, err := url.ParseRequestURI(header.uri)
	ref, _ := event["objectRef"].(map[string]any)
	name, _ := ref["name"].(string)
	_, truncated := header.annotations["audit.k8s.io/truncated"]
	if err != nil || uri.Host != "" || uri.IsAbs() || uri.EscapedPath() != uri.Path || truncated || !jwsv1.ValidJTI(header.id) ||
		ref["namespace"] != namespace || ref["resource"] != "secrets" || ref["apiVersion"] != "v1" ||
		!emptyString(ref["apiGroup"]) || !emptyString(ref["subresource"]) {
		return none, false
	}
	opening := header.stage == "RequestReceived"
	if (!opening && header.stage != "ResponseComplete") || (opening && event["responseStatus"] != nil) {
		return none, false
	}
	collection := "/api/v1/namespaces/" + namespace + "/secrets"
	switch header.verb {
	case "create":
		if uri.Path != collection {
			return none, false
		}
	case "patch", "update":
		if !objectName(name) || uri.Path != collection+"/"+name {
			return none, false
		}
	default:
		return none, false
	}
	return cnpgNativeAuditCoverageEvent{id: header.id, resource: "secrets", opening: opening}, true
}

// ConfirmRuntimePasswordWrites confirms the authenticated mutations of a
// generated Secret from its CREATE through a cut after the material read.
// The API's Metadata events have no resulting resourceVersion. The material
// reader must bracket this call with the same fresh namespace, UID and RV.
func (w *CNPGKindAuditWindow) ConfirmRuntimePasswordWrites(ctx context.Context, source CNPGMaterialSourceProof, writer WriterIdentity) (time.Time, error) {
	if w == nil || !cnpgNativeAuditCoversNamespace(w.epoch.Namespace, source.Namespace) ||
		!runtimePasswordSourceValid(source) || writer.Username != CNPGKindPasswordOperator || !jwsv1.ValidJTI(writer.UID) {
		return time.Time{}, dborderowner.ErrDenied
	}
	cut, raw, err := w.snapshot(ctx, source.ObservedAt)
	if err != nil {
		return time.Time{}, err
	}
	defer clear(raw)
	if source.ObservedAt.Before(cut.CoveredFrom) || !verifyCNPGPasswordAudit(ctx, raw, source, writer) {
		return time.Time{}, dborderowner.ErrDenied
	}
	return cut.ObservedAt, nil
}

func runtimePasswordSourceValid(source CNPGMaterialSourceProof) bool {
	cluster, err := cnpgOrderPlanClusterName(source.Namespace, source.Order)
	role, password := source.RuntimeRole, source.PasswordSecret
	return err == nil && cluster == source.Cluster.Item.Name && cluster == source.Target.ClusterName &&
		role.Item.Name == cluster+cnpgRuntimeSuffix && role.Item.Name == source.Target.RuntimeRoleName &&
		password.Item.Name == role.Item.Name+"-password" && materialAuditVersion(password.ResourceVersion) != 0 &&
		distinctMaterialUIDs(source.Namespace.NamespaceUID, role.Item.UID, password.Item.UID) &&
		!source.ObservedAt.IsZero() && !source.ObservedAt.After(time.Now()) && time.Since(source.ObservedAt) < cnpgWriterGuardMaxExchange
}

// The pinned single Kind API stores Secrets in etcd. A committed update has
// a greater revision than the revision sent as its optimistic precondition.
func materialAuditVersion(version string) uint64 {
	n, err := strconv.ParseUint(version, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != version {
		return 0
	}
	return n
}

type cnpgPasswordAuditWrite struct {
	started, finished time.Time
	verb              string
	code              int64
	prior             string
	authorized        bool
}

func verifyCNPGPasswordAudit(ctx context.Context, raw []byte, source CNPGMaterialSourceProof, writer WriterIdentity) bool {
	prefix := strings.Join([]string{source.Namespace.NamespaceUID, source.RuntimeRole.Item.UID, source.PasswordSecret.Item.UID, ""}, "/")
	var creation cnpgPasswordAuditWrite
	var writes []cnpgPasswordAuditWrite
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		if ctx.Err() != nil {
			return false
		}
		if len(line) == 0 {
			continue
		}
		header, valid := readCNPGNativeAuditHeader(line)
		if !valid {
			return false
		}
		if header.level != "Metadata" || header.stage != "ResponseComplete" {
			continue
		}
		write, relevant, valid := cnpgPasswordWrite(header, jsonObject(line), source.PasswordSecret.Item.Name, writer, prefix)
		if !valid {
			return false
		}
		if !relevant {
			continue
		}
		if write.verb == "create" && write.code == 201 && write.authorized && write.prior == "created" {
			if !creation.started.IsZero() || write.started.After(source.ObservedAt) {
				return false
			}
			creation = write
			continue
		}
		writes = append(writes, write)
	}
	if creation.started.IsZero() {
		return false
	}
	revision := materialAuditVersion(source.PasswordSecret.ResourceVersion)
	for _, write := range writes {
		if write.finished.Before(creation.started) {
			continue
		}
		prior := materialAuditVersion(write.prior)
		if !write.authorized || (write.verb != "patch" && write.verb != "update") || write.code != 200 ||
			prior == 0 || prior >= revision {
			return false
		}
	}
	return ctx.Err() == nil
}

func cnpgPasswordWrite(header cnpgNativeAuditHeader, event map[string]any, name string, writer WriterIdentity, prefix string) (cnpgPasswordAuditWrite, bool, bool) {
	var none cnpgPasswordAuditWrite
	ref, _ := event["objectRef"].(map[string]any)
	if ref["name"] != name {
		return none, false, true
	}
	status, _ := event["responseStatus"].(map[string]any)
	number, _ := status["code"].(json.Number)
	code, err := number.Int64()
	if err != nil || code < 200 || code > 599 || header.bodies {
		return none, false, false
	}
	if code >= 400 && code < 500 {
		return none, false, true
	}
	uri, err := url.ParseRequestURI(header.uri)
	if err != nil {
		return none, false, false
	}
	options, err := url.ParseQuery(uri.RawQuery)
	if err != nil {
		return none, false, false
	}
	if dryRun := options["dryRun"]; len(dryRun) != 0 {
		return none, false, len(dryRun) == 1 && dryRun[0] == "All"
	}
	actor, _ := event["user"].(map[string]any)
	prior, annotated := strings.CutPrefix(header.annotations[cnpgPasswordWriteIdentity], prefix)
	authorized := annotated && actor["username"] == writer.Username && actor["uid"] == writer.UID &&
		event["impersonatedUser"] == nil && cnpgPasswordHasNoWebhookMutation(header.annotations)
	return cnpgPasswordAuditWrite{verb: header.verb, code: code, prior: prior, authorized: authorized,
		started: auditTime(event["requestReceivedTimestamp"]), finished: auditTime(event["stageTimestamp"])}, true, true
}

func cnpgPasswordHasNoWebhookMutation(annotations map[string]string) bool {
	for key, value := range annotations {
		if strings.HasPrefix(key, "patch.webhook.admission.k8s.io/") {
			return false
		}
		if strings.HasPrefix(key, "mutation.webhook.admission.k8s.io/") {
			var mutation struct{ Mutated *bool }
			if json.Unmarshal([]byte(value), &mutation) != nil || mutation.Mutated == nil || *mutation.Mutated {
				return false
			}
		}
	}
	return true
}
