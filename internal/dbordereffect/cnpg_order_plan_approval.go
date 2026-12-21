// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const cnpgApprovalDomain = "iori/database/cnpg/postgres-small-dry-run/v1\x00"

// CNPGOrderPlanApproval binds four trusted Kubernetes dryRun=All responses to
// the exact accepted order, draft bodies and installed admission profile. The
// signer checks authenticated audit and the actual response for each action.
// Values in all arrays follow the draft's EffectRegistry order. Qualification
// occurs through an independently authorized path with identical defaulting
// and CNPG validation. The live effect webhook requires the already-approved
// plan on both CREATE and dry run, so the loader never asks it to approve a
// new draft or weakens it to acquire defaults. Server metadata and empty status
// are removed from the submitted shape after checking the signed response.
type CNPGOrderPlanApproval struct {
	Order         dborderowner.EffectOrder
	ProfileDigest string
	DraftDigests  [cnpgResourceCount]string
	AuditIDs      [cnpgResourceCount]string
	Objects       [cnpgResourceCount]json.RawMessage
	TLSSecretUID  string                         `json:",omitempty"`
	Migration     CNPGMigrationNativeObservation `json:",omitzero"`
}

type cnpgOrderPlanBundle struct {
	Approval  CNPGOrderPlanApproval
	Signature []byte
}

// CNPGOrderPlanApprovalMessage is the exact domain-separated message signed
// by the independent qualification authority. The renderer holds only its
// enrolled public verification key.
func CNPGOrderPlanApprovalMessage(approval CNPGOrderPlanApproval) ([]byte, error) {
	canonical, err := canonicalCNPGOrderArtifact(approval)
	if err != nil {
		return nil, err
	}
	return append([]byte(cnpgApprovalDomain), canonical...), nil
}

// EncodeCNPGOrderPlanApproval prepares the canonical artifact that the
// installation publishes under Draft.ApprovalFile in the approved directory.
func EncodeCNPGOrderPlanApproval(approval CNPGOrderPlanApproval, signature []byte) ([]byte, error) {
	if len(signature) != ed25519.SignatureSize {
		return nil, dborderowner.ErrInvalid
	}
	return canonicalCNPGOrderArtifact(cnpgOrderPlanBundle{Approval: approval, Signature: signature})
}

func canonicalCNPGOrderArtifact(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxReviewSize {
		return nil, dborderowner.ErrInvalid
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || len(canonical) > maxReviewSize {
		return nil, dborderowner.ErrInvalid
	}
	return canonical, nil
}

// Load resolves an exact order to approved native bodies without a Kubernetes
// write, including a dry run. An absent artifact leaves the order unavailable.
func (r *CNPGOrderPlanRenderer) Load(ctx context.Context, order dborderowner.EffectOrder) (CNPGOrderPlan, error) {
	if ctx.Err() != nil {
		return CNPGOrderPlan{}, dborderowner.ErrUnavailable
	}
	draft, err := r.Draft(order)
	if err != nil {
		return CNPGOrderPlan{}, err
	}
	bundle, err := r.readBundle(ctx, draft.ApprovalFile)
	if err != nil {
		return CNPGOrderPlan{}, err
	}
	return r.verifyBundle(ctx, draft, bundle)
}

// CNPGTargetPlan contains an order recovered from an independently signed
// archive and its exact target descriptor. A live caller must still match
// the complete approved plan against the owner's WAL-confirmed frozen plan.
type CNPGTargetPlan struct {
	Order      dborderowner.EffectOrder
	Plan       CNPGOrderPlan
	Descriptor dborderowner.EffectDescriptor
}

// LoadTarget resolves one literal CNPG target using its deterministic approval
// filename. It uses a single bounded read and trusts the decoded order only
// after checking the signature, derived filename, profile and target.
func (r *CNPGOrderPlanRenderer) LoadTarget(ctx context.Context, target CreateTarget) (CNPGTargetPlan, error) {
	if r == nil || target.NamespaceTarget != r.profile.Namespace {
		return CNPGTargetPlan{}, dborderowner.ErrDenied
	}
	file, ok := cnpgTargetApprovalFile(target)
	if !ok {
		return CNPGTargetPlan{}, dborderowner.ErrDenied
	}
	bundle, err := r.readBundle(ctx, file)
	if err != nil {
		return CNPGTargetPlan{}, err
	}
	draft, err := r.Draft(bundle.Approval.Order)
	if err != nil || draft.ApprovalFile != file {
		return CNPGTargetPlan{}, dborderowner.ErrDenied
	}
	plan, err := r.verifyBundle(ctx, draft, bundle)
	if err != nil {
		return CNPGTargetPlan{}, err
	}
	for i, object := range plan.Objects {
		if object.Target == target {
			return CNPGTargetPlan{Order: draft.Order, Plan: plan, Descriptor: plan.Descriptors[i]}, nil
		}
	}
	return CNPGTargetPlan{}, dborderowner.ErrDenied
}

func cnpgTargetApprovalFile(target CreateTarget) (string, bool) {
	if target.Resource == "" || target.Resource != cnpgResource(target.Kind) {
		return "", false
	}
	cluster := target.Name
	var ok bool
	switch target.Kind {
	case "Cluster":
		ok = true
	case "Database":
		cluster, ok = strings.CutSuffix(target.Name, cnpgDatabaseSuffix)
	case "DatabaseRole":
		cluster, ok = strings.CutSuffix(target.Name, cnpgRuntimeSuffix)
		if !ok {
			cluster, ok = strings.CutSuffix(target.Name, cnpgMigrationSuffix)
		}
	}
	if !ok || !cnpgOrderClusterName.MatchString(cluster) {
		return "", false
	}
	return cluster + ".json", true
}

func (r *CNPGOrderPlanRenderer) readBundle(ctx context.Context, file string) (cnpgOrderPlanBundle, error) {
	if ctx.Err() != nil {
		return cnpgOrderPlanBundle{}, dborderowner.ErrUnavailable
	}
	raw, err := r.readPlanFile(file, maxReviewSize, false)
	if err != nil || ctx.Err() != nil {
		return cnpgOrderPlanBundle{}, dborderowner.ErrUnavailable
	}
	var bundle cnpgOrderPlanBundle
	if !jwsv1.DecodeCanonical(raw, &bundle) || len(bundle.Signature) != ed25519.SignatureSize {
		return cnpgOrderPlanBundle{}, dborderowner.ErrDenied
	}
	return bundle, nil
}

func (r *CNPGOrderPlanRenderer) readPlanFile(name string, limit int, private bool) ([]byte, error) {
	if r.openJournal == nil {
		return trustedfile.Read(filepath.Join(r.directory, name), limit, private)
	}
	directory, err := trustedfile.OpenPrivateDirectory(r.directory, r.openJournal)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer directory.Close()
	return trustedfile.ReadPrivateAt(directory, name, limit)
}

func (r *CNPGOrderPlanRenderer) verifyBundle(ctx context.Context, draft CNPGOrderPlanDraft, bundle cnpgOrderPlanBundle) (CNPGOrderPlan, error) {
	var empty CNPGOrderPlan
	approval := bundle.Approval
	if approval.Order != draft.Order {
		return empty, dborderowner.ErrDenied
	}
	message, err := CNPGOrderPlanApprovalMessage(approval)
	if err != nil || !ed25519.Verify(r.approvalKey, message, bundle.Signature) {
		return empty, dborderowner.ErrDenied
	}
	if draft.ServerTrust != (CNPGAccountServerTrust{}) && !draft.ServerTrust.validTLSSecretUID(approval.TLSSecretUID, r.profile.Namespace) {
		return empty, dborderowner.ErrDenied
	}
	// Only the authenticated archive selects the historical draft. Its public
	// certificate lifetimes reconstruct the frozen objects after leaf rotation.
	draft, err = r.draftForEvidence(draft.Order, approval.TLSSecretUID, approval.ProfileDigest, approval.Migration, time.Time{})
	if err != nil {
		return empty, dborderowner.ErrDenied
	}
	if approval.DraftDigests != draft.DraftDigests {
		return empty, dborderowner.ErrDenied
	}
	plan := CNPGOrderPlan{ProfileDigest: draft.ProfileDigest, Objects: draft.Objects, MaterialTarget: draft.MaterialTarget,
		ServerTrust: draft.ServerTrust, Migration: draft.Migration}
	seenAudits := make(map[string]bool, cnpgResourceCount)
	for i, object := range plan.Objects {
		id := approval.AuditIDs[i]
		if !jwsv1.ValidJTI(id) || seenAudits[id] {
			return empty, dborderowner.ErrDenied
		}
		seenAudits[id] = true
		body, digest, err := approvedCNPGOrderBody(object, approval.Objects[i])
		if err != nil {
			return empty, err
		}
		plan.Objects[i].Object = body
		plan.Descriptors[i] = dborderowner.EffectDescriptor{Operation: object.Operation, TargetDigest: TargetDigest(object.Target, object.Operation),
			PlanDigest: digest, Principal: r.profile.Writer.Username, PrincipalUID: r.profile.Writer.UID}
	}
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return plan, nil
}

// ResolveObjects implements the CNPG reconciler's existing object-plan port.
func (r *CNPGOrderPlanRenderer) ResolveObjects(ctx context.Context, order dborderowner.EffectOrder) ([]CNPGCreateObject, error) {
	plan, err := r.Load(ctx, order)
	return plan.Objects, err
}

func approvedCNPGOrderBody(draft CNPGCreateObject, raw []byte) ([]byte, string, error) {
	object := jsonObject(raw)
	metadata, _ := object["metadata"].(map[string]any)
	expectedObject := jsonObject(draft.Object)
	expectedMeta, _ := expectedObject["metadata"].(map[string]any)
	expectedSpec, _ := expectedObject["spec"].(map[string]any)
	actualSpec, _ := object["spec"].(map[string]any)
	allowedMetadata := []string{"name", "namespace", "uid", "resourceVersion", "managedFields", "creationTimestamp", "generation"}
	if annotations, exists := expectedMeta["annotations"]; exists {
		if !reflect.DeepEqual(annotations, metadata["annotations"]) {
			return nil, "", dborderowner.ErrDenied
		}
		allowedMetadata = append(allowedMetadata, "annotations")
	}
	if !fields(metadata, allowedMetadata...) ||
		!approvedCNPGOrderSpec(draft.Operation, expectedSpec, actualSpec) {
		return nil, "", dborderowner.ErrDenied
	}
	// bodyDigest verifies the literal native identity, accepts only empty status,
	// and removes exactly the bookkeeping fields rejected by the writer.
	expected, ok := bodyDigest(draft.Target, object)
	if !ok {
		return nil, "", dborderowner.ErrDenied
	}
	body, err := json.Marshal(object)
	if err != nil {
		return nil, "", dborderowner.ErrDenied
	}
	submission, ok := cnpgCreateSubmissionDigest(draft.Target, body)
	if !ok || submission != expected {
		return nil, "", dborderowner.ErrDenied
	}
	return body, submission, nil
}

func approvedCNPGOrderSpec(op dborderowner.EffectOperation, expected, actual map[string]any) bool {
	switch op {
	case dborderowner.CreateDatabase:
		return reflect.DeepEqual(expected, actual)
	case dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole:
		return approvedCNPGRoleSpec(expected, actual)
	case dborderowner.CreateCluster:
		return approvedCNPGClusterSpec(expected, actual)
	default:
		return false
	}
}

func approvedCNPGRoleSpec(expected, actual map[string]any) bool {
	normalized := maps.Clone(actual)
	if normalized == nil {
		return false
	}
	if wanted, restricted := expected["inherit"]; restricted {
		if normalized["inherit"] != wanted {
			return false
		}
	} else if inherited, exists := normalized["inherit"]; exists {
		if inherited != true {
			return false
		}
		delete(normalized, "inherit")
	}
	if limit, exists := normalized["connectionLimit"]; exists {
		if limit != json.Number("-1") {
			return false
		}
		delete(normalized, "connectionLimit")
	}
	// A typed CNPG round trip may omit a false Boolean. Omission preserves
	// these PostgreSQL role restrictions. Other fields must match exactly.
	for _, key := range []string{"login", "superuser", "createdb", "createrole", "replication", "bypassrls"} {
		if _, exists := normalized[key]; !exists {
			normalized[key] = false
		}
	}
	return reflect.DeepEqual(expected, normalized)
}

func approvedCNPGMonitoring(expected, actual map[string]any) bool {
	draft, ok := expected["monitoring"].(map[string]any)
	if !ok {
		return false
	}
	if draft["disableDefaultQueries"] == true {
		// Preserve the signed projection of plans approved before export.
		monitoring, _ := actual["monitoring"].(map[string]any)
		if !fields(monitoring, "disableDefaultQueries", "enablePodMonitor", "tls") || monitoring["disableDefaultQueries"] != true ||
			(monitoring["enablePodMonitor"] != nil && monitoring["enablePodMonitor"] != false) {
			return false
		}
		if raw, exists := monitoring["tls"]; exists {
			tls, ok := raw.(map[string]any)
			return ok && fields(tls, "enabled") && (tls["enabled"] == nil || tls["enabled"] == false)
		}
		return true
	}
	// CNPG 1.31 injects this query set into the admitted Cluster. Authorize
	// only its exact projection, including the HTTPS exporter. A second
	// ConfigMap or a Secret could otherwise supply arbitrary monitoring SQL.
	if _, enrolled := expected["certificates"]; !enrolled || draft["disableDefaultQueries"] != false {
		return false
	}
	return reflect.DeepEqual(actual["monitoring"], map[string]any{
		"disableDefaultQueries": false, "enablePodMonitor": false,
		"tls":                    map[string]any{"enabled": true},
		"customQueriesConfigMap": []any{map[string]any{"name": "cnpg-default-monitoring", "key": "queries"}},
	})
}

func approvedCNPGClusterSpec(expected, actual map[string]any) bool {
	// The pinned cluster defaulter always supplies these subobjects. In
	// particular, a signed copy of the raw draft has no parameter projection.
	postgres, _ := actual["postgresql"].(map[string]any)
	parameters, _ := postgres["parameters"].(map[string]any)
	probes, _ := actual["probes"].(map[string]any)
	slots, _ := actual["replicationSlots"].(map[string]any)
	allowedPostgres := []string{"parameters"}
	expectedPostgres, _ := expected["postgresql"].(map[string]any)
	if hba, restricted := expectedPostgres["pg_hba"]; restricted {
		allowedPostgres = append(allowedPostgres, "pg_hba")
		_, alternateHBA := parameters["hba_file"]
		encryption, explicitEncryption := parameters["password_encryption"]
		if !reflect.DeepEqual(hba, postgres["pg_hba"]) || alternateHBA ||
			(explicitEncryption && encryption != "scram-sha-256") {
			return false
		}
	}
	if ident, restricted := expectedPostgres["pg_ident"]; restricted {
		allowedPostgres = append(allowedPostgres, "pg_ident")
		_, alternateIdent := parameters["ident_file"]
		preparedTransactions, explicitPrepared := parameters["max_prepared_transactions"]
		if !reflect.DeepEqual(ident, postgres["pg_ident"]) || alternateIdent || (explicitPrepared && preparedTransactions != "0") {
			return false
		}
	}
	if !fields(postgres, allowedPostgres...) || len(parameters) == 0 || len(probes) == 0 || len(slots) == 0 {
		return false
	}
	for _, value := range parameters {
		if _, ok := value.(string); !ok {
			return false
		}
	}
	if ssl, exists := parameters["ssl"]; exists && ssl != "on" {
		return false
	}
	if preload, exists := parameters["shared_preload_libraries"]; exists && preload != "" {
		return false
	}
	for _, key := range []string{"primary_conninfo", "ssl_passphrase_command", "archive_cleanup_command", "recovery_end_command"} {
		if _, exists := parameters[key]; exists {
			return false
		}
	}
	if !approvedCNPGMonitoring(expected, actual) {
		return false
	}
	for key, want := range expected {
		if key != "monitoring" && key != "postgresql" && !reflect.DeepEqual(want, actual[key]) {
			return false
		}
	}
	// Only the native defaulting roots supported by this profile are allowed.
	// The signer also authenticates the exact default values as installed.
	allowed := []string{"imageName", "instances", "enableSuperuserAccess", "bootstrap", "storage", "monitoring", "resources",
		"affinity", "enablePDB", "failoverDelay", "immediateShutdownTimeout", "logLevel", "maxSyncReplicas", "minSyncReplicas",
		"postgresGID", "postgresUID", "postgresql", "primaryUpdateMethod", "primaryUpdateStrategy", "probes", "replicationSlots",
		"smartShutdownTimeout", "startDelay", "stopDelay", "switchoverDelay"}
	if _, enrolled := expected["certificates"]; enrolled {
		allowed = append(allowed, "certificates")
	}
	return fields(actual, allowed...)
}
