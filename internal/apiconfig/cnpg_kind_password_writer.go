// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgKindPasswordOperatorPath = "/api/v1/namespaces/prt-cnpg/serviceaccounts/cnpg"
	cnpgKindPasswordPolicyPath   = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/" + dbordereffect.CNPGKindPasswordPolicy
	cnpgKindPasswordBindingPath  = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/" + dbordereffect.CNPGKindPasswordPolicy
	cnpgKindPasswordPolicyDigest = "edc66d8f2729fce5cee0543967d16623b25d40337a733d7547efce43c5cba632"
	cnpgKindPasswordProofTTL     = 10 * time.Second
)

type cnpgKindPasswordWriter struct {
	peer  *cnpgKindAuditPeer
	audit *dbordereffect.CNPGKindAuditWindow
}

// The material caller obtained the exact UID and RV with its named credential.
// It must re-read the same revision before using the returned horizon.
func (a *cnpgAuditCutAuthority) confirmRuntimePasswordWriter(ctx context.Context, source dbordereffect.CNPGMaterialSourceProof) (time.Time, error) {
	if a == nil || a.password == nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	g := a.password
	before, err := g.readProtection(ctx)
	if err != nil {
		return time.Time{}, err
	}
	observed, err := g.audit.ConfirmRuntimePasswordWrites(ctx, source, dbordereffect.WriterIdentity{
		Username: dbordereffect.CNPGKindPasswordOperator, UID: before.operator.uid,
	})
	if err != nil {
		return time.Time{}, err
	}
	after, err := g.readProtection(ctx)
	until := observed.Add(cnpgKindPasswordProofTTL)
	if err != nil || before != after || ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

type cnpgPasswordReadbackRevision struct{ uid, version string }

type cnpgPasswordReadback struct {
	operator, policy, binding cnpgPasswordReadbackRevision
}

type cnpgPasswordKubeRecord struct {
	APIVersion, Kind string
	Metadata         struct {
		cnpgKindObjectMeta
		Generation      int64
		Labels          map[string]string
		OwnerReferences []json.RawMessage
	}
	Spec   map[string]any
	Status struct {
		ObservedGeneration int64
		TypeChecking       *struct{ ExpressionWarnings []json.RawMessage }
	}
}

func (r cnpgPasswordKubeRecord) revision(name, namespace, group, kind, release, releaseNamespace string) (cnpgPasswordReadbackRevision, bool) {
	m := r.Metadata
	if r.APIVersion != group || r.Kind != kind || m.Name != name || m.Namespace != namespace || !jwsv1.ValidJTI(m.UID) ||
		m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" || m.Annotations["meta.helm.sh/release-name"] != release ||
		m.Annotations["meta.helm.sh/release-namespace"] != releaseNamespace {
		return cnpgPasswordReadbackRevision{}, false
	}
	return cnpgPasswordReadbackRevision{uid: m.UID, version: m.ResourceVersion}, true
}

func (g *cnpgKindPasswordWriter) readProtection(ctx context.Context) (cnpgPasswordReadback, error) {
	var snapshot cnpgPasswordReadback
	operator, err := g.peer.passwordRecord(ctx, cnpgKindPasswordOperatorPath)
	if err != nil {
		return snapshot, err
	}
	const group = "admissionregistration.k8s.io/v1"
	const name = dbordereffect.CNPGKindPasswordPolicy
	namespace := g.peer.epoch.Namespace
	operatorRevision, ok := operator.revision("cnpg", namespace.Namespace, "v1", "ServiceAccount", "cnpg", namespace.Namespace)
	if !ok || operatorRevision.uid == namespace.NamespaceUID {
		return snapshot, dborderowner.ErrDenied
	}
	policy, err := g.peer.passwordRecord(ctx, cnpgKindPasswordPolicyPath)
	if err != nil {
		return snapshot, err
	}
	policyRevision, ok := policy.revision(name, "", group, "ValidatingAdmissionPolicy", "iori", "prt-iori")
	if !ok || policy.Metadata.Generation <= 0 || policy.Status.ObservedGeneration != policy.Metadata.Generation ||
		policy.Status.TypeChecking == nil || len(policy.Status.TypeChecking.ExpressionWarnings) != 0 ||
		!cnpgPasswordPolicyMatches(policy.Spec, namespace.NamespaceUID, operatorRevision.uid) {
		return snapshot, dborderowner.ErrDenied
	}
	binding, err := g.peer.passwordRecord(ctx, cnpgKindPasswordBindingPath)
	if err != nil {
		return snapshot, err
	}
	bindingRevision, ok := binding.revision(name, "", group, "ValidatingAdmissionPolicyBinding", "iori", "prt-iori")
	actions, _ := binding.Spec["validationActions"].([]any)
	if !ok || len(binding.Spec) != 2 || binding.Spec["policyName"] != name || len(actions) != 2 ||
		!slices.Contains(actions, "Audit") || !slices.Contains(actions, "Deny") {
		return snapshot, dborderowner.ErrDenied
	}
	return cnpgPasswordReadback{operator: operatorRevision, policy: policyRevision, binding: bindingRevision}, nil
}

func (k *cnpgKindAuditPeer) passwordRecord(ctx context.Context, path string) (cnpgPasswordKubeRecord, error) {
	var record cnpgPasswordKubeRecord
	raw, err := k.get(ctx, path, false)
	if err != nil {
		return record, err
	}
	if json.Unmarshal(raw, &record) != nil {
		return cnpgPasswordKubeRecord{}, dborderowner.ErrDenied
	}
	return record, nil
}

func cnpgPasswordPolicyMatches(spec map[string]any, namespaceUID, operatorUID string) bool {
	body, err := json.Marshal(spec)
	if err != nil || strings.Contains(string(body), "__NAMESPACE_UID__") || strings.Contains(string(body), "__OPERATOR_UID__") {
		return false
	}
	normalized := strings.NewReplacer(namespaceUID, "__NAMESPACE_UID__", operatorUID, "__OPERATOR_UID__").Replace(string(body))
	return sha256.Sum256([]byte(normalized)) == cnpgAuditSHA256(cnpgKindPasswordPolicyDigest)
}
