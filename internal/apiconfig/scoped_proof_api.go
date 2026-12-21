// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type scopedProofGrant struct {
	Project          string   `json:"projectId"`
	Environment      string   `json:"environmentId"`
	Component        string   `json:"componentId"`
	ServiceAccountID string   `json:"serviceAccountId"`
	ClientID         string   `json:"clientId"`
	RuleDigests      []string `json:"ruleDigests"`
}

func isScopedVaultProofCaller(caller string) bool {
	return caller == apiruntime.ScopedVaultProofCaller || caller == apiruntime.DeploymentVaultProofCaller
}

func scopedVaultProofCaller(leaf *x509.Certificate) string {
	if leaf != nil && len(leaf.URIs) == 1 && leaf.URIs[0] != nil {
		caller := leaf.URIs[0].String()
		if isScopedVaultProofCaller(caller) && ownerhttp.MatchesPeerURI(leaf, caller) {
			return caller
		}
	}
	return ""
}

func (g *scopedProofGrant) valid(scope workloadFactScope, e deliveryReader) bool {
	if g == nil || e.Target != scope.Target || !ids.IsValid(g.Project, "prj") || !jwsv1.ValidID(g.Component) ||
		!ids.IsValid(g.ServiceAccountID, "sva") || !ids.IsValid(g.ClientID, "soc") || len(g.RuleDigests) == 0 || len(g.RuleDigests) > 64 ||
		!workloadfence.AllowsInstallationAddress(scope.SystemAccount, store.Address{AccountID: e.Account, ProjectID: g.Project,
			ApplicationID: e.Application, EnvironmentID: g.Environment}) {
		return false
	}
	for i, digest := range g.RuleDigests {
		if pin, err := ownerFingerprint(digest); err != nil || pin == ([sha256.Size]byte{}) || (i > 0 && digest <= g.RuleDigests[i-1]) {
			return false
		}
	}
	return true
}

func scopedProofRulesDigest(rules []vaultgrant.ACLProfile) string {
	if len(rules) == 0 {
		rules = []vaultgrant.ACLProfile{}
	}
	// ACLProfile has a fixed JSON shape and ProofCheck rejects nonliteral paths.
	wire, _ := json.Marshal(rules)
	digest := sha256.Sum256(wire)
	return hex.EncodeToString(digest[:])
}

func (a *workloadObservationAPI) scopedProofIdentityTask(leaf *x509.Certificate, caller string, q vaultProofRequest) (deliveryObservationTask, bool) {
	var empty deliveryObservationTask
	app := q.Application
	if app == nil || !a.scope.valid() || q.SlotSHA256 == ([sha256.Size]byte{}) {
		return empty, false
	}
	grant := a.readers[deliveryReaderKey{Caller: caller, Target: a.scope.Target, Account: app.AccountID, Application: app.ApplicationID}]
	p := grant.Proof
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if p == nil || app.ProjectID != p.Project || q.Check.Key.SubjectID != "service_account:"+p.ServiceAccountID ||
		q.Check.ClientID != p.ClientID || hex.EncodeToString(pin[:]) != grant.SPKI ||
		q.SlotSHA256 != vaultProofSlotDigest(a.scope.Cluster, a.scope.Target, p.Environment, p.Component, grant.NamespaceUID, grant.ServiceAccountUID) {
		return empty, false
	}
	if _, allowed := slices.BinarySearch(p.RuleDigests, scopedProofRulesDigest(q.Check.Required)); !allowed {
		return empty, false
	}
	return deliveryObservationTask{Pin: pin, Request: deliveryObservationRequest{
		Caller: caller, Installation: a.scope.Installation, Cluster: a.scope.Cluster, Target: a.scope.Target,
		Account: app.AccountID, Application: app.ApplicationID, ExpiresAt: q.ExpiresAt,
		NamespaceUID: grant.NamespaceUID, ServiceAccountUID: grant.ServiceAccountUID,
	}}, true
}

func (a *workloadObservationAPI) confirmScopedProofIdentity(ctx context.Context, task deliveryObservationTask) bool {
	// Use a fresh nonce for each live check so neither observation can reuse
	// the result of the other, even though both check the same two lifetimes.
	nonce, err := uuid.NewRandom()
	if err != nil {
		return false
	}
	task.Request.Nonce = nonce.String()
	out, err := publishedInfrastructure(ctx, a.tasks, infrastructureRequest{Operation: controlDelivery, Delivery: &task}, nil)
	return err == nil && out.Delivery != nil && out.Delivery.valid(task.Request) && *out.Delivery.Matched
}
