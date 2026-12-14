// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoBindingPlanConfig is the enrolled public plan configuration. It has
// no material key, provider credentials, transport or dispatch authority.
type OpenBaoBindingPlanConfig struct {
	Scope            dborderowner.Scope
	Vault            vaultkv.Endpoint
	VaultPathPrefix  string
	Identity         OpenBaoBrokerIdentity
	FingerprintKeyID string
}

// BindingPlanConfig gives the plan source exactly the writer's public enrollment.
func (c OpenBaoBrokerConfig) BindingPlanConfig() OpenBaoBindingPlanConfig {
	return OpenBaoBindingPlanConfig{Scope: c.Scope, Vault: c.Vault, VaultPathPrefix: c.VaultPathPrefix,
		Identity: c.Identity, FingerprintKeyID: c.FingerprintKeyID}
}

// OpenBaoBindingPlan derives the same literal CAS0 descriptor as the writer.
type OpenBaoBindingPlan struct {
	config          OpenBaoBindingPlanConfig
	expectedBinding func(dborderowner.Key) (dborderowner.Binding, error)
}

// NewOpenBaoBindingPlan takes the installed registry's exact binding resolver.
func NewOpenBaoBindingPlan(cfg OpenBaoBindingPlanConfig, expectedBinding func(dborderowner.Key) (dborderowner.Binding, error)) (*OpenBaoBindingPlan, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	mount, _, _ := strings.Cut(cfg.Vault.KVMount+"/data/", "/data/")
	mountFirst, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if err != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		mount != cfg.Vault.KVMount || mountFirst == "identity" || mountFirst == "cubbyhole" ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) || !validBindingCoordinate(cfg.Vault, probe) ||
		!validBindingScope(cfg.Scope) || !openBaoBrokerPrincipal.MatchString(cfg.Identity.Principal) || !jwsv1.ValidJTI(cfg.Identity.UID) ||
		!jwsv1.ValidID(cfg.FingerprintKeyID) || expectedBinding == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &OpenBaoBindingPlan{config: cfg, expectedBinding: expectedBinding}, nil
}

// Describe derives the exact initial binding from the accepted order and the
// enrolled provider coordinates before CNPG produces any credentials.
func (p *OpenBaoBindingPlan) Describe(order dborderowner.EffectOrder) (dborderowner.EffectDescriptor, error) {
	_, descriptor, err := p.prepare(order)
	return descriptor, err
}

func (p *OpenBaoBindingPlan) prepare(order dborderowner.EffectOrder) (OpenBaoBindingTarget, dborderowner.EffectDescriptor, error) {
	if order.Key.Scope != p.config.Scope || !dnsLabel.MatchString(order.Key.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, dborderowner.ErrDenied
	}
	binding, err := p.expectedBinding(order.Key)
	if err != nil {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, bindingPortError(err)
	}
	if !bindingSourceID.MatchString(binding.SourceID) || binding.LogicalVersion != "initial" ||
		binding.Reference.Path != p.config.VaultPathPrefix+"/"+binding.SourceID || !validBindingCoordinate(p.config.Vault, binding.Reference) {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, dborderowner.ErrDenied
	}
	target := OpenBaoBindingTarget{Vault: p.config.Vault, Binding: binding}
	a := order.Key.Scope.Address
	coordinates := []string{order.Key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID,
		order.Key.RequestID, order.AttemptID, order.DecisionID, target.Vault.Origin, target.Vault.Namespace, target.Vault.KVMount,
		binding.SourceID, binding.LogicalVersion, binding.Reference.Path, binding.Reference.Version, http.MethodPost}
	raw, _ := json.Marshal(coordinates)
	targetDigest := domainDigest("iori/database/openbao/initial-target/v1", raw)
	descriptor := dborderowner.EffectDescriptor{Operation: dborderowner.CreateBinding, TargetDigest: targetDigest,
		PlanDigest: domainDigest("iori/database/openbao/initial-template/v1", []byte(p.config.FingerprintKeyID+"\x00"+bindingTemplate)),
		Principal:  p.config.Identity.Principal, PrincipalUID: p.config.Identity.UID}
	return target, descriptor, nil
}
