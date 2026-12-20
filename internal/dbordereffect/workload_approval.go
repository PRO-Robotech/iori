// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const databaseWorkloadApprovalWindow = 3 * time.Second

// DatabaseWorkloadTargetReader reads the current controller target.
type DatabaseWorkloadTargetReader interface {
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
}

// DatabaseWorkloadLaunchReader observes a workload under the active fence.
type DatabaseWorkloadLaunchReader interface {
	ObserveActiveLaunch(context.Context, workloadfence.Key, string, string,
		func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error) error
}

// DatabaseWorkloadMaterialReader reads the immutable delivery ConfigMap between
// live Namespace and ServiceAccount UID checks.
type DatabaseWorkloadMaterialReader interface {
	ReadDeliveryMaterial(context.Context, kubeobserve.ProfileIdentityQuery, string) (kubeobserve.DeliveryMaterial, error)
}

// DatabaseWorkloadGrant is derived by the owner from native workload evidence.
// Slots includes every database binding and its exact planned physical version.
type DatabaseWorkloadGrant struct {
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	Vault                      vaultkv.Endpoint
	Slots                      []dborderowner.ApprovedDatabaseSlot
}

// AuthorizeDatabaseWorkloadGrant checks current provider permissions for the
// exact enrolled workload and every slot. It returns a bounded validity time
// for the decision. An error means that the decision could not be established.
type AuthorizeDatabaseWorkloadGrant func(context.Context, DatabaseWorkloadGrant) (allowed bool, expiresAt time.Time, err error)

// DatabaseWorkloadApprovalConfig enrolls one Deployment slot and the separate
// native readers used to reauthorize its approved database bindings. Launch
// uses the stock VerifiedLaunchAuthority with separate GetTarget, Plan and
// Kubernetes-material Profile readers. The Profile verifier must stay independent
// of any Projection endpoint that calls this owner.
type DatabaseWorkloadApprovalConfig struct {
	Key                               workloadfence.Key
	ComponentID, ClusterID            string
	NamespaceUID, ServiceAccountUID   string
	ServiceAccountID, ClientID        string
	ProfileID, ProfileDigest          string
	VaultAudience, FederationAudience string
	DatabaseVault                     vaultkv.Endpoint
	Targets                           DatabaseWorkloadTargetReader
	Launch                            DatabaseWorkloadLaunchReader
	Material                          DatabaseWorkloadMaterialReader
	Authorize                         AuthorizeDatabaseWorkloadGrant
	PreparationIdentity               DatabaseWorkloadIdentityReader
	AuthorizePreparation              AuthorizeDatabaseWorkloadPreparation
	registered                        bool
	environmentScoped                 bool
}

// NewDatabaseWorkloadApprover binds the database registry's approval callback
// to current Deployment evidence and provider authorization. Material uses the
// native Kubernetes identity reader. The callback reads the sealed material
// to verify the Kaname IDs omitted from stock Plan/Profile read-back.
func NewDatabaseWorkloadApprover(cfg DatabaseWorkloadApprovalConfig) (dborderowner.ApproveDatabaseWorkload, error) {
	sealed := cfg.Launch != nil || cfg.Material != nil || cfg.Authorize != nil
	preparation := cfg.PreparationIdentity != nil || cfg.AuthorizePreparation != nil
	if cfg.Targets == nil || (!sealed && !preparation) ||
		(sealed && (cfg.Launch == nil || cfg.Material == nil || cfg.Authorize == nil)) ||
		(preparation && (cfg.PreparationIdentity == nil || cfg.AuthorizePreparation == nil)) ||
		!cfg.validProfile() || !jwsv1.ValidID(cfg.ServiceAccountID) || !jwsv1.ValidID(cfg.ClientID) ||
		!jwsv1.ValidJTI(cfg.NamespaceUID) || !jwsv1.ValidJTI(cfg.ServiceAccountUID) {
		return nil, dborderowner.ErrInvalid
	}
	return cfg.approve, nil
}

// In an installed per-Environment store the delivery scope retains the
// application's primary namespace. Only the trusted provider sees its child.
func (cfg DatabaseWorkloadApprovalConfig) workloadNamespace() string {
	if cfg.environmentScoped {
		return ""
	}
	return cfg.DatabaseVault.Namespace
}

func (cfg DatabaseWorkloadApprovalConfig) validProfile() bool {
	address := cfg.Key.Address
	if cfg.environmentScoped && cfg.DatabaseVault.Namespace != databaseidentity.OpenBaoNamespace(cfg.Key.InstallationID,
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID) {
		return false
	}
	vaultOrigin, err := ioriclient.NormalizeOrigin(cfg.DatabaseVault.Origin)
	return jwsv1.ValidID(cfg.Key.OwnerID) && jwsv1.ValidID(cfg.Key.TargetID) && cfg.DatabaseVault.AuthMode == vaultkv.AuthProtectedOAuth &&
		err == nil && vaultOrigin == cfg.DatabaseVault.Origin && cfg.DatabaseVault.Validate() == nil &&
		jwsv1.ValidID(cfg.Key.InstallationID) && jwsv1.ValidID(address.AccountID) &&
		jwsv1.ValidID(address.ProjectID) && jwsv1.ValidApplicationID(address.ApplicationID) &&
		jwsv1.ValidEnvironmentID(address.EnvironmentID) && jwsv1.ValidID(cfg.ProfileID) &&
		workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) && workloaddelivery.ValidSubjectTokenAudience(cfg.FederationAudience) &&
		workloaddelivery.ValidSubjectTokenAudience(cfg.VaultAudience) && cfg.VaultAudience != cfg.FederationAudience &&
		cfg.ComponentID != "" && cfg.ClusterID != ""
}

type databaseWorkloadTarget struct {
	scope            statusevidence.Scope
	targets          []store.FenceTarget
	specDigest       string
	enrollmentExpiry time.Time
	database         []referencemeta.DatabaseWorkloadSelector
}

func (cfg DatabaseWorkloadApprovalConfig) approve(ctx context.Context, request referencemeta.DatabaseWorkloadCheck) (dborderowner.DatabaseWorkloadApproval, error) {
	var result dborderowner.DatabaseWorkloadApproval
	if ctx == nil || ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	started := time.Now().UTC()
	ctx, cancel := context.WithDeadline(ctx, started.Add(databaseWorkloadApprovalWindow))
	defer cancel()
	deadline, _ := ctx.Deadline()
	query := request.Query
	result = dborderowner.DatabaseWorkloadApproval{
		Scope: query.Scope, ServiceAccountID: query.ServiceAccountID, ClientID: query.ClientID,
		PrepareSpecDigest: query.PrepareSpecDigest, MeasuredAt: started, ExpiresAt: deadline.UTC(),
	}
	if query.Preparing() {
		return cfg.approvePreparation(ctx, request, result)
	}
	if request.Peer.Role != referencemeta.DatabaseProvisionerRole && request.Peer.Role != referencemeta.DatabaseVerifierRole {
		return result, nil
	}
	if !query.Scope.Valid() || !cfg.selectsWorkload(query) {
		return result, nil
	}
	if cfg.Launch == nil {
		return result, dborderowner.ErrUnavailable
	}
	var before *databaseWorkloadTarget
	var plan *effectreadback.WorkloadPlan
	err := cfg.Launch.ObserveActiveLaunch(ctx, cfg.Key, cfg.ComponentID, cfg.ProfileID,
		func(_ context.Context, target *ioriv1.ControllerTarget, candidate *effectreadback.WorkloadPlan) error {
			var err error
			before, err = cfg.workloadTarget(target)
			plan = candidate
			return err
		})
	if err != nil || ctx.Err() != nil {
		return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
	}
	if before == nil || plan == nil || query.Scope.AssignmentGeneration != strconv.FormatInt(before.scope.AssignmentGeneration, 10) ||
		query.Scope.Revision != strconv.FormatInt(before.scope.SpecRevision, 10) {
		return result, nil
	}
	if cfg.registered && before.enrollmentExpiry.Before(result.ExpiresAt) {
		result.ExpiresAt = before.enrollmentExpiry
	}
	scope, err := cfg.deliveryScope(plan, before.scope)
	if err != nil || scope != query.Scope {
		return result, err
	}
	bindings, err := approvedDatabaseBindings(plan, cfg.DatabaseVault, cfg.environmentScoped)
	if err != nil {
		return result, err
	}
	selectors := databaseSlotSelectors(bindings.slots)
	if !sameDatabaseSelectors(selectors, query.Selectors) ||
		(cfg.registered && !sameDatabaseSelectors(selectors, before.database)) {
		return result, nil
	}
	if cfg.registered {
		if allowed, err := cfg.authorizePlan(ctx, &result, scope, bindings.slots); err != nil || !allowed {
			return result, err
		}
	}
	matches, err := cfg.checkMaterial(ctx, plan, scope, bindings.files)
	if err != nil || !matches {
		return result, err
	}

	if allowed, err := cfg.authorizePlan(ctx, &result, scope, bindings.slots); err != nil || !allowed {
		return result, err
	}
	current, err := cfg.Targets.GetTarget(ctx, cfg.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
	}
	after, err := cfg.workloadTarget(current)
	if err != nil || after == nil || after.scope != before.scope || after.specDigest != before.specDigest || after.enrollmentExpiry != before.enrollmentExpiry ||
		!slices.Equal(before.targets, after.targets) || (cfg.registered && !sameDatabaseSelectors(selectors, after.database)) ||
		!time.Now().Before(result.ExpiresAt) {
		return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
	}
	result.Scope, result.ServiceAccountID, result.ClientID = scope, cfg.ServiceAccountID, cfg.ClientID
	result.Vault, result.Slots = cfg.DatabaseVault, bindings.slots
	return result, nil
}

func (cfg DatabaseWorkloadApprovalConfig) authorizePlan(ctx context.Context, result *dborderowner.DatabaseWorkloadApproval,
	scope workloaddelivery.Scope, slots []dborderowner.ApprovedDatabaseSlot,
) (bool, error) {
	allowed, expiresAt, err := cfg.Authorize(ctx, DatabaseWorkloadGrant{
		Scope: scope, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID, Vault: cfg.DatabaseVault,
		Slots: slices.Clone(slots),
	})
	return checkGrantExpiry(ctx, result, allowed, expiresAt, err)
}

func checkGrantExpiry(ctx context.Context, result *dborderowner.DatabaseWorkloadApproval, allowed bool, expiresAt time.Time, err error) (bool, error) {
	if err != nil || ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return false, dborderowner.ErrUnavailable
	}
	if expiresAt.Before(result.ExpiresAt) {
		result.ExpiresAt = expiresAt.UTC()
	}
	if !time.Now().Before(result.ExpiresAt) {
		return false, dborderowner.ErrUnavailable
	}
	return allowed, nil
}

func (cfg DatabaseWorkloadApprovalConfig) selectsWorkload(query referencemeta.DatabaseWorkloadQuery) bool {
	scope, address := query.Scope, cfg.Key.Address
	return len(query.Selectors) > 0 && scope.InstallationID == cfg.Key.InstallationID &&
		scope.AccountID == address.AccountID && scope.ProjectID == address.ProjectID &&
		scope.ApplicationID == address.ApplicationID && scope.EnvironmentID == address.EnvironmentID &&
		scope.ClusterID == cfg.ClusterID && scope.ComponentID == cfg.ComponentID && scope.VaultNamespace == cfg.workloadNamespace() &&
		scope.NamespaceUID == cfg.NamespaceUID && scope.ServiceAccountUID == cfg.ServiceAccountUID &&
		scope.ProfileID == cfg.ProfileID && scope.ProfileDigest == cfg.ProfileDigest &&
		query.ServiceAccountID == cfg.ServiceAccountID && query.ClientID == cfg.ClientID
}

func (cfg DatabaseWorkloadApprovalConfig) workloadTarget(target *ioriv1.ControllerTarget) (*databaseWorkloadTarget, error) {
	summary, address := target.GetTarget(), cfg.Key.Address
	got := summary.GetAddress()
	if got.GetAccountId() != address.AccountID || got.GetProjectId() != address.ProjectID ||
		got.GetApplicationId() != address.ApplicationID || got.GetEnvironmentId() != address.EnvironmentID ||
		summary.GetGeneration() < 1 || (summary.GetMode() != "active" && summary.GetMode() != "pending_barrier") ||
		(target.GetPlanState() != "usable" && target.GetPlanState() != "outdated") {
		return nil, dborderowner.ErrUnavailable
	}
	targets := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		targets = append(targets, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	canonical, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Equal(canonical, targets) {
		return nil, dborderowner.ErrUnavailable
	}
	slot := store.FenceTarget{Kind: "workloads", TargetID: cfg.Key.TargetID}
	if summary.GetMode() == "pending_barrier" || target.GetPlanState() == "outdated" || !slices.Contains(targets, slot) {
		return nil, nil
	}
	snapshot := target.GetCurrent()
	if summary.Revision == nil && snapshot == nil {
		return nil, nil
	}
	if summary.GetRevision() < 1 || snapshot.GetRevision() != summary.GetRevision() || snapshot.GetSpec() == nil ||
		!workloaddelivery.ValidMaterialDigest(snapshot.GetSpecDigest()) {
		return nil, dborderowner.ErrUnavailable
	}
	result := &databaseWorkloadTarget{
		scope: statusevidence.Scope{Address: address, AssignmentGeneration: summary.GetGeneration(),
			SpecRevision: summary.GetRevision(), ProtectedTargetsDigest: digest},
		targets: targets, specDigest: snapshot.GetSpecDigest(),
	}
	if cfg.registered {
		result.enrollmentExpiry = cfg.enrollmentExpiry(target)
		result.database = cfg.declaredOrderSelectors(target)
		if result.enrollmentExpiry.IsZero() || len(result.database) == 0 {
			return nil, nil
		}
	}
	return result, nil
}

func (cfg DatabaseWorkloadApprovalConfig) deliveryScope(plan *effectreadback.WorkloadPlan, target statusevidence.Scope) (workloaddelivery.Scope, error) {
	direct := plan.DirectDelivery
	slot := store.FenceTarget{Kind: "workloads", TargetID: cfg.Key.TargetID}
	if plan.Scope != target || plan.Target != slot || plan.ComponentID != cfg.ComponentID || plan.ClusterID != cfg.ClusterID ||
		plan.NamespaceUID != cfg.NamespaceUID || plan.ServiceAccountUID != cfg.ServiceAccountUID || plan.ProfileID != cfg.ProfileID ||
		plan.ProfileDigest != cfg.ProfileDigest || plan.VaultAuthMount != "" || plan.VaultRole != "" ||
		plan.VaultAudience != cfg.VaultAudience || direct == nil || direct.FederationTokenAudience != cfg.FederationAudience ||
		!workloaddelivery.ValidFederatedAudiences(direct.SubjectTokenAudience, cfg.FederationAudience, cfg.VaultAudience) ||
		!workloaddelivery.ValidMaterialDigest(direct.MaterialDigest) {
		return workloaddelivery.Scope{}, dborderowner.ErrUnavailable
	}
	address := target.Address
	scope := workloaddelivery.Scope{
		InstallationID: cfg.Key.InstallationID, ClusterID: plan.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: plan.ComponentID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
		VaultNamespace: cfg.workloadNamespace(), AssignmentGeneration: strconv.FormatInt(target.AssignmentGeneration, 10),
		Revision: strconv.FormatInt(target.SpecRevision, 10),
	}
	if !scope.Valid() {
		return workloaddelivery.Scope{}, dborderowner.ErrUnavailable
	}
	return scope, nil
}

func (cfg DatabaseWorkloadApprovalConfig) checkMaterial(ctx context.Context, plan *effectreadback.WorkloadPlan, scope workloaddelivery.Scope,
	files map[workloaddelivery.Binding]struct{},
) (bool, error) {
	direct := plan.DirectDelivery
	material, err := cfg.Material.ReadDeliveryMaterial(ctx, kubeobserve.ProfileIdentityQuery{
		ClusterID: scope.ClusterID, AccountID: scope.AccountID, ApplicationID: scope.ApplicationID,
		NamespaceUID: kubeobserve.UID(scope.NamespaceUID), ServiceAccountUID: kubeobserve.UID(scope.ServiceAccountUID),
	}, direct.ConfigMap)
	if ctx.Err() != nil || (err != nil && !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch)) {
		return false, dborderowner.ErrUnavailable
	}
	if err != nil {
		return false, nil
	}
	if workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA) != direct.MaterialDigest {
		return false, nil
	}
	config, err := workloaddelivery.DecodeFileConfig(material.Config)
	if err != nil || config.Protected == nil || !config.ApprovedPaths() || config.Delivery.Validate() != nil {
		return false, dborderowner.ErrUnavailable
	}
	delivery := config.Delivery
	if len(delivery.Bindings) != len(files) {
		return false, nil
	}
	for _, binding := range delivery.Bindings {
		if _, found := files[binding]; !found {
			return false, nil
		}
	}
	origin, err := ioriclient.NormalizeOrigin(delivery.VaultOrigin)
	return err == nil && origin == cfg.DatabaseVault.Origin && delivery.Scope == scope &&
		delivery.SubjectTokenAudience == direct.SubjectTokenAudience && delivery.VaultAudience == cfg.VaultAudience &&
		config.Protected.FederationTokenAudience == cfg.FederationAudience &&
		delivery.SubjectID == "service_account:"+cfg.ServiceAccountID && delivery.KeyID == cfg.ClientID, nil
}

type databaseWorkloadBindings struct {
	slots []dborderowner.ApprovedDatabaseSlot
	files map[workloaddelivery.Binding]struct{}
}

func approvedDatabaseBindings(plan *effectreadback.WorkloadPlan, vault vaultkv.Endpoint, scoped bool) (databaseWorkloadBindings, error) {
	var result databaseWorkloadBindings
	files, ok := plan.DeliveryBindings()
	if !ok {
		return result, dborderowner.ErrUnavailable
	}
	bindings := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		if _, duplicate := bindings[binding.Slot]; duplicate {
			return result, dborderowner.ErrUnavailable
		}
		bindings[binding.Slot] = binding
	}
	result.files = make(map[workloaddelivery.Binding]struct{}, len(plan.Render))
	for i, render := range plan.Render {
		binding, found := bindings[render.Slot]
		file := files[i]
		if _, duplicate := result.files[file]; duplicate || !found || render.Slot != render.EnvName {
			return databaseWorkloadBindings{}, dborderowner.ErrUnavailable
		}
		result.files[file] = struct{}{}
		if binding.Kind != "database" {
			continue
		}
		mount, _, _ := strings.Cut(file.Reference.Path, "/data/")
		if mount != vault.KVMount {
			return databaseWorkloadBindings{}, dborderowner.ErrUnavailable
		}
		var digest string
		if scoped {
			digest = file.DatabaseBindingDigest
			if !workloaddelivery.ValidMaterialDigest(digest) || digest != render.DatabaseBindingDigest {
				return databaseWorkloadBindings{}, dborderowner.ErrUnavailable
			}
		}
		result.slots = append(result.slots, dborderowner.ApprovedDatabaseSlot{
			DatabaseBindingDigest: digest,
			Selector:              referencemeta.DatabaseWorkloadSelector{Slot: binding.Slot, SourceID: binding.ID, Version: binding.Version, Key: render.Key},
			Reference:             file.Reference,
		})
	}
	return result, nil
}

func databaseSlotSelectors(slots []dborderowner.ApprovedDatabaseSlot) []referencemeta.DatabaseWorkloadSelector {
	selectors := make([]referencemeta.DatabaseWorkloadSelector, len(slots))
	for i, slot := range slots {
		selectors[i] = slot.Selector
	}
	return selectors
}

func sameDatabaseSelectors(expected, observed []referencemeta.DatabaseWorkloadSelector) bool {
	if len(expected) != len(observed) {
		return false
	}
	bySlot := make(map[string]referencemeta.DatabaseWorkloadSelector, len(expected))
	for _, selector := range expected {
		if _, duplicate := bySlot[selector.Slot]; duplicate {
			return false
		}
		bySlot[selector.Slot] = selector
	}
	for _, selector := range observed {
		want, found := bySlot[selector.Slot]
		if !found || want != selector {
			return false
		}
		delete(bySlot, selector.Slot)
	}
	return true
}
