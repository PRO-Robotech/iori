// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type assignmentWorkloadPlanPreparation struct {
	ProfileDigest        string     `json:"profileDigest"`
	SubjectTokenAudience string     `json:"subjectTokenAudience"`
	VaultAudience        string     `json:"vaultAudience"`
	ProtectedOwnerCAFile string     `json:"protectedOwnerCaFile"`
	PolicyOwner          ReadOwner  `json:"policyOwner"`
	DatabaseOwner        *ReadOwner `json:"databaseBindingAuthority,omitempty"`
	DatabaseMounts       []string   `json:"databaseKvMounts,omitempty"`
}

type loadedWorkloadPlanPreparation struct {
	// The installation cluster is known before a tenant exists. Identity in
	// material is bound later by scopedPlanMaterial for each application.
	clusterID          string
	material           workloadplanapproval.MaterialConfig
	policy             workloadplanapproval.PolicyReader
	database           referencemeta.DatabaseWorkloadReader
	pin                controllerEndpointPin
	deploymentApproval *assignmentDeploymentApproval
}

func (p assignmentWorkloadPlanPreparation) load(installation string, a workloadPlanMaterialAuthority, budget time.Duration,
	claims *controllerEndpointClaims, identityCredential kubeobserve.CredentialProvider,
) (*loadedWorkloadPlanPreparation, error) {
	vault := vaultkv.Endpoint{Origin: a.VaultOrigin, Namespace: a.VaultNamespace, KVMount: a.IoriKVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	kaname, kanameErr := ioriclient.NormalizeOrigin(a.KanameOrigin)
	owner, ownerErr := ioriclient.NormalizeOrigin(a.ProtectedOwnerOrigin)
	if kanameErr != nil || kaname != a.KanameOrigin || ownerErr != nil || owner != a.ProtectedOwnerOrigin ||
		owner == kaname || owner == a.VaultOrigin || vault.Validate() != nil ||
		!workloaddelivery.ValidFederatedAudiences(p.SubjectTokenAudience, a.Issuer, p.VaultAudience) ||
		!workloaddelivery.ValidMaterialDigest(p.ProfileDigest) || !workloaddelivery.ValidMaterialDigest(a.ProtectedOwnerCADigest) ||
		a.KeyID != "" || len(a.Subjects) != 0 || a.KanameCADigest != "" || a.VaultCADigest != "" || a.SigningKeyDigest != "" {
		return nil, errors.New("local workload plan preparation requires protected delivery trust and live enrollment")
	}
	ca, err := readMaterial(p.ProtectedOwnerCAFile, maxCertificateSize, false)
	if err != nil || !workloadMaterialDigestMatches(ca, a.ProtectedOwnerCADigest) {
		return nil, errors.New("local workload plan delivery owner CA did not match its pin")
	}
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(ca); err != nil {
		return nil, err
	}
	policyTrust, pin, err := loadControllerEndpoint(p.PolicyOwner, vaultprojection.WorkloadPlanPolicyTimeout)
	if err != nil {
		return nil, err
	}
	if pin.Origin == vault.Origin || pin.Origin == owner || pin.Origin == kaname || !claims.claimProxyEndpoint(pin, policyTrust, installationProxyPolicyOrigin) {
		return nil, errors.New("local workload plan preparation requires a distinct read-only policy owner")
	}
	policy, err := vaultprojection.NewWorkloadPlanPolicyClient(policyTrust, installation)
	if err != nil {
		return nil, err
	}
	var database referencemeta.DatabaseWorkloadReader
	if (p.DatabaseOwner != nil) != (len(p.DatabaseMounts) != 0) {
		return nil, errors.New("local workload plan preparation requires a pinned database owner and mounts")
	}
	if p.DatabaseOwner != nil {
		databaseTrust, databasePin, err := loadControllerEndpoint(*p.DatabaseOwner, min(budget, 3*time.Second))
		if err != nil {
			return nil, err
		}
		if databasePin.Origin == vault.Origin || databasePin.Origin == owner || databasePin.Origin == kaname {
			return nil, errors.New("local workload plan preparation requires a distinct database provisioner endpoint")
		}
		// Both installed listeners serve the same controller through iori-proxy.
		// Reuse only the exact client leaf and trust already claimed by policy.
		var claimed bool
		if claims.installedProxyEndpoint(pin, installationProxyPolicyOrigin) && claims.installedProxyEndpoint(databasePin, installationProxyDatabaseOrigin) {
			claimed = claims.claimProxyEndpoint(databasePin, databaseTrust, installationProxyDatabaseOrigin)
			if claimed {
				claims.databaseProvisioner = true
			}
		} else {
			claimed = !bytes.Equal(databaseTrust.ClientCertificate.Leaf.RawSubjectPublicKeyInfo, policyTrust.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) &&
				claimControllerEndpoint(databasePin, claims.origins, claims.identities)
		}
		if !claimed {
			return nil, errors.New("local workload plan preparation requires a distinct database provisioner endpoint")
		}
		database, err = referencemeta.NewDatabaseWorkloadClient(referencemeta.DatabaseWorkloadConfig{
			InstallationID: installation, Vault: vault, Mounts: p.DatabaseMounts, Owner: databaseTrust, EnvironmentScoped: true,
		})
		if err != nil {
			return nil, err
		}
	}
	var reader *kubeobserve.ProfileIdentityReader
	if a.Kubernetes.ReadTokenFile == "" && identityCredential != nil {
		reader, err = a.Kubernetes.loadWithCredential(a.ClusterID, budget, identityCredential)
	} else {
		reader, err = a.Kubernetes.load(a.ClusterID, budget)
	}
	if err != nil {
		return nil, err
	}
	return &loadedWorkloadPlanPreparation{clusterID: a.ClusterID, policy: policy, database: database, pin: pin, material: workloadplanapproval.MaterialConfig{
		ProfileDigest: p.ProfileDigest, SubjectTokenAudience: p.SubjectTokenAudience, FederationTokenAudience: a.Issuer,
		KanameOrigin: kaname, Vault: vault, VaultAudience: p.VaultAudience, OwnerOrigin: owner, OwnerCA: ca,
		OwnerCADigest: a.ProtectedOwnerCADigest, Reader: reader, DatabaseMounts: slices.Clone(p.DatabaseMounts),
	}}, nil
}

type publishWorkloadMaterial func(context.Context, kubeobserve.ProfileIdentityQuery, string, string, workloadplanapproval.DeliveryConfigMap) error
type prepareOrdinaryWorkloadPlan func(context.Context, *ioriv1.ControllerTarget) error

// The hook follows the lifetime of the scoped embedded owner. Preparation
// can read its fence directly while LocalControl remains free to dispatch.
type assignmentWorkloadPreparationHook struct {
	mu      sync.Mutex
	run     prepareOrdinaryWorkloadPlan
	publish publishWorkloadMaterial
}

func (h *assignmentWorkloadPreparationHook) bind(run prepareOrdinaryWorkloadPlan) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.run = run
}

func (h *assignmentWorkloadPreparationHook) prepare(ctx context.Context, target *ioriv1.ControllerTarget) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.run == nil {
		return workloadfence.ErrUnavailable
	}
	return h.run(ctx, target)
}

func (p *loadedAssignmentLocalPlan) bindPreparation(owner *workloadfence.Owner, component string, object workloadfence.Object,
	serviceAccountUID string, renderer *deploymentrender.Renderer, targets workloadfederation.ActiveTargetReader,
	publish publishWorkloadMaterial,
) (controllertarget.PlanReader, prepareOrdinaryWorkloadPlan, error) {
	fence, err := effectreadback.NewLocalWorkloadFenceReader(owner)
	if err != nil {
		return nil, nil, err
	}
	key := owner.Key()
	material := p.scopedPlanMaterial(key, object, serviceAccountUID, component, renderer)
	slot := &boundWorkloadPlanPreparation{material: material, deploymentUID: object.UID, targets: targets,
		fence: fence, policy: p.preparation.policy, database: p.preparation.database, publish: publish}
	approver, err := workloadplanapproval.New(workloadplanapproval.Config{Key: key, ComponentID: component, ProfileID: p.profile,
		Targets: targets, Renderer: renderer, Policy: slot.policy, Fence: fence, Material: slot.verifyMaterial, Store: p.storage})
	if err != nil {
		return nil, nil, err
	}
	slot.approver = approver
	return approver, slot.prepare, nil
}

func (p *loadedAssignmentLocalPlan) scopedPlanMaterial(key workloadfence.Key, object workloadfence.Object, serviceAccountUID,
	component string, renderer *deploymentrender.Renderer,
) workloadplanapproval.MaterialConfig {
	material := p.preparation.material
	material.Key, material.ComponentID, material.ProfileID, material.Renderer = key, component, p.profile, renderer
	material.Identity = kubeobserve.ProfileIdentityQuery{ClusterID: object.ClusterID, AccountID: key.Address.AccountID,
		ApplicationID: key.Address.ApplicationID, NamespaceUID: kubeobserve.UID(object.NamespaceUID), ServiceAccountUID: kubeobserve.UID(serviceAccountUID)}
	return material
}

type boundWorkloadPlanPreparation struct {
	material      workloadplanapproval.MaterialConfig
	deploymentUID string
	targets       workloadfederation.ActiveTargetReader
	fence         effectreadback.WorkloadFenceReader
	policy        workloadplanapproval.PolicyReader
	database      referencemeta.DatabaseWorkloadReader
	publish       publishWorkloadMaterial
	approver      *workloadplanapproval.Approver
}

func (p *boundWorkloadPlanPreparation) prepare(ctx context.Context, hinted *ioriv1.ControllerTarget) error {
	key := p.material.Key
	scope, ok := currentPreparationScope(key, hinted)
	if !ok {
		return workloadfence.ErrDenied
	}
	query := effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: scope,
		Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}
	before, err := p.fence.ReadWorkloadFence(ctx, query)
	if err != nil {
		return err
	}
	specDigest := hinted.GetCurrent().GetSpecDigest()
	target, selection, err := p.readSelection(ctx, scope, specDigest)
	if err != nil {
		return err
	}
	factory, err := p.materialFactory(selection)
	if err != nil {
		return err
	}
	database, err := p.readDatabaseBindings(ctx, target, scope, selection)
	if err != nil {
		return err
	}
	plan, configMap, err := factory.Prepare(ctx, target, database)
	if err != nil {
		return err
	}
	if plan.Scope != scope || plan.Target != query.Target || plan.DirectDelivery == nil {
		return workloadfence.ErrDenied
	}
	plan.ACLDigest, err = p.policy.ReadAppliedDigest(ctx, &plan)
	if err != nil {
		return err
	}
	if !workloaddelivery.ValidMaterialDigest(plan.ACLDigest) {
		return workloadfence.ErrUnavailable
	}
	latestDatabase, err := p.readDatabaseBindings(ctx, target, scope, selection)
	if err != nil {
		return err
	}
	_, currentSelection, err := p.readSelection(ctx, scope, specDigest)
	if err != nil {
		return err
	}
	after, err := p.fence.ReadWorkloadFence(ctx, query)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || currentSelection != selection || !slices.Equal(database, latestDatabase) ||
		before.InventoryDigest != after.InventoryDigest || !time.Now().Before(selection.expiresAt) {
		return workloadfence.ErrStale
	}
	if err := p.publish(ctx, p.material.Identity, p.deploymentUID, plan.DirectDelivery.MaterialDigest, configMap); err != nil {
		return err
	}
	_, err = p.approver.Approve(ctx, plan)
	return err
}

func (p *boundWorkloadPlanPreparation) readDatabaseBindings(ctx context.Context, target *ioriv1.ControllerTarget,
	scope statusevidence.Scope, selection workloadPreparationSelection,
) ([]referencemeta.DatabaseWorkloadBinding, error) {
	material, address := p.material, scope.Address
	identity := material.Identity
	return deploymentrender.ReadNativeDatabaseBindings(ctx, target, workloaddelivery.Scope{
		InstallationID: material.Key.InstallationID, ClusterID: identity.ClusterID,
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, ComponentID: material.ComponentID, NamespaceUID: string(identity.NamespaceUID),
		ServiceAccountUID: string(identity.ServiceAccountUID), ProfileID: material.ProfileID, ProfileDigest: material.ProfileDigest,
		VaultNamespace: material.Vault.Namespace, AssignmentGeneration: strconv.FormatInt(scope.AssignmentGeneration, 10),
		Revision: strconv.FormatInt(scope.SpecRevision, 10),
	}, selection.serviceAccountID, selection.clientID, p.database)
}

func (p *boundWorkloadPlanPreparation) verifyMaterial(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
	if plan == nil {
		return false, workloadfence.ErrInvalid
	}
	target, selection, err := p.readSelection(ctx, plan.Scope, "")
	if err != nil {
		return false, err
	}
	factory, err := p.materialFactory(selection)
	if err != nil {
		return false, err
	}
	matches, err := factory.Verify(ctx, plan)
	if err != nil || !matches {
		return false, err
	}
	_, current, err := p.readSelection(ctx, plan.Scope, target.GetCurrent().GetSpecDigest())
	return err == nil && current == selection, err
}

type workloadPreparationSelection struct {
	serviceAccountID, clientID string
	expiresAt                  time.Time
}

func (p *boundWorkloadPlanPreparation) readSelection(ctx context.Context, scope statusevidence.Scope, specDigest string,
) (*ioriv1.ControllerTarget, workloadPreparationSelection, error) {
	target, err := p.targets.GetTarget(ctx, p.material.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return nil, workloadPreparationSelection{}, workloadfence.ErrUnavailable
	}
	current, ok := currentPreparationScope(p.material.Key, target)
	if !ok || current != scope || (specDigest != "" && target.GetCurrent().GetSpecDigest() != specDigest) {
		return nil, workloadPreparationSelection{}, workloadfence.ErrStale
	}
	selection, err := currentWorkloadPreparationSelection(target, p.material.Identity.ClusterID, p.material.VaultAudience)
	return target, selection, err
}

func currentWorkloadPreparationSelection(target *ioriv1.ControllerTarget, clusterID, audience string) (workloadPreparationSelection, error) {
	live := target.GetLiveWorkloadIdentity()
	expires := live.GetExpiresAt()
	if live == nil || len(live.ProtoReflect().GetUnknown()) != 0 || live.GetClusterId() != clusterID ||
		live.GetAudience() != audience || !ids.IsValid(live.GetServiceAccountId(), "sva") ||
		!ids.IsValid(live.GetClientId(), "soc") || expires == nil || expires.CheckValid() != nil || !time.Now().Before(expires.AsTime()) {
		return workloadPreparationSelection{}, workloadfence.ErrUnavailable
	}
	return workloadPreparationSelection{serviceAccountID: live.GetServiceAccountId(), clientID: live.GetClientId(),
		expiresAt: expires.AsTime()}, nil
}

func (p *boundWorkloadPlanPreparation) materialFactory(selection workloadPreparationSelection) (*workloadplanapproval.MaterialFactory, error) {
	material := p.material
	material.SubjectID, material.ClientID = "service_account:"+selection.serviceAccountID, selection.clientID
	return workloadplanapproval.NewMaterialFactory(material)
}

func currentPreparationScope(key workloadfence.Key, target *ioriv1.ControllerTarget) (statusevidence.Scope, bool) {
	summary, snapshot := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	inventory := target.GetProtectedTargets()
	if summary.GetMode() != "active" || target.GetPlanState() != "usable" || summary.GetGeneration() < 1 || summary.GetRevision() < 1 ||
		snapshot.GetRevision() != summary.GetRevision() || snapshot.GetSpec() == nil || !workloaddelivery.ValidMaterialDigest(snapshot.GetSpecDigest()) ||
		address.GetAccountId() != key.Address.AccountID || address.GetProjectId() != key.Address.ProjectID ||
		address.GetApplicationId() != key.Address.ApplicationID || address.GetEnvironmentId() != key.Address.EnvironmentID ||
		len(inventory) != 1 || inventory[0].GetKind() != "workloads" || inventory[0].GetTargetId() != key.TargetID ||
		len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements() {
		return statusevidence.Scope{}, false
	}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok || digest != target.GetProtectedTargetsDigest() {
		return statusevidence.Scope{}, false
	}
	return statusevidence.Scope{Address: key.Address, AssignmentGeneration: summary.GetGeneration(), SpecRevision: summary.GetRevision(),
		ProtectedTargetsDigest: digest}, true
}
