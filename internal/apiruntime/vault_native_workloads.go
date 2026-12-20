// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NativeWorkloadProjectionConfig pins the installation that the ACL controller
// may inspect. Tenant and Kubernetes identities come from the authorities.
type NativeWorkloadProjectionConfig struct {
	Installation                     service.VaultWorkloadInstallation
	CallerURI, ComponentID           string
	ProofCallerURI, RuntimeCallerURI string
	QualificationCallerURI           string
	JobTargetID                      string
	ProfileID, ProfileDigest         string
	Fence                            effectreadback.WorkloadFenceReader
}

type vaultWorkloadAssignmentReader interface {
	ListVaultWorkloadCandidates(context.Context, service.VaultWorkloadInstallation, string) (service.VaultWorkloadCandidatePage, error)
	ReadInstallationVaultWorkloadTarget(context.Context, service.VaultWorkloadInstallation, store.Address, string) (*ioriv1.ControllerTarget, error)
}

type vaultDatabaseAssignmentReader interface {
	ReadInstallationDatabaseTarget(context.Context, service.VaultWorkloadInstallation, store.Address, string) (*ioriv1.ControllerTarget, error)
}

type vaultApplicationWorkloadAssignmentReader interface {
	ListApplicationVaultWorkloadCandidates(context.Context, service.VaultWorkloadInstallation, store.Address) (service.VaultWorkloadCandidatePage, error)
}

var _ vaultApplicationWorkloadAssignmentReader = (*service.Service)(nil)

type nativeWorkloadProjection struct {
	config                            NativeWorkloadProjectionConfig
	installationID, cluster, audience string
	assignments                       vaultWorkloadAssignmentReader
	enrollments                       vaultgrant.WorkloadEnrollmentReader
	subjects                          vaultgrant.ProjectionSubjectChecker
	historyStore                      nativeWorkloadHistoryStore
}

func (r nativeWorkloadProjection) routes() (*vaultgrant.NativeWorkloadRoutes, error) {
	pin := r.config.Installation
	if !ids.IsValid(pin.ControllerHomeAccountID, "acc") || !ids.IsValid(pin.ControllerSubjectID, "sva") ||
		!jwsv1.ValidID(pin.TargetID) || !jwsv1.ValidID(r.installationID) || !jwsv1.ValidID(r.cluster) ||
		!ownerhttp.ValidPeerURI(r.config.CallerURI) || !jwsv1.ValidID(r.config.ComponentID) ||
		!jwsv1.ValidID(r.config.ProfileID) || !workloaddelivery.ValidMaterialDigest(r.config.ProfileDigest) ||
		!workloaddelivery.ValidSubjectTokenAudience(r.audience) || r.config.Fence == nil ||
		r.assignments == nil || r.enrollments == nil || r.subjects == nil {
		return nil, errors.New("native workload projection requires a pinned installation, enrollment, IAM and Kubernetes readback")
	}
	routes := &vaultgrant.NativeWorkloadRoutes{
		CallerURI: r.config.CallerURI, ProofCallerURI: r.config.ProofCallerURI, RuntimeCallerURI: r.config.RuntimeCallerURI,
		QualificationCallerURI: r.config.QualificationCallerURI, TargetID: pin.TargetID, List: r.list, Read: r.read,
		ListApplication: r.listApplication, ApplicationHistory: r.applicationHistory,
	}
	if _, ok := r.assignments.(vaultDatabaseAssignmentReader); ok && r.config.RuntimeCallerURI != "" {
		routes.ReadDatabaseTarget = r.readDatabaseTarget
	}
	if r.config.JobTargetID != "" {
		if _, ok := r.assignments.(vaultJobAssignmentReader); !ok || vaultgrant.NativeJobTargetPeer(r.config.RuntimeCallerURI, r.config.ProofCallerURI) == "" ||
			!jwsv1.ValidID(r.config.JobTargetID) || r.config.JobTargetID == pin.TargetID {
			return nil, errors.New("native Job projection requires its own installed runtime target")
		}
		routes.JobTargetID, routes.ReadJobTarget = r.config.JobTargetID, r.readJobTarget
		routes.ReadJobBindingTarget = r.readJobBindingTarget
	}
	if r.historyStore != nil {
		routes.History = r.history
	}
	return routes, nil
}

func (r nativeWorkloadProjection) list(ctx context.Context, after string) (vaultgrant.NativeWorkloadPage, error) {
	pin := r.config.Installation
	pin.JobTargetID = r.config.JobTargetID
	page, err := r.assignments.ListVaultWorkloadCandidates(ctx, pin, after)
	if err != nil {
		return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	return r.observePage(ctx, page)
}

func (r nativeWorkloadProjection) listApplication(ctx context.Context, scope vaultgrant.NativeWorkloadApplication) (vaultgrant.NativeWorkloadPage, error) {
	application, valid := nativeWorkloadApplicationAddress(scope)
	reader, ok := r.assignments.(vaultApplicationWorkloadAssignmentReader)
	if !valid || !ok || ctx == nil || ctx.Err() != nil {
		return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	pin := r.config.Installation
	pin.JobTargetID = r.config.JobTargetID
	page, err := reader.ListApplicationVaultWorkloadCandidates(ctx, pin, application)
	if err != nil || ctx.Err() != nil || page.NextProjectID != "" || len(page.Candidates) > store.MaxControllerTargets {
		return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	var previousEnvironment string
	for _, candidate := range page.Candidates {
		address := candidate.Address
		environment := address.EnvironmentID
		address.EnvironmentID = ""
		if address != application || !jwsv1.ValidEnvironmentID(environment) || environment <= previousEnvironment {
			return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
		}
		previousEnvironment = environment
	}
	return r.observePage(ctx, page)
}

func nativeWorkloadApplicationAddress(scope vaultgrant.NativeWorkloadApplication) (store.Address, bool) {
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID}
	return address, ids.IsValid(address.AccountID, "acc") && ids.IsValid(address.ProjectID, "prj") && jwsv1.ValidApplicationID(address.ApplicationID)
}

func (r nativeWorkloadProjection) observePage(ctx context.Context, page service.VaultWorkloadCandidatePage) (vaultgrant.NativeWorkloadPage, error) {
	if ctx.Err() != nil || len(page.Candidates) > store.MaxControllerTargets {
		return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	resolved := make([]*vaultgrant.NativeWorkloadCandidate, len(page.Candidates))
	unavailable := make([]bool, len(page.Candidates))
	var readers errgroup.Group
	readers.SetLimit(4)
	for i, candidate := range page.Candidates {
		if candidate.JobComponentID != "" {
			continue
		}
		readers.Go(func() error {
			result, err := r.observe(ctx, candidate)
			resolved[i] = result
			unavailable[i] = err != nil
			return nil
		})
	}
	if readers.Wait() != nil || ctx.Err() != nil {
		return vaultgrant.NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	if err := r.observeJobCandidates(ctx, page.Candidates, resolved, unavailable); err != nil {
		return vaultgrant.NativeWorkloadPage{}, err
	}
	result := vaultgrant.NativeWorkloadPage{
		Candidates: make([]vaultgrant.NativeWorkloadCandidate, 0, len(resolved)), NextProjectID: page.NextProjectID,
	}
	unknown := make(map[vaultgrant.NativeWorkloadApplication]bool)
	for i, candidate := range resolved {
		if unavailable[i] {
			address := page.Candidates[i].Address
			app := vaultgrant.NativeWorkloadApplication{
				AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
			}
			if !unknown[app] {
				unknown[app] = true
				result.UnavailableApplications = append(result.UnavailableApplications, app)
			}
		}
		if candidate != nil {
			result.Candidates = append(result.Candidates, *candidate)
		}
	}
	slices.SortFunc(result.UnavailableApplications, func(a, b vaultgrant.NativeWorkloadApplication) int {
		return strings.Compare(a.ApplicationID, b.ApplicationID)
	})
	return result, nil
}

func (r nativeWorkloadProjection) read(ctx context.Context, identity vaultgrant.RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) {
	if identity.AccountID == r.config.Installation.ControllerHomeAccountID ||
		identity.ClusterID != r.cluster || identity.ComponentID != r.config.ComponentID ||
		identity.ProfileID != r.config.ProfileID || identity.ProfileDigest != r.config.ProfileDigest {
		return nil, nil
	}
	address := store.Address{AccountID: identity.AccountID, ProjectID: identity.ProjectID,
		ApplicationID: identity.ApplicationID, EnvironmentID: identity.EnvironmentID}
	target, err := r.assignments.ReadInstallationVaultWorkloadTarget(ctx, r.config.Installation, address, r.config.ComponentID)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if target == nil || target.GetTarget().GetMode() != "active" || target.GetPlanState() != "usable" || target.GetCurrent() == nil {
		return nil, nil
	}
	summary := target.GetTarget()
	coordinates := summary.GetAddress()
	if coordinates.GetAccountId() != address.AccountID || coordinates.GetProjectId() != address.ProjectID ||
		coordinates.GetApplicationId() != address.ApplicationID || coordinates.GetEnvironmentId() != address.EnvironmentID ||
		target.GetCurrent().GetRevision() != summary.GetRevision() ||
		!slices.ContainsFunc(target.GetProtectedTargets(), func(t *ioriv1.FenceTarget) bool {
			return t.GetKind() == "workloads" && t.GetTargetId() == r.config.Installation.TargetID
		}) {
		return nil, vaultkv.ErrUnavailable
	}
	proved, err := r.observe(ctx, service.VaultWorkloadCandidate{Address: address, Generation: summary.GetGeneration(),
		Revision: summary.GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()})
	if err != nil || proved == nil || proved.Identity != identity {
		if err == nil && proved != nil {
			err = vaultkv.ErrUnavailable
		}
		return nil, err
	}
	return target, nil
}

// The authenticated proxy supplies only the full address. The chosen
// identity comes from the registered workload and the independent fence.
// Controller target permission cannot grant any application database use.
func (r nativeWorkloadProjection) readDatabaseTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	reader, ok := r.assignments.(vaultDatabaseAssignmentReader)
	pin := r.config.Installation
	if !ok || ctx.Err() != nil || !ids.IsValid(address.AccountID, "acc") || !ids.IsValid(address.ProjectID, "prj") ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		address.AccountID == pin.ControllerHomeAccountID {
		return nil, vaultkv.ErrUnavailable
	}
	target, err := reader.ReadInstallationDatabaseTarget(ctx, pin, address, r.config.ComponentID)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if target == nil {
		return nil, nil
	}
	proof, err := r.verifyApplicationTarget(ctx, address, target)
	if err != nil || proof == nil {
		return nil, err
	}
	return target, nil
}

// verifyApplicationTarget requires agreement between the accepted assignment,
// the live Kaname enrollment and the independently read Kubernetes fence.
func (r nativeWorkloadProjection) verifyApplicationTarget(ctx context.Context, address store.Address, target *ioriv1.ControllerTarget,
) (*vaultgrant.NativeWorkloadCandidate, error) {
	pin := r.config.Installation
	summary := target.GetTarget()
	coords := summary.GetAddress()
	identity := target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	if coords.GetAccountId() != address.AccountID || coords.GetProjectId() != address.ProjectID ||
		coords.GetApplicationId() != address.ApplicationID || coords.GetEnvironmentId() != address.EnvironmentID ||
		summary.GetMode() != "active" || target.GetPlanState() != "usable" || summary.GetGeneration() != 1 ||
		target.GetCurrent().GetRevision() != summary.GetRevision() || len(target.GetProtectedTargets()) != 1 ||
		target.GetProtectedTargets()[0].GetKind() != "workloads" || target.GetProtectedTargets()[0].GetTargetId() != pin.TargetID ||
		identity.GetClusterId() != r.cluster || identity.GetAudience() != r.audience || expiry == nil || expiry.CheckValid() != nil ||
		!time.Now().Before(expiry.AsTime()) {
		return nil, vaultkv.ErrUnavailable
	}
	proof, err := r.observe(ctx, service.VaultWorkloadCandidate{Address: address, Generation: summary.GetGeneration(),
		Revision: summary.GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()})
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if proof == nil {
		return nil, nil
	}
	if proof.Identity.SubjectID != "service_account:"+identity.GetServiceAccountId() || proof.Identity.ClientID != identity.GetClientId() ||
		!time.Now().Before(expiry.AsTime()) {
		return nil, vaultkv.ErrUnavailable
	}
	return proof, nil
}

func (r nativeWorkloadProjection) observe(ctx context.Context, candidate service.VaultWorkloadCandidate,
) (*vaultgrant.NativeWorkloadCandidate, error) {
	address := candidate.Address
	if ctx.Err() != nil || !ids.IsValid(address.AccountID, "acc") || !ids.IsValid(address.ProjectID, "prj") ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		candidate.Generation <= 0 || candidate.Revision <= 0 || !workloaddelivery.ValidMaterialDigest(candidate.TargetsDigest) {
		return nil, vaultkv.ErrUnavailable
	}
	if address.AccountID == r.config.Installation.ControllerHomeAccountID {
		return nil, nil
	}
	application := address
	application.EnvironmentID = ""
	selection, err := r.enrollments.ReadWorkloadEnrollment(ctx, application, r.cluster)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if selection == nil {
		return nil, nil
	}
	if selection.Address != application || selection.ClusterID != r.cluster || selection.Audience != r.audience ||
		!ids.IsValid(selection.ServiceAccountID, "sva") || !ids.IsValid(selection.ClientID, "soc") ||
		!registrationversion.Valid(selection.NativeSourceVersion) || !registrationversion.Valid(selection.ExpiresAt) {
		return nil, vaultkv.ErrUnavailable
	}
	if !time.Now().Before(selection.ExpiresAt) {
		return nil, nil
	}
	// The Effect owner reads the pinned scope with its own read-only authority.
	// The caller only receives a candidate when both independent checks succeed.
	checks, checkCtx := errgroup.WithContext(ctx)
	checks.Go(func() error {
		allowed, err := r.subjects.CheckSubject(checkCtx, "service_account:"+r.config.Installation.ControllerSubjectID,
			"iori_environment:"+address.EnvironmentID, "v_readcontrollertarget")
		if err != nil || !allowed {
			return vaultkv.ErrUnavailable
		}
		return nil
	})
	var fence effectreadback.WorkloadFenceObservation
	checks.Go(func() error {
		observed, err := r.config.Fence.ReadWorkloadFence(checkCtx, effectreadback.WorkloadFenceQuery{
			InstallationID: r.installationID, Target: store.FenceTarget{Kind: "workloads", TargetID: r.config.Installation.TargetID},
			Scope: statusevidence.Scope{Address: address, AssignmentGeneration: candidate.Generation, SpecRevision: candidate.Revision,
				ProtectedTargetsDigest: candidate.TargetsDigest},
		})
		identity := observed.WorkloadIdentity
		if err != nil || !identity.Valid() || identity.ClusterID != r.cluster ||
			!jwsv1.ValidJTI(identity.NamespaceUID) || !jwsv1.ValidJTI(identity.ServiceAccountUID) || !jwsv1.ValidJTI(identity.DeploymentUID) {
			return vaultkv.ErrUnavailable
		}
		fence = observed
		return nil
	})
	if checks.Wait() != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	identity := fence.WorkloadIdentity
	if !time.Now().Before(selection.ExpiresAt) {
		return nil, nil
	}
	return &vaultgrant.NativeWorkloadCandidate{
		Identity: vaultgrant.RuntimeBindingIdentity{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ClusterID: r.cluster, ComponentID: r.config.ComponentID,
			ProfileID: r.config.ProfileID, ProfileDigest: r.config.ProfileDigest, NamespaceUID: identity.NamespaceUID,
			ServiceAccountUID: identity.ServiceAccountUID, SubjectID: "service_account:" + selection.ServiceAccountID, ClientID: selection.ClientID},
		DeploymentUID: identity.DeploymentUID, Generation: candidate.Generation, Revision: candidate.Revision,
	}, nil
}
