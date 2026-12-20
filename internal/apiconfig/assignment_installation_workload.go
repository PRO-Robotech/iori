// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

const assignmentWorkloadEnvironmentLabel = "iori.pro-robotech.io/environment-id"

// The installation supplies the dormant image, Kubernetes trust and exact
// owner materials once. The native lifetimes and name come from each target.
type assignmentControllerInstallationWorkload struct {
	DatabaseOrderRegistry *assignmentDatabaseOrderRegistry `json:"databaseOrderRegistry,omitempty"`
	ClusterID             string                           `json:"clusterId"`
	DormantImage          string                           `json:"dormantImage"`
	KubernetesAudience    string                           `json:"kubernetesAudience"`
	IdentityTokenFile     string                           `json:"identityTokenFile"`
	DeploymentTokenFile   string                           `json:"deploymentTokenFile"`
	NativeAdmission       *assignmentNativeCreateAdmission `json:"nativeAdmission,omitempty"`
	OrdinaryStatus        *assignmentInstallationStatus    `json:"ordinaryStatus,omitempty"`
	Job                   *assignmentInstallationJob       `json:"job,omitempty"`
}

type assignmentInstallationStatus struct {
	Observer ReadOwner `json:"observer"`
	Readback ReadOwner `json:"readback"`
}

func (s assignmentInstallationStatus) loadTransports(readbackBudget time.Duration, claims *controllerEndpointClaims,
) (ownerhttp.Config, ownerhttp.Config, error) {
	return loadOrdinaryStatusTransports(s.Observer, s.Readback, installationOrdinarySampleClientTimeout, readbackBudget, claims)
}

type loadedAssignmentInstallationWorkload struct {
	config                  assignmentControllerInstallationWorkload
	owner                   assignmentControllerOwner
	embedded                *loadedAssignmentEmbeddedWorkload
	identity                kubeobserve.ProfileIdentityConfig
	tokenScope              installationKubernetesTokenScope
	updates                 *nativeUpdateRegistry
	materialCreates         *nativeadmission.MaterialCreateRegistry
	managedHTTPSRuntime     *assignmentManagedHTTPSRuntime
	databaseAdmission       *dbordereffect.CNPGInstallationAdmission
	databaseAdmissionWriter dbordereffect.WriterIdentity
	databaseOrderRuntime    AssignmentDatabaseOrderRuntimeFactory
	databaseNative          *loadedAssignmentDatabaseNative
	databaseMetrics         *dbordereffect.CNPGTenantMetricsScrapes
	databaseOrderAudit      *assignmentDatabaseOrderAuditReader
	databaseOpenBaoAudit    *assignmentDatabaseOpenBaoAuditReader
	databaseWriterSessions  *activeDatabaseWriterSessions
	databaseEnrollments     *databaseEnrollmentDirectory
	deploymentCredential    kubeobserve.CredentialProvider
	effectCredential        kubeobserve.CredentialProvider
	federationCredential    kubeobserve.CredentialProvider
	statusObserver          ownerhttp.Config
	statusReadback          *effectreadback.WorkloadSnapshotClient
	job                     *assignmentcontroller.InstallationJobOwner
	nativeJobRuntime        *installedNativeJobRuntime
	closeNativeJobs         func()
}

func (w *loadedAssignmentInstallationWorkload) close() {
	if w.closeNativeJobs != nil {
		w.closeNativeJobs()
	}
	w.embedded.close()
}

func (cfg assignmentControllerConfig) loadInstallationWorkload(ctx context.Context, iori controllerEndpointPin,
) (*loadedAssignmentInstallationWorkload, error) {
	template := cfg.AccountTemplate
	if template == nil || template.InstallationWorkload == nil {
		return nil, nil
	}
	profile, federation := *template.InstallationWorkload, cfg.Iori.FederatedCredential
	if !template.InstallationProjects || len(template.Owners) != 1 || federation == nil ||
		cfg.Iori.EnrolledCredential != nil || cfg.Iori.BearerFile != "" || !jwsv1.ValidID(profile.ClusterID) {
		return nil, errors.New("installation workload requires federated installation Project discovery and one exact ordinary owner")
	}
	if _, err := spec.ParseImage(profile.DormantImage); err != nil {
		return nil, errors.New("installation workload requires a digest-pinned dormant image")
	}
	owner := template.Owners[0]
	if owner.EmbeddedWorkload == nil {
		return nil, errors.New("installation workload requires an embedded ordinary owner")
	}
	if plan := owner.EmbeddedWorkload.LocalPlan; plan != nil && plan.Preparation != nil && profile.NativeAdmission == nil {
		return nil, errors.New("local workload plan preparation requires installed native admission")
	}
	kube := federation.Kubernetes
	kubeOrigin, err := ioriclient.NormalizeOrigin(kube.Origin)
	if err != nil || kubeOrigin == iori.Origin || kubeOrigin == federation.Issuance.Origin ||
		profile.KubernetesAudience == cfg.Iori.PrivateAudience || profile.KubernetesAudience == federation.Issuance.Origin {
		return nil, errors.New("installation workload requires a separate Kubernetes API origin and audience")
	}
	tokenPaths := []string{kube.TokenFile, profile.IdentityTokenFile, profile.DeploymentTokenFile, owner.EmbeddedWorkload.KubernetesTokenFile}
	seen := map[string]bool{owner.EmbeddedWorkload.Registry.PasswordFile: true,
		owner.EmbeddedWorkload.Database.DSNFile: true, owner.EmbeddedWorkload.Signer.SeedFile: true}
	for _, path := range tokenPaths {
		if !validMaterialPath(path) || seen[path] {
			return nil, errors.New("installation workload requires separate projected Kubernetes credentials")
		}
		seen[path] = true
	}
	binding, err := openInstallationKubernetesTokenScope(kube, profile.KubernetesAudience)
	if err != nil {
		return nil, err
	}
	tokens := make(map[string]kubeobserve.CredentialProvider, len(tokenPaths))
	for _, path := range tokenPaths {
		credential, err := binding.credential(ctx, path)
		if err != nil {
			return nil, err
		}
		tokens[path] = credential
	}
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, err
	}
	claims := &controllerEndpointClaims{
		origins:    map[string]bool{iori.Origin: true, kubeOrigin: true, federation.Issuance.Origin: true},
		identities: map[string]bool{iori.PeerURI: true, iori.ClientURI: true},
		installed:  true,
	}
	var statusObserver ownerhttp.Config
	var statusReadback *effectreadback.WorkloadSnapshotClient
	if status := profile.OrdinaryStatus; status != nil {
		observer, readback, err := status.loadTransports(cfg.Timeout.Value(), claims)
		if err != nil {
			return nil, err
		}
		statusObserver = observer
		statusReadback, err = effectreadback.NewWorkloadSnapshotClient(cfg.InstallationID, owner.TargetID, readback)
		if err != nil {
			return nil, err
		}
	}
	embedded, err := cfg.loadEmbeddedWorkload(ctx, owner, claims, tokens[profile.IdentityTokenFile])
	if err != nil {
		return nil, err
	}
	audit, err := cfg.DatabaseOrderAudit.open(cfg.Timeout.Value(), claims)
	if err != nil {
		embedded.close()
		return nil, err
	}
	baoAudit, err := cfg.DatabaseOpenBaoAudit.open(cfg.Timeout.Value(), claims)
	if err != nil {
		embedded.close()
		return nil, err
	}
	native, err := cfg.openDatabaseRuntime(claims)
	if err != nil {
		embedded.close()
		return nil, fmt.Errorf("load installed database order provider: %w", err)
	}
	job, err := profile.Job.open(profile.ClusterID, cfg.Proofs, cfg.Timeout.Value(), claims)
	if err != nil {
		embedded.close()
		return nil, err
	}
	// Keep the native creation binding stable across observer enrollment and
	// rotation. The status endpoints are validated separately.
	creationProfile := profile
	creationProfile.OrdinaryStatus = nil
	creationProfile.Job = nil
	if creationProfile.NativeAdmission != nil {
		nativeAdmission := *creationProfile.NativeAdmission
		nativeAdmission.ManagedHTTPS = nil
		creationProfile.NativeAdmission = &nativeAdmission
	}
	material, err := json.Marshal(struct {
		Owner      controllerEndpointPin
		Native     assignmentControllerInstallationWorkload
		Kubernetes controllerTokenRequest
	}{embedded.pin, creationProfile, kube})
	if err != nil {
		embedded.close()
		return nil, err
	}
	embedded.pin.EmbeddedBinding = fmt.Sprintf("sha256:%x", sha256.Sum256(material))
	var updates *nativeUpdateRegistry
	if profile.NativeAdmission != nil {
		updates = newNativeUpdateRegistry(profile.ClusterID, binding)
	}
	return &loadedAssignmentInstallationWorkload{
		config: profile, owner: owner, embedded: embedded, tokenScope: binding, updates: updates,
		databaseOrderAudit: audit, databaseOpenBaoAudit: baoAudit, databaseNative: native,
		identity: kubeobserve.ProfileIdentityConfig{ClusterID: profile.ClusterID, Origin: kubeOrigin, RootCAs: roots,
			Credentials: tokens[profile.IdentityTokenFile], Timeout: cfg.Timeout.Value()},
		federationCredential: tokens[kube.TokenFile], deploymentCredential: tokens[profile.DeploymentTokenFile],
		effectCredential: tokens[owner.EmbeddedWorkload.KubernetesTokenFile],
		statusObserver:   statusObserver, statusReadback: statusReadback,
		job: job,
	}, nil
}

func (w *loadedAssignmentInstallationWorkload) factory(ctx context.Context, cfg assignmentControllerConfig, transport controllerclient.Config,
	journal *assignmentcontroller.Journal, targets workloadfederation.ActiveTargetReader, reporter assignmentcontroller.StatusReporter,
) (assignmentcontroller.InstallationWorkloadFactory, error) {
	var managed *assignmentcontroller.InstallationManagedHTTPS
	if w.config.NativeAdmission != nil && w.config.NativeAdmission.ManagedHTTPS != nil {
		if w.statusReadback == nil || reporter == nil {
			return assignmentcontroller.InstallationWorkloadFactory{}, errors.New("managed HTTPS requires ordinary workload observation")
		}
		managed = &assignmentcontroller.InstallationManagedHTTPS{Reconcile: w.reconcileReadyManagedHTTPS()}
		if w.config.NativeAdmission.ManagedHTTPS.ObservationRegistry != nil {
			managed.Observed = w.publishManagedHTTPSObservation
		}
	}
	var witness kubeobserve.ReadCreateWitness
	var closeExpired kubeobserve.CloseExpiredCreate
	if w.config.NativeAdmission != nil {
		access := journal.Access()
		witness, closeExpired = access.ReadNativeCreateWitness, access.CloseExpiredNativeCreate
	}
	provisioner, err := kubeobserve.NewWorkloadIdentityProvisioner(kubeobserve.WorkloadIdentityProvisionerConfig{
		ProfileIdentityConfig: w.identity, Journal: journal, ReadWitness: witness, CloseExpired: closeExpired,
	})
	if err != nil {
		return assignmentcontroller.InstallationWorkloadFactory{}, err
	}
	var materialPublisher publishWorkloadMaterial
	if w.embedded.local != nil && w.embedded.local.preparation != nil {
		writeConfig := w.identity
		writeConfig.Credentials = w.effectCredential
		writer, err := kubeobserve.NewProfileIdentityReader(writeConfig)
		if err != nil {
			return assignmentcontroller.InstallationWorkloadFactory{}, err
		}
		if err := w.openDirectDeploymentApproval(ctx, cfg, targets); err != nil {
			return assignmentcontroller.InstallationWorkloadFactory{}, err
		}
		materialPublisher = func(ctx context.Context, identity kubeobserve.ProfileIdentityQuery, deploymentUID, digest string,
			material workloadplanapproval.DeliveryConfigMap,
		) error {
			if w.materialCreates == nil {
				return workloadfence.ErrUnavailable
			}
			return writer.EnsureDeliveryMaterialWithAdmission(ctx, identity, material.Metadata.Name, digest,
				[]byte(material.Data[workloaddelivery.ConfigFileName]), []byte(material.Data[workloaddelivery.OwnerCAFileName]),
				deploymentUID, w.materialCreates.Begin)
		}
	}
	registry, err := w.databaseOrderRegistry(cfg, transport, targets)
	if err != nil {
		return assignmentcontroller.InstallationWorkloadFactory{}, err
	}
	var reconcileDatabase func(context.Context, fenceproof.Address) error
	var sweepDatabaseMetrics func(context.Context)
	var openDatabase func(context.Context, fenceproof.Address, int64, int64) (assignmentcontroller.InstallationDatabaseSession, error)
	if registry != nil {
		if dir := cfg.DatabaseOrderDirectory; dir != nil && dir.PublicationPeer != nil {
			w.databaseEnrollments = w.newDatabaseEnrollmentDirectory(registry)
		}
		enroll := func(ctx context.Context, address fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
			confirmed, err := w.reconcileDatabaseOrderScope(ctx, registry, address)
			if err == nil && w.databaseEnrollments != nil {
				// Enrollment precedes the writer. Waiting for a provider here
				// would make the first OpenBao namespace impossible to create.
				err = w.databaseEnrollments.remember(ctx, confirmed)
			}
			return confirmed, err
		}
		reconcileDatabase = func(ctx context.Context, address fenceproof.Address) error {
			_, err := enroll(ctx, address)
			return err
		}
		if w.databaseNative != nil {
			if w.databaseOrderRuntime != nil || w.databaseEnrollments == nil {
				return assignmentcontroller.InstallationWorkloadFactory{}, errors.New("invalid database order provider or enrollment directory")
			}
			w.databaseOrderRuntime = w.databaseNative.factory(w, cfg, *registry)
			w.databaseMetrics, sweepDatabaseMetrics, err = w.openCNPGTenantMetrics(ctx, registry)
			if err != nil {
				return assignmentcontroller.InstallationWorkloadFactory{}, err
			}
		}
		if w.databaseOrderRuntime != nil {
			openDatabase = w.openDatabaseOrderScope(cfg, registry, enroll)
		}
	}
	job := w.job
	if w.config.Job != nil && w.config.Job.Native != nil {
		job, err = w.openInstallationNativeJobs(ctx, cfg, transport, targets, provisioner)
		if err != nil {
			return assignmentcontroller.InstallationWorkloadFactory{}, err
		}
	}
	if job != nil {
		loaded := *job
		loaded.StatusReporter = reporter
		job = &loaded
	}
	return assignmentcontroller.InstallationWorkloadFactory{
		ReconcileDatabaseScope: reconcileDatabase,
		OpenDatabaseScope:      openDatabase,
		SweepDatabaseMetrics:   sweepDatabaseMetrics,
		ProvisionIdentity:      provisioner.Ensure,
		Job:                    job,
		Build: func(ctx context.Context, scope ownercontrol.Scope, component string, identity kubeobserve.ProfileIdentityQuery,
		) (assignmentcontroller.InstallationWorkloadEnrollment, error) {
			var empty assignmentcontroller.InstallationWorkloadEnrollment
			address := scope.Address
			if err := ctx.Err(); err != nil {
				return empty, err
			}
			if scope.InstallationID != cfg.InstallationID || scope.ControllerID != cfg.Iori.ControllerID ||
				transport.ControllerID != cfg.Iori.ControllerID || transport.AccountID != cfg.Iori.AccountID ||
				scope.Target != w.embedded.pin.Target || component != w.owner.WorkloadComponentID || address.AccountID == transport.AccountID ||
				identity.AccountID != address.AccountID || identity.ApplicationID != address.ApplicationID ||
				identity.ClusterID != w.config.ClusterID || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
				return empty, errors.New("installation workload factory requires the exact authorized owner and native identity")
			}
			initial := assignmentControllerInitialSlot{
				TargetID: scope.Target.TargetID, ClusterID: identity.ClusterID,
				NamespaceUID: identity.NamespaceUID, ServiceAccountUID: identity.ServiceAccountUID,
				DeploymentName: address.EnvironmentID, SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID},
				DormantImage: w.config.DormantImage,
			}
			slot, err := initial.load(address, cfg.Iori.FederatedCredential, cfg.Timeout.Value(), w.deploymentCredential)
			if err != nil {
				return empty, err
			}
			slot.Witness = witness
			slot.CloseExpired = closeExpired
			env := assignmentControllerEnvironment{Address: address, Owners: []assignmentControllerOwner{w.owner}, InitialWorkloadSlot: &initial}
			var preparation *assignmentWorkloadPreparationHook
			workloadOwner := assignmentcontroller.Owner{Scope: scope, OrdinaryWorkloadComponentID: component}
			if materialPublisher != nil {
				preparation = &assignmentWorkloadPreparationHook{publish: materialPublisher}
				workloadOwner.PrepareOrdinaryWorkloadPlan = preparation.prepare
			}
			var status *assignmentcontroller.InstallationWorkloadStatus
			if w.statusReadback != nil {
				observer, err := newOrdinaryStatusObserver(w.statusObserver, scope.InstallationID, store.Address(address), scope.Target.TargetID, component)
				if err != nil {
					return empty, err
				}
				status = &assignmentcontroller.InstallationWorkloadStatus{Observer: observer, Readback: w.statusReadback}
			}
			local, err := cfg.bindEmbeddedWorkloadOwner(env, w.owner, transport, w.embedded, w.effectCredential, w.updates, preparation)
			if err != nil {
				return empty, err
			}
			workloadOwner.Transport = local
			return assignmentcontroller.InstallationWorkloadEnrollment{
				Slot: *slot, Owner: workloadOwner,
				StatusReporter: reporter, Status: status, ManagedHTTPS: managed,
				ReconcileWorkloadLogs: w.workloadLogReconciler(scope, component, identity),
				OwnerBinding:          w.embedded.pin.EmbeddedBinding, Release: local.Close,
			}, nil
		},
	}, nil
}
