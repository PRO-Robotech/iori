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
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeupdate"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadeffectapi"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

// The embedded owner inherits its exact Address, private controller identity,
// Kubernetes trust and creation policy from the surrounding controller config.
type assignmentEmbeddedWorkload struct {
	KubernetesTokenFile string                       `json:"kubernetesTokenFile"`
	Render              effectRendering              `json:"render"`
	PlanOwner           ReadOwner                    `json:"planOwner,omitzero"`
	LocalPlan           *assignmentEmbeddedLocalPlan `json:"localPlan,omitempty"`
	Registry            registryOwnerUpstream        `json:"registry"`
	Signer              effectSigner                 `json:"signer"`
	Database            Database                     `json:"database"`
	WAL                 WALConfig                    `json:"wal"`
}

type loadedAssignmentEmbeddedWorkload struct {
	effect workloadEffectConfiguration
	plans  controllertarget.PlanReader
	local  *loadedAssignmentLocalPlan
	wal    *walauthority.Client
	pin    controllerEndpointPin
}

func (w *loadedAssignmentEmbeddedWorkload) close() {
	if w != nil && w.local != nil {
		w.local.close()
	}
}

func (cfg assignmentControllerConfig) loadEmbeddedWorkload(ctx context.Context, owner assignmentControllerOwner,
	claims *controllerEndpointClaims, identityCredential kubeobserve.CredentialProvider,
) (*loadedAssignmentEmbeddedWorkload, error) {
	embedded, federation := owner.EmbeddedWorkload, cfg.Iori.FederatedCredential
	if embedded == nil || federation == nil || owner.Kind != "workloads" || !jwsv1.ValidID(owner.TargetID) ||
		owner.WorkloadComponentID == "" || owner.JobComponentID != "" || owner.Control != (ReadOwner{}) {
		return nil, errors.New("an embedded workload owner requires one initial ordinary workload target")
	}
	kube := federation.Kubernetes
	if !validMaterialPath(embedded.KubernetesTokenFile) || embedded.KubernetesTokenFile == kube.TokenFile ||
		embedded.Registry.PasswordFile == embedded.KubernetesTokenFile {
		return nil, errors.New("an embedded workload owner requires a separate Kubernetes credential")
	}
	if (embedded.LocalPlan == nil) == (embedded.PlanOwner == (ReadOwner{})) {
		return nil, errors.New("embedded workload requires exactly one of localPlan or planOwner")
	}

	budget := min(cfg.Timeout.Value(), 3*time.Second)
	walTransport, walPin, err := loadControllerEndpoint(embedded.WAL.Owner, embedded.WAL.Timeout.Value())
	if err != nil {
		return nil, err
	}
	if !claims.claimProxyEndpoint(walPin, walTransport, installationProxyWALOrigin) {
		return nil, errors.New("embedded workload plan and WAL require distinct pinned endpoints and mTLS identities")
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: owner.TargetID}
	var planPin controllerEndpointPin
	var plans controllertarget.PlanReader
	if embedded.LocalPlan == nil {
		plan, pin, err := loadControllerEndpoint(embedded.PlanOwner, budget)
		if err != nil {
			return nil, err
		}
		if !claimControllerEndpoint(pin, claims.origins, claims.identities) {
			return nil, errors.New("embedded workload plan and WAL require distinct pinned endpoints and mTLS identities")
		}
		plans, err = effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{InstallationID: cfg.InstallationID, Target: target, Owner: plan})
		if err != nil {
			return nil, err
		}
		planPin = pin
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: embedded.WAL.Profile,
		Origin: walTransport.Origin, PeerURI: walTransport.PeerURI, ClientCertificate: walTransport.ClientCertificate,
		RootCAs: walTransport.RootCAs, Timeout: walTransport.Timeout})
	if err != nil {
		return nil, err
	}

	effect := workloadEffectConfiguration{InstallationID: cfg.InstallationID, OwnerID: owner.TargetID, TargetID: owner.TargetID,
		Timeout: cfg.Timeout, Controller: effectController{ID: cfg.Iori.ControllerID}, Proofs: cfg.Proofs,
		Registry: embedded.Registry, Render: embedded.Render, Signer: embedded.Signer, Database: embedded.Database,
		Kubernetes: effectKubernetes{Origin: kube.Origin, CAFile: kube.CAFile, TokenFile: embedded.KubernetesTokenFile},
	}
	if embedded.Registry.BearerTokenFile != "" {
		effect.registryMaterials = cfg.embeddedWorkloadRegistryMaterials(embedded)
	}
	if _, err := effect.signerTrust(); err != nil {
		return nil, err
	}
	effectDB, err := effect.Database.Load()
	if err != nil {
		return nil, err
	}
	images, err := effect.Registry.open(budget, effect.registryMaterials...)
	if err != nil {
		return nil, err
	}
	images.Close()
	installed := &loadedAssignmentEmbeddedWorkload{effect: effect, plans: plans, wal: wal}
	var policyPin *controllerEndpointPin
	if embedded.LocalPlan != nil {
		installed.local, err = cfg.openEmbeddedLocalPlan(ctx, embedded, effectDB, wal, budget, claims, identityCredential)
		if err != nil {
			return nil, err
		}
		if installed.local.preparation != nil {
			policyPin = &installed.local.preparation.pin
		}
	}
	material, err := json.Marshal(struct {
		Config    *assignmentEmbeddedWorkload
		Plan, WAL controllerEndpointPin
		Policy    *controllerEndpointPin `json:",omitempty"`
	}{embedded, planPin, walPin, policyPin})
	if err != nil {
		installed.close()
		return nil, err
	}
	installed.pin = controllerEndpointPin{Target: target, WorkloadComponentID: owner.WorkloadComponentID,
		EmbeddedBinding: fmt.Sprintf("sha256:%x", sha256.Sum256(material))}
	return installed, nil
}

func (cfg assignmentControllerConfig) embeddedWorkloadRegistryMaterials(embedded *assignmentEmbeddedWorkload) []string {
	federation := cfg.Iori.FederatedCredential
	paths := []string{cfg.configFile, cfg.StateDirectory, federation.Issuance.CAFile, federation.JWKS.CAFile,
		federation.Kubernetes.CAFile, federation.Kubernetes.TokenFile, embedded.KubernetesTokenFile,
		embedded.Database.DSNFile, embedded.Database.CAFile, embedded.Signer.SeedFile}
	peers := []MTLS{cfg.Iori.Connection.TLS, embedded.WAL.Owner.TLS, embedded.PlanOwner.TLS}
	if plan := embedded.LocalPlan; plan != nil {
		paths = append(paths, plan.Database.DSNFile, plan.Database.CAFile, plan.Material.Kubernetes.ReadTokenFile,
			plan.Material.Kubernetes.CAFile)
		if preparation := plan.Preparation; preparation != nil {
			paths = append(paths, preparation.ProtectedOwnerCAFile)
			peers = append(peers, preparation.PolicyOwner.TLS)
			if db := preparation.DatabaseOwner; db != nil {
				peers = append(peers, db.TLS)
			}
		}
	}
	if cfg.AccountTemplate != nil && cfg.AccountTemplate.InstallationWorkload != nil {
		workload := cfg.AccountTemplate.InstallationWorkload
		paths = append(paths, workload.IdentityTokenFile, workload.DeploymentTokenFile)
		if admission := workload.NativeAdmission; admission != nil {
			paths = append(paths, admission.Listen.CertificateFile, admission.Listen.KeyFile)
		}
		if status := workload.OrdinaryStatus; status != nil {
			peers = append(peers, status.Observer.TLS, status.Readback.TLS)
		}
	}
	if audit := cfg.DatabaseOrderAudit; audit != nil {
		paths = append(paths, audit.AuditFile)
		peers = append(peers, audit.Owner.TLS)
	}
	return registryMaterialTLS(paths, peers...)
}

func (cfg assignmentControllerConfig) embeddedWorkloadOwner(env assignmentControllerEnvironment, owner assignmentControllerOwner,
	transport controllerclient.Config, installed *loadedAssignmentEmbeddedWorkload, credential kubeobserve.CredentialProvider,
	updates *nativeUpdateRegistry,
) (*workloadeffectapi.LocalControl, error) {
	return cfg.bindEmbeddedWorkloadOwner(env, owner, transport, installed, credential, updates, nil)
}

func (cfg assignmentControllerConfig) bindEmbeddedWorkloadOwner(env assignmentControllerEnvironment, owner assignmentControllerOwner,
	transport controllerclient.Config, installed *loadedAssignmentEmbeddedWorkload, credential kubeobserve.CredentialProvider,
	updates *nativeUpdateRegistry, preparation *assignmentWorkloadPreparationHook,
) (*workloadeffectapi.LocalControl, error) {
	initial := env.InitialWorkloadSlot
	if initial == nil || installed == nil || len(env.Owners) != 1 || env.RoutedBootstrap != nil || len(env.OrdinaryStatus) != 0 ||
		!jwsv1.ValidID(env.Address.AccountID) || !jwsv1.ValidID(env.Address.ProjectID) ||
		!jwsv1.ValidApplicationID(env.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(env.Address.EnvironmentID) ||
		owner.TargetID != initial.TargetID || installed.pin.Target != (store.FenceTarget{Kind: owner.Kind, TargetID: owner.TargetID}) ||
		installed.pin.WorkloadComponentID != owner.WorkloadComponentID {
		return nil, errors.New("an embedded workload owner requires one exact initial ordinary workload slot")
	}
	if (preparation != nil) != (installed.local != nil && installed.local.preparation != nil) {
		return nil, errors.New("local plan preparation requires the installation workload publisher")
	}
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: owner.TargetID, Address: store.Address(env.Address), TargetID: owner.TargetID}
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: cfg.Iori.ControllerID, Address: env.Address, Target: installed.pin.Target}
	effect := installed.effect
	effect.Slot = effectSlot{AccountID: env.Address.AccountID, ProjectID: env.Address.ProjectID, ApplicationID: env.Address.ApplicationID,
		EnvironmentID: env.Address.EnvironmentID, ComponentID: owner.WorkloadComponentID, ClusterID: initial.ClusterID,
		DeploymentName: initial.DeploymentName, SelectorLabels: initial.SelectorLabels,
		NamespaceUID: string(initial.NamespaceUID), ServiceAccountUID: string(initial.ServiceAccountUID)}
	provisioned := workloadfence.Object{ClusterID: initial.ClusterID, Namespace: env.Address.AccountID,
		NamespaceUID: string(initial.NamespaceUID), Name: initial.DeploymentName}
	if err := deploymentrender.ValidateSlot(effect.rendererConfig(key, provisioned, nil, nil)); err != nil {
		return nil, err
	}
	if transport.AccountID != env.Address.AccountID {
		effect.ControllerHomeAccountID = transport.AccountID
	}
	bind := func(ctx context.Context, pair workloadfence.Pair) (workloadeffectapi.Owner, workloadeffectapi.Previewer, func(), error) {
		receipt, err := assignmentcontroller.ReadInitialSlotReceipt(cfg.StateDirectory, scope, owner.WorkloadComponentID, pair)
		if err != nil {
			return nil, nil, nil, err
		}
		if receipt.Object.ClusterID != initial.ClusterID || receipt.Object.Name != initial.DeploymentName ||
			receipt.Object.NamespaceUID != string(initial.NamespaceUID) || receipt.ServiceAccountUID != string(initial.ServiceAccountUID) {
			return nil, nil, nil, workloadfence.ErrUnavailable
		}
		targets, err := controllertarget.Open(controllertarget.Config(transport))
		if err != nil {
			return nil, nil, nil, err
		}
		bound := effect
		bound.Slot.NamespaceUID, bound.Slot.ServiceAccountUID, bound.Slot.DeploymentUID =
			receipt.Object.NamespaceUID, receipt.ServiceAccountUID, receipt.Object.UID
		bound.initialCreationMarker = receipt.Marker
		clients := workloadEffectClients{targets: targets, plans: installed.plans, wal: installed.wal, kubernetesCredential: credential}
		var planReader controllertarget.PlanReader
		if installed.local != nil {
			// The authority and physical owner reference each other. Publish
			// their capabilities only after the scoped reader is bound.
			clients.plans = embeddedPlanReaderFunc(func(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
				if planReader == nil {
					return nil, workloadfence.ErrUnavailable
				}
				return planReader.ReadWorkloadPlan(ctx, query)
			})
		}
		var renderer *deploymentrender.Renderer
		if preparation != nil {
			clients.bindRenderer = func(r *deploymentrender.Renderer) { renderer = r }
		}
		var updateOwner *nativeUpdateOwnerLease
		if updates != nil {
			updateOwner = updates.newOwner(nativeupdate.Slot{Object: receipt.Object, ApplicationID: env.Address.ApplicationID,
				ServiceAccountUID: receipt.ServiceAccountUID, CreationMarker: receipt.Marker, FieldManager: kubeobserve.WorkloadUpdateFieldManager})
			clients.beginUpdate = updateOwner.begin
		}
		local, authority, release, err := bound.openOwner(ctx, key, nil, clients, &pair)
		if err != nil {
			return nil, nil, nil, err
		}
		if preparation != nil {
			var prepare prepareOrdinaryWorkloadPlan
			planReader, prepare, err = installed.local.bindPreparation(local, owner.WorkloadComponentID,
				receipt.Object, receipt.ServiceAccountUID, renderer, targets, preparation.publish)
			if err != nil {
				release()
				return nil, nil, nil, err
			}
			preparation.bind(prepare)
			closeOwner := release
			release = func() {
				preparation.bind(nil)
				closeOwner()
			}
		} else if installed.local != nil {
			planReader, err = installed.local.bind(local, owner.WorkloadComponentID)
			if err != nil {
				release()
				return nil, nil, nil, err
			}
		}
		if updateOwner != nil {
			updateOwner.verify, updateOwner.release = local.VerifyPreparedUpdate, release
			release = updateOwner.close
		}
		return local, authority, release, nil
	}

	var localPlanTimeout time.Duration
	if preparation != nil {
		// One proof can consume the entire policy exchange budget. Leave
		// separate time for reservation, the fresh admission and native CAS.
		// The caller's deadline and the signed image expiry still take priority.
		localPlanTimeout = vaultprojection.WorkloadPlanPolicyTimeout + 3*min(cfg.Timeout.Value(), 3*time.Second)
	}
	return workloadeffectapi.NewLocal(workloadeffectapi.Config{
		ControllerID: scope.ControllerID, ComponentID: owner.WorkloadComponentID, Timeout: cfg.Timeout.Value(),
		LocalPlanTimeout: localPlanTimeout,
	}, key, bind)
}
