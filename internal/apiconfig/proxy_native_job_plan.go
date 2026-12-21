// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The plan service receives typed facts from the controller. The schema
// deliberately has no fields for a Kubernetes origin, CA or access token.
type proxyJobMaterial struct {
	ClusterID            string `json:"clusterId"`
	KanameOrigin         string `json:"kanameOrigin"`
	ProtectedOwnerOrigin string `json:"protectedOwnerOrigin"`
}

type proxyNativeJobPlanConfig struct {
	ControllerID            string                    `json:"controllerId"`
	ControllerHomeAccountID string                    `json:"controllerHomeAccountId"`
	ProfileID               string                    `json:"profileId"`
	ProfileDigest           string                    `json:"profileDigest"`
	KubernetesVersion       string                    `json:"kubernetesVersion"`
	ControllerSPKIFile      string                    `json:"controllerSpkiFile"`
	DeliveryReaderSPKIFile  string                    `json:"deliveryReaderSpkiFile"`
	Target                  ReadOwner                 `json:"target"`
	Database                Database                  `json:"database"`
	Material                proxyJobMaterial          `json:"material"`
	Registry                registryOwnerUpstream     `json:"registry"`
	Render                  protectedJobPlanRendering `json:"render"`
	Activation              NativeJobActivationConfig `json:"activation"`
	DeliveryCAFile          string                    `json:"deliveryCaFile"`
}

func (c *vaultProjectionOwnerConfig) installedJobProfileReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	if c.Proof != nil && c.Proof.NativeJobs != nil && c.Proof.NativeJobs.ProfileID == kindDeliveryProfile &&
		c.Proof.NativeJobs.Material.ClusterID == kindDeliveryCluster && c.NativeWorkloads != nil &&
		c.Proof.NativeJobs.Render.CarrierImage == c.NativeWorkloads.Render.CarrierImage {
		r.deliveryProfile(&c.Proof.NativeJobs.ProfileDigest, deliveryProfileInputs{carrierImage: c.NativeWorkloads.Render.CarrierImage})
	}
	return r
}

func (c vaultProjectionOwnerConfig) attachNativeJobPlans(ctx context.Context, fallback http.Handler, controllerSPKI, serverSPKI [sha256.Size]byte,
	readPolicy func(context.Context, *effectreadback.WorkloadPlan) (vaultprojection.WorkloadPlanPolicyEvidence, error),
) (http.Handler, func(), error) {
	cfg := c.Proof.NativeJobs
	budget := c.Timeout.Value()
	if c.InstallationID != "iori-mvp" || cfg == nil || cfg.KubernetesVersion != jobplatform.ProtectedKindJobTemplateKubernetesVersion ||
		cfg.Material.ClusterID != kindDeliveryCluster || c.NativeWorkloads == nil || c.NativeWorkloads.ClusterID != cfg.Material.ClusterID ||
		c.NativeWorkloads.SubjectTokenAudience != kindDeliveryAudience || !workloaddelivery.ValidSubjectTokenAudience(cfg.Material.KanameOrigin) ||
		!jwsv1.ValidID(cfg.ProfileID) || !workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) ||
		!validMaterialPath(cfg.ControllerSPKIFile) || !validMaterialPath(cfg.DeliveryReaderSPKIFile) || !validMaterialPath(cfg.DeliveryCAFile) ||
		cfg.Render.PodCreator != kubeobserve.NativeJobPodCreator ||
		cfg.Render.PodCreatorUID != cfg.Activation.PodCreatorUID || cfg.Database.DSNFile == c.Database.DSNFile ||
		cfg.Database.DSNFile == cfg.Activation.Database.DSNFile ||
		cfg.Material.ProtectedOwnerOrigin != "https://iori-workload-delivery-owner.prt-iori.svc.cluster.local" {
		return nil, nil, errors.New("native Job plan authority requires separate SQL roles and installed Kubernetes and OpenBao identities")
	}
	deliverySPKI, err := databaseProjectedPin(cfg.DeliveryReaderSPKIFile)
	if err != nil || controllerSPKI == deliverySPKI || readPolicy == nil {
		return nil, nil, errors.New("native Job plan authority requires a separate delivery public key pin")
	}
	apiSPKI, err := databaseProjectedPin(filepath.Join(installedPublicPinsMount, publicPinAPICaller))
	if err != nil || apiSPKI == controllerSPKI || apiSPKI == deliverySPKI {
		return nil, nil, errors.New("native Job migration approval requires a separate API public key pin")
	}
	deliveryCA, err := readMaterial(cfg.DeliveryCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, nil, err
	}
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(deliveryCA); err != nil {
		return nil, nil, err
	}
	deliveryCADigest := fmt.Sprintf("sha256:%x", sha256.Sum256(deliveryCA))
	transport, err := loadWorkloadOwnerTransport(cfg.Target, budget)
	if err != nil {
		return nil, nil, err
	}
	targets, err := vaultgrant.NewJobTargetClient(transport, c.InstallationID, c.Vault.ProfileDigest, "native-jobs")
	if err != nil {
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	materials := []string{cfg.Database.DSNFile, cfg.Activation.Database.DSNFile, c.Database.DSNFile,
		cfg.DeliveryCAFile, c.Proof.Listen.KeyFile, c.Proof.SigningKey.SeedFile}
	images, err := cfg.Registry.open(budget, registryMaterialTLS(materials, cfg.Target.TLS, c.WAL.Owner.TLS, cfg.Activation.WAL.Owner.TLS)...)
	if err != nil {
		return nil, nil, err
	}
	cleanups := []func(){images.Close}
	keep := false
	closeAll := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	defer func() {
		if !keep {
			closeAll()
		}
	}()
	observations, observationHandler, err := cfg.Activation.observationAPI(ctx, controllerSPKI)
	if err != nil {
		return nil, nil, err
	}
	if _, err := bindProxyJobFacts(ctx, cfg.Activation.PodCreatorUID, serverSPKI, observations); err != nil {
		return nil, nil, err
	}
	activation, err := cfg.Activation.open(startup, observations.admission)
	if err != nil {
		return nil, nil, err
	}
	cleanups = append(cleanups, activation.Close)
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	conn := database.ConnConfig
	if conn.User != "iori_job_plan" || conn.Database != "iori" || conn.Password != "" || len(conn.Fallbacks) != 0 || conn.TLSConfig == nil ||
		len(conn.TLSConfig.Certificates) != 1 || conn.TLSConfig.Certificates[0].PrivateKey == nil {
		return nil, nil, errors.New("native Job plan authority requires the dedicated mTLS plan login")
	}
	wal, err := c.WAL.load(c.InstallationID)
	if err != nil {
		return nil, nil, err
	}
	plans, err := workloadplans.OpenJobPostgresStore(startup, database, wal)
	if err != nil {
		return nil, nil, err
	}
	cleanups = append(cleanups, plans.Close)
	activationRoute, err := jobeffectapi.NewNativeActivationHandler(jobeffectapi.NativeActivationConfig{
		InstallationID: c.InstallationID, ClusterID: cfg.Material.ClusterID, OwnerID: "native-jobs", TargetID: "native-jobs",
		ControllerID: cfg.ControllerID, PeerURI: installationControllerProxyURI, Timeout: budget,
		ReadMigrationApproval: func(ctx context.Context, query jobeffectapi.NativeActivationQuery) (time.Time, error) {
			return readNativeJobActivationApproval(ctx, plans.ReadJobMigrationApproval, query)
		},
	}, targets, activation)
	if err != nil {
		return nil, nil, err
	}
	read, publish, err := jobplatform.NewInstalledJobPlanOwner(jobplatform.InstalledJobPlanOwnerConfig{
		ControllerID: cfg.ControllerID, ControllerHomeAccountID: cfg.ControllerHomeAccountID,
		ReaderURI: installationControllerProxyURI, PublisherURI: installationControllerProxyURI, DeliveryReaderURIs: []string{installationProxyInternalURI},
		KubernetesVersion: cfg.KubernetesVersion, VerifyKubernetesVersion: observations.version,
		Timeout: budget, Plans: plans, MigrationApprovals: plans,
		ReadRetainedIdentity: observations.identity,
		Resolve: func(ctx context.Context, selection jobplatform.InstalledJobPlanSelection) (jobplatform.InstalledJobPlanScope, error) {
			var empty jobplatform.InstalledJobPlanScope
			scope, component := selection.Scope, selection.ComponentID
			target, err := targets.ReadJobTarget(ctx, scope.Address)
			if err != nil {
				return empty, err
			}
			components := target.GetCurrent().GetSpec().GetComponents()
			federation := target.GetLiveWorkloadIdentity()
			if len(components) != 1 || components[0].GetComponentId() != component || federation.GetClusterId() != cfg.Material.ClusterID ||
				!ids.IsValid(federation.GetServiceAccountId(), "sva") || !ids.IsValid(federation.GetClientId(), "soc") {
				return empty, jobledger.ErrDenied
			}
			identity, err := observations.identity(ctx, scope.Address.AccountID, scope.Address.ApplicationID)
			if err != nil {
				return empty, err
			}
			bound := installedJobDefinitionTarget{targets: targets, native: observations, identity: identity, federation: federation,
				address: scope.Address, controller: cfg.ControllerID, home: cfg.ControllerHomeAccountID}
			definitions, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{Scope: scope,
				ControllerID: cfg.ControllerID, ControllerHomeAccountID: cfg.ControllerHomeAccountID, InitialJobComponent: component,
				ClusterID: identity.ClusterID, NamespaceUID: string(identity.NamespaceUID), Targets: bound})
			if err != nil {
				return empty, err
			}
			pins := workloadplanapproval.DeliveryMaterialPins{
				InstallationID: c.InstallationID, Address: scope.Address, Target: store.FenceTarget{Kind: "jobs", TargetID: scope.TargetID},
				Identity: identity, ComponentID: component, ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest,
				SubjectID: "service_account:" + federation.GetServiceAccountId(), ClientID: federation.GetClientId(),
				KanameOrigin: cfg.Material.KanameOrigin, FederationTokenAudience: cfg.Material.KanameOrigin,
				SubjectTokenAudience: c.NativeWorkloads.SubjectTokenAudience, VaultAudience: federation.GetAudience(),
				Vault:       vaultkv.Endpoint{Origin: c.Vault.Origin, KVMount: c.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth},
				OwnerOrigin: cfg.Material.ProtectedOwnerOrigin, OwnerCADigest: deliveryCADigest, OwnerCA: deliveryCA,
			}
			render, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{
				Scope: scope, ComponentID: component, ControllerID: cfg.ControllerID, ClusterID: identity.ClusterID,
				NamespaceUID: string(identity.NamespaceUID), ServiceAccountUID: string(identity.ServiceAccountUID),
				PodCreator: cfg.Render.PodCreator, PodCreatorUID: cfg.Render.PodCreatorUID, CarrierImage: cfg.Render.CarrierImage,
				RuntimeClassName: cfg.Render.RuntimeClassName, RunAsUser: cfg.Render.RunAsUser, RunAsGroup: cfg.Render.RunAsGroup,
				Labels: map[string]string{assignmentWorkloadEnvironmentLabel: scope.Address.EnvironmentID}, ImageSource: images,
			})
			if err != nil {
				return empty, err
			}
			return jobplatform.InstalledJobPlanScope{Identity: identity, Definitions: definitions, Renderer: render,
				Material: func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
					if plan == nil || plan.ProfileID != cfg.ProfileID || plan.ProfileDigest != cfg.ProfileDigest ||
						plan.VaultAudience != federation.GetAudience() {
						return false, nil
					}
					if _, valid := workloadPlanPaths(plan, c.Vault.KVMount); !valid {
						return false, nil
					}
					_, direct, err := workloadplanapproval.RebuildDeliveryMaterial(pins, plan)
					if err != nil {
						return false, nil
					}
					ok, err := observations.material(ctx, identity, direct.MaterialDigest)
					if err != nil || !ok {
						return false, err
					}
					policy, err := readPolicy(ctx, plan)
					return err == nil && policy.ScopedDigest == plan.ACLDigest && ctx.Err() == nil, err
				}}, nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	keep = true
	pins := nativeJobPlanPeerPins{controller: controllerSPKI, delivery: deliverySPKI, api: apiSPKI}
	operations := pins.handler(fallback, read, publish, activationRoute)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == jobObservationPath {
			observationHandler.ServeHTTP(w, r)
			return
		}
		operations.ServeHTTP(w, r)
	}), closeAll, nil
}

func readNativeJobActivationApproval(ctx context.Context, read installedJobMigrationApprovalReader,
	query jobeffectapi.NativeActivationQuery,
) (time.Time, error) {
	target := workloadplans.JobMigrationApprovalTarget{Selection: workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key},
		DefinitionDigest: query.DefinitionDigest}
	evidence, err := read(ctx, target)
	if err != nil {
		return time.Time{}, err
	}
	if evidence.Selection != query.MigrationApproval {
		return time.Time{}, jobledger.ErrDenied
	}
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(evidence.Selection, evidence.Receipt)
	if err != nil {
		return time.Time{}, jobledger.ErrDenied
	}
	job := receipt.Approval.Target.Job
	if job.Gate != query.Gate || job.Key != query.Key || job.DefinitionDigest != query.DefinitionDigest {
		return time.Time{}, jobledger.ErrDenied
	}
	return receipt.Approval.ExpiresAt, nil
}

type nativeJobPlanPeerPins struct {
	controller, delivery, api [sha256.Size]byte
}

func (pins nativeJobPlanPeerPins) handler(fallback, read, publish, activate http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case jobplatform.ProtectedPlanPath, jobplatform.NativeJobAdmissionPlanPath, jobplatform.NativeJobMigrationApprovalReadPath:
			servePinnedJobPeer(w, r, pins.controller, read)
		case jobplatform.NativeJobMigrationApprovalWritePath:
			servePinnedJobPeer(w, r, pins.api, read)
		case jobplatform.ProtectedJobDeliveryPath:
			servePinnedJobPeer(w, r, pins.delivery, read)
		case jobplatform.ProtectedPlanPublishPath:
			servePinnedJobPeer(w, r, pins.controller, publish)
		case jobeffectapi.NativeActivationPath:
			servePinnedJobPeer(w, r, pins.controller, activate)
		default:
			fallback.ServeHTTP(w, r)
		}
	})
}

func servePinnedJobPeer(w http.ResponseWriter, r *http.Request, pin [sha256.Size]byte, route http.Handler) {
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
		sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	route.ServeHTTP(w, r)
}

type installedJobDefinitionTarget struct {
	targets          *vaultgrant.JobTargetClient
	native           vaultprojection.WorkloadIdentityReader
	identity         kubeobserve.ProfileIdentityQuery
	federation       *ioriv1.LiveWorkloadIdentity
	address          store.Address
	controller, home string
}

func (b installedJobDefinitionTarget) BoundController() (string, string) { return b.controller, b.home }

func (b installedJobDefinitionTarget) GetTarget(ctx context.Context, env string) (*ioriv1.ControllerTarget, error) {
	if env != b.address.EnvironmentID {
		return nil, jobledger.ErrDenied
	}
	target, err := b.targets.ReadJobTarget(ctx, b.address)
	if err != nil {
		return nil, err
	}
	if !proto.Equal(target.GetLiveWorkloadIdentity(), b.federation) {
		return nil, jobledger.ErrStale
	}
	if b.native != nil {
		if err := b.native.Check(ctx, b.identity); err != nil {
			return nil, err
		}
	}
	return target, nil
}
