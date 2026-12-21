// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

type assignmentInstallationNativeJob struct {
	AdmissionCAFile      string    `json:"admissionCaFile"`
	KubernetesVersion    string    `json:"kubernetesVersion"`
	Database             Database  `json:"database"`
	PlanOwner            ReadOwner `json:"planOwner"`
	PlanOwnerCertificate string    `json:"planOwnerCertificateFile"`
	PodCreatorUID        string    `json:"podCreatorUid"`
}

type installedJobTargetReader struct {
	targets          workloadfederation.ActiveTargetReader
	kubernetes       *kubeobserve.ProfileIdentityReader
	identity         kubeobserve.ProfileIdentityQuery
	controller, home string
	environment      string
	released         atomic.Bool
}

func (t *installedJobTargetReader) BoundController() (string, string) { return t.controller, t.home }

func (t *installedJobTargetReader) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if t.released.Load() || environment != t.environment {
		return nil, jobledger.ErrDenied
	}
	target, err := t.targets.GetTarget(ctx, environment)
	if err != nil {
		return nil, err
	}
	if err := t.kubernetes.Check(ctx, t.identity); err != nil {
		return nil, err
	}
	if t.released.Load() || ctx.Err() != nil {
		return nil, jobledger.ErrStale
	}
	return target, nil
}

func (w *loadedAssignmentInstallationWorkload) openInstallationNativeJobs(ctx context.Context, cfg assignmentControllerConfig,
	transport controllerclient.Config, targets workloadfederation.ActiveTargetReader, provisioner *kubeobserve.WorkloadIdentityProvisioner,
) (*assignmentcontroller.InstallationJobOwner, error) {
	job := w.config.Job.Native
	render := w.embedded.effect.Render
	if ctx == nil || cfg.InstallationID != "iori-mvp" || w.config.ClusterID != "iori-kind" || w.config.NativeAdmission == nil ||
		w.embedded.local == nil || w.embedded.local.preparation == nil || w.config.Job.TargetID != "native-jobs" ||
		w.embedded.wal == nil || targets == nil || provisioner == nil ||
		!ids.IsValid(transport.ControllerID, "sva") || !ids.IsValid(transport.AccountID, "acc") ||
		transport.ControllerID != cfg.Iori.ControllerID || transport.AccountID != cfg.Iori.AccountID ||
		!jwsv1.ValidJTI(job.PodCreatorUID) || !render.ReadOnlyRootFilesystem ||
		job.Database.DSNFile == w.embedded.effect.Database.DSNFile || !validMaterialPath(job.PlanOwnerCertificate) {
		return nil, errors.New("native Job setup requires the installed identity, admission, protected delivery and separate Job ledger")
	}
	const signerPath = "/var/run/iori/openbao-keys/job-owner.seed"
	barrier, signing, err := loadEffectProofTrust(cfg.Proofs, effectSigner{Issuer: "iori-job-owner", KeyID: "v1", SeedFile: signerPath},
		FenceScope{Kind: "jobs", TargetID: "native-jobs", Mechanism: jobledger.FenceMechanism}, "Job")
	if err != nil {
		return nil, err
	}
	planOwner, pin, err := loadV2ControllerEndpoint(job.PlanOwner, min(cfg.Timeout.Value(), 3*time.Second))
	if err != nil {
		return nil, err
	}
	if !installedProxyEndpoint(pin.Origin, pin.PeerURI, installationProxyPolicyOrigin) || pin.ClientURI != installationControllerProxyURI {
		return nil, errors.New("native Job plans require the installed controller to proxy TLS route")
	}
	planOwner.PeerSPKISHA256, err = nativeJobServerPin(job.PlanOwnerCertificate, planOwner)
	if err != nil {
		return nil, errors.New("native Job plans require the projected proxy public key pin")
	}
	readClient, writeClient, activation, err := openInstalledJobPlanClients(planOwner)
	if err != nil {
		return nil, err
	}
	cleanups := []func(){readClient.Close, writeClient.Close}
	closeAll := sync.OnceFunc(func() {
		for index := len(cleanups) - 1; index >= 0; index-- {
			cleanups[index]()
		}
	})
	keep := false
	defer func() {
		if !keep {
			closeAll()
		}
	}()
	policyTransport := planOwner
	policyTransport.Timeout = vaultprojection.WorkloadPlanPolicyTimeout
	policy, err := vaultprojection.NewInstalledWorkloadPlanPolicyClient(policyTransport)
	if err != nil {
		return nil, err
	}
	database, err := job.Database.Load()
	if err != nil {
		return nil, err
	}
	conn := database.ConnConfig
	if conn.User != "iori_job_ledger" || conn.Database != "iori" || conn.Password != "" || len(conn.Fallbacks) != 0 ||
		conn.TLSConfig == nil || len(conn.TLSConfig.Certificates) != 1 || conn.TLSConfig.Certificates[0].PrivateKey == nil {
		return nil, errors.New("native Job controller requires the dedicated PostgreSQL mTLS ledger role")
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ledger, err := jobledger.OpenPodAdmissionPostgres(startup, database, w.embedded.wal)
	if err != nil {
		return nil, err
	}
	cleanups = append(cleanups, ledger.Shutdown)
	materials := append([]string{signerPath, job.Database.DSNFile, job.Database.CAFile, job.PlanOwnerCertificate}, w.embedded.effect.registryMaterials...)
	registry, err := w.embedded.effect.Registry.open(min(cfg.Timeout.Value(), 3*time.Second), registryMaterialTLS(materials, job.PlanOwner.TLS)...)
	if err != nil {
		return nil, err
	}
	cleanups = append(cleanups, registry.Close)
	kubernetes, err := kubeobserve.NewProfileIdentityReader(w.identity)
	if err != nil {
		return nil, err
	}
	writeConfig := w.identity
	writeConfig.Credentials = w.effectCredential
	writer, err := kubeobserve.NewProfileIdentityReader(writeConfig)
	if err != nil {
		return nil, err
	}
	binding, err := installedJobOwnerBinding(pin, planOwner.PeerSPKISHA256, job.PodCreatorUID, render)
	if err != nil {
		return nil, err
	}
	runtime := installedNativeJobRuntime{config: w, targets: targets, controller: transport.ControllerID, home: transport.AccountID,
		provisioner: provisioner, kubernetes: kubernetes, materialWriter: writer, rendererImageSource: registry,
		readPlans: readClient, publishPlans: writeClient, policy: policy, activation: activation, ledger: ledger, planOwner: planOwner,
		barrier: barrier, signer: signing, budget: cfg.Timeout.Value(), creatorUID: job.PodCreatorUID}
	stopObserving, err := job.startObserving(ctx, planOwner, w.identity, kubernetes)
	if err != nil {
		return nil, err
	}
	cleanups = append(cleanups, stopObserving)
	keep = true
	w.closeNativeJobs = closeAll
	w.nativeJobRuntime = &runtime
	return &assignmentcontroller.InstallationJobOwner{TargetID: "native-jobs", ClusterID: w.config.ClusterID,
		Binding: binding, Open: runtime.open}, nil
}

func openInstalledJobPlanClients(transport ownerhttp.Config) (*jobplatform.Client, *jobplatform.Client, *jobeffectapi.NativeActivationClient, error) {
	activation, err := jobeffectapi.NewNativeActivationClient(transport, "iori-kind")
	if err != nil {
		return nil, nil, nil, err
	}
	transport.RequestLimit, transport.ResponseLimit = 1<<20, 1<<20
	transport.Path = jobplatform.ProtectedPlanPath
	read, err := jobplatform.New(transport, true)
	if err != nil {
		return nil, nil, nil, err
	}
	transport.Path = jobplatform.ProtectedPlanPublishPath
	publish, err := jobplatform.New(transport, true)
	if err != nil {
		read.Close()
		return nil, nil, nil, err
	}
	return read, publish, activation, nil
}

func installedJobOwnerBinding(pin controllerEndpointPin, spki [sha256.Size]byte, creator string, render effectRendering) (string, error) {
	body, err := json.Marshal(struct {
		Endpoint   controllerEndpointPin
		ServerSPKI [sha256.Size]byte
		CreatorUID string
		Carrier    string
		Class      string
		User       int
		Group      int
	}{pin, spki, creator, render.CarrierImage, render.RuntimeClassName, render.RunAsUser, render.RunAsGroup})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(body)), nil
}

type installedNativeJobRuntime struct {
	config                     *loadedAssignmentInstallationWorkload
	targets                    workloadfederation.ActiveTargetReader
	controller, home           string
	provisioner                *kubeobserve.WorkloadIdentityProvisioner
	kubernetes, materialWriter *kubeobserve.ProfileIdentityReader
	rendererImageSource        deploymentrender.ImageSource
	readPlans, publishPlans    *jobplatform.Client
	planOwner                  ownerhttp.Config
	policy                     workloadplanapproval.PolicyReader
	activation                 *jobeffectapi.NativeActivationClient
	ledger                     *jobledger.Postgres
	barrier                    *fenceproof.Verifier
	signer                     *fenceproof.Signer
	budget                     time.Duration
	creatorUID                 string
}

func (r installedNativeJobRuntime) open(ctx context.Context, owner ownercontrol.Scope,
	hinted *ioriv1.ControllerTarget,
) (assignmentcontroller.InstallationJobSession, error) {
	var empty assignmentcontroller.InstallationJobSession
	address := store.Address(owner.Address)
	components := hinted.GetCurrent().GetSpec().GetComponents()
	if owner.InstallationID != "iori-mvp" || owner.Target != (store.FenceTarget{Kind: "jobs", TargetID: "native-jobs"}) ||
		owner.ControllerID != r.controller || address.AccountID == r.home || !ids.IsValid(address.AccountID, "acc") ||
		!ids.IsValid(address.ProjectID, "prj") || len(components) != 1 || components[0].GetKind() != "job" ||
		len(hinted.GetCurrent().GetSpec().GetDatabaseRequests()) != 0 {
		return empty, jobledger.ErrDenied
	}
	identity, err := r.provisioner.ReadConfirmed(ctx, address.AccountID, address.ApplicationID)
	if err != nil {
		return empty, err
	}
	reader := &installedJobTargetReader{targets: r.targets, kubernetes: r.kubernetes, identity: identity,
		controller: r.controller, home: r.home, environment: address.EnvironmentID}
	component := components[0].GetComponentId()
	scope := jobledger.Scope{InstallationID: owner.InstallationID, OwnerID: owner.Target.TargetID, TargetID: owner.Target.TargetID, Address: address}
	labels := map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID}
	backend, err := r.backend(identity.AccountID, identity.NamespaceUID, labels)
	if err != nil {
		return empty, err
	}
	authority, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{Scope: scope, ControllerID: r.controller,
		ControllerHomeAccountID: r.home, InitialJobComponent: component, ClusterID: identity.ClusterID,
		NamespaceUID: string(identity.NamespaceUID), Targets: reader, Barrier: r.barrier, ClosedFences: r.ledger, Plans: r.readPlans})
	if err != nil {
		return empty, err
	}
	control, err := jobledger.NewOwner(scope, r.ledger, backend, authority)
	if err != nil {
		return empty, err
	}
	control, err = r.withTerminalReadback(control, identity, labels)
	if err != nil {
		return empty, err
	}
	local, err := jobeffectapi.NewLocalControl(jobeffectapi.Config{Scope: scope, ControllerID: r.controller, Signer: r.signer, Timeout: r.budget}, control)
	if err != nil {
		return empty, err
	}
	var prepared *atomic.Pointer[installedJobStartApproval]
	if components[0].GetDatabaseMigration() != nil {
		prepared = new(atomic.Pointer[installedJobStartApproval])
		local, err = local.WithStartDeadline(func(gate jobledger.Gate, key jobledger.Key, definition string) (time.Time, error) {
			return prepared.Load().deadline(gate, key, definition)
		})
		if err != nil {
			return empty, err
		}
	}
	render := r.config.embedded.effect.Render
	renderer, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{Scope: scope, ComponentID: component,
		ControllerID: r.controller, ClusterID: identity.ClusterID, NamespaceUID: string(identity.NamespaceUID),
		ServiceAccountUID: string(identity.ServiceAccountUID), PodCreator: kubeobserve.NativeJobPodCreator, PodCreatorUID: r.creatorUID,
		CarrierImage: render.CarrierImage, RuntimeClassName: render.RuntimeClassName, Labels: labels,
		RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup), ImageSource: r.rendererImageSource})
	if err != nil {
		return empty, err
	}
	prepare := func(ctx context.Context, target *ioriv1.ControllerTarget) error {
		if prepared != nil {
			prepared.Store(nil)
		}
		return r.prepare(ctx, identity, authority, renderer, component, target, prepared)
	}
	material := fmt.Sprintf("iori/installation-job-identity/v1\x00%s\x00%s\x00%s", identity.ClusterID, identity.NamespaceUID, identity.ServiceAccountUID)
	return assignmentcontroller.InstallationJobSession{
		Transport: local, Prepare: prepare, Release: func() { reader.released.Store(true) },
		Binding: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material))),
	}, nil
}

func (r installedNativeJobRuntime) withTerminalReadback(control *jobledger.Owner, identity kubeobserve.ProfileIdentityQuery,
	labels map[string]string,
) (*jobledger.Owner, error) {
	native := r.config.identity
	jobs, err := kubeobserve.NewJobReader(kubeobserve.JobConfig{
		Config: kubeobserve.Config{Origin: native.Origin, RootCAs: native.RootCAs, Namespace: identity.AccountID,
			MatchLabels: labels, Credentials: r.config.effectCredential, Timeout: min(r.budget, 3*time.Second)},
		NamespaceUID: identity.NamespaceUID, CommandMarkerAnnotation: kubeobserve.JobCommandAnnotation,
	})
	if err != nil {
		return nil, err
	}
	return control.WithTerminalReadback(jobs, func(ctx context.Context, ticket jobledger.Ticket) error {
		record, err := r.readPlans.ReadRetainedJobPlan(ctx, ticket)
		if err != nil {
			return err
		}
		profile, _, err := record.DecodeDeliveryProfile()
		if err != nil || profile.ServiceAccountUID != string(identity.ServiceAccountUID) || ctx.Err() != nil {
			return jobledger.ErrUnavailable
		}
		return nil
	})
}

func (r installedNativeJobRuntime) backend(namespace string, uid kubeobserve.UID, labels map[string]string) (*jobledger.KubernetesBackend, error) {
	native := r.config.identity
	return jobledger.NewKubernetesBackend(native.ClusterID, kubeobserve.JobArbiterConfig{
		Config: kubeobserve.Config{Origin: native.Origin, RootCAs: native.RootCAs, Namespace: namespace,
			MatchLabels: labels, Credentials: r.config.effectCredential, Timeout: r.budget},
		NamespaceUID: uid, SentinelImage: r.config.config.DormantImage,
	})
}

func (r installedNativeJobRuntime) prepare(ctx context.Context, identity kubeobserve.ProfileIdentityQuery,
	authority *controllertarget.JobAuthority, renderer *deploymentrender.JobRenderer, component string, hinted *ioriv1.ControllerTarget,
	prepared *atomic.Pointer[installedJobStartApproval],
) error {
	query, err := authority.ReadCurrentJobDefinition(ctx, component)
	if err != nil {
		return err
	}
	summary := hinted.GetTarget()
	if summary.GetMode() != "active" || hinted.GetPlanState() != "usable" ||
		summary.GetGeneration() != query.Gate.Pair.Generation || summary.GetRevision() != query.Gate.Pair.Revision ||
		hinted.GetProtectedTargetsDigest() != query.Gate.Pair.TargetsDigest || !proto.Equal(hinted.GetCurrent(), query.Current) ||
		!proto.Equal(hinted.GetLiveWorkloadIdentity(), query.Federation) {
		return jobledger.ErrStale
	}
	slot := jobledger.Slot{ClusterID: identity.ClusterID, Namespace: identity.AccountID, NamespaceUID: string(identity.NamespaceUID), Name: jobledger.JobName(query.Key)}
	confirmGate := func(ctx context.Context) error {
		live, err := authority.ReadOpenActivation(ctx, query.Gate)
		if err != nil {
			return err
		}
		local, err := r.ledger.ReadOpenActivation(ctx, query.Gate)
		if err != nil || live != local {
			return jobledger.ErrStale
		}
		return ctx.Err()
	}
	if err := confirmGate(ctx); err != nil {
		return err
	}
	componentSpec := installedJobComponent(query)
	if componentSpec == nil || (componentSpec.GetDatabaseMigration() != nil) != (prepared != nil) {
		return jobledger.ErrStale
	}
	var migration *installedJobMigrationApproval
	var preparation *workloadplanapproval.JobMigrationApproval
	if componentSpec.GetDatabaseMigration() != nil {
		key, approvals, err := openInstalledJobMigrationApprovalReader(r.planOwner)
		if err != nil {
			return err
		}
		defer approvals.Close()
		migration, err = newInstalledJobMigrationApproval(ctx, query, key, approvals.ReadJobMigrationApproval,
			authority, r.config.readAssignmentMigrationDatabase, confirmGate)
		if err != nil {
			return err
		}
		preparation = &migration.preparation
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, migration.receipt.Approval.ExpiresAt)
		defer cancel()
	}
	local := r.config.embedded.local
	material := local.preparation.material
	material.Identity, material.ComponentID, material.ProfileID, material.DatabaseMounts = identity, component, local.profile, nil
	scope := query.Gate.Scope
	material.Key = workloadfence.Key{InstallationID: scope.InstallationID, OwnerID: scope.OwnerID, TargetID: scope.TargetID, Address: scope.Address}
	material.SubjectID = "service_account:" + query.Federation.GetServiceAccountId()
	material.ClientID = query.Federation.GetClientId()
	factory, err := workloadplanapproval.NewJobMaterialFactory(material, renderer)
	if err != nil {
		return err
	}
	preparer, err := workloadplanapproval.NewJobPreparer(workloadplanapproval.JobPreparationConfig{
		Migration: preparation, Definitions: authority, Material: factory, Policy: r.policy, Plans: r.publishPlans,
		Write: func(ctx context.Context, definition controllertarget.JobPlanQuery, digest string,
			cm workloadplanapproval.DeliveryConfigMap, authorize func(context.Context) error,
		) error {
			if r.config.materialCreates == nil {
				return jobledger.ErrUnavailable
			}
			return r.materialWriter.EnsureJobDeliveryMaterialWithAdmission(ctx, identity, cm.Metadata.Name, digest,
				[]byte(cm.Data[workloaddelivery.ConfigFileName]), []byte(cm.Data[workloaddelivery.OwnerCAFileName]),
				definition.Key.RunKey, definition.DefinitionDigest, func(ctx context.Context, prepared kubeobserve.PreparedDeliveryMaterialCreate) (func(), error) {
					return r.config.materialCreates.BeginJob(ctx, prepared, func(ctx context.Context) error {
						if err := confirmGate(ctx); err != nil {
							return err
						}
						return authorize(ctx)
					})
				})
		},
	})
	if err != nil {
		return err
	}
	if err := preparer.Prepare(ctx, query); err != nil {
		return err
	}
	receipt, err := activatePreparedNativeJob(ctx, query, slot.NamespaceUID, migration, r.activation.Activate)
	if err != nil {
		return err
	}
	if receipt.Admission.CreatorUID != r.creatorUID {
		return jobledger.ErrDenied
	}
	if err := r.materialWriter.EnsureNativeJobWriter(ctx, identity, func(ctx context.Context) error {
		if err := r.ledger.CheckPodAdmissionActivation(ctx, scope, slot, receipt.ID, receipt.Admission.ProfileDigest); err != nil {
			return err
		}
		return confirmGate(ctx)
	}); err != nil {
		return err
	}
	if migration != nil {
		prepared.Store(&installedJobStartApproval{target: migration.target, expiresAt: migration.receipt.Approval.ExpiresAt})
	}
	return nil
}
