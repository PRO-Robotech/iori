// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type nativeVaultWorkloadObservation struct {
	WorkloadFenceConfigFile string                      `json:"workloadFenceConfigFile,omitempty"`
	VaultProfileDigest      string                      `json:"vaultProfileDigest"`
	TargetID                string                      `json:"targetId"`
	Kubernetes              workloadKubernetesReader    `json:"kubernetes"`
	PlanDatabase            Database                    `json:"planDatabase"`
	WAL                     WALConfig                   `json:"wal"`
	WitnessPublicKey        string                      `json:"witnessPublicKey"`
	Fence                   ReadOwner                   `json:"fence"`
	Target                  ReadOwner                   `json:"target"`
	Projection              ReadOwner                   `json:"projection"`
	SubjectTokenAudience    string                      `json:"subjectTokenAudience"`
	DeliveryOrigin          string                      `json:"deliveryOrigin"`
	DeliveryCAFile          string                      `json:"deliveryCaFile"`
	Render                  effectRendering             `json:"render"`
	Registry                registryOwnerUpstream       `json:"registry"`
	DatabaseMounts          []string                    `json:"databaseMounts,omitempty"`
	Job                     *nativeJobObservationConfig `json:"job,omitempty"`
}

type nativeWorkloadObservation struct {
	config         nativeVaultWorkloadObservation
	installation   string
	cluster        string
	issuer         string
	vaultProfile   string
	profile        protectedObservationProfile
	endpoint       vaultkv.Endpoint
	timeout        time.Duration
	publicKey      ed25519.PublicKey
	deliveryCA     []byte
	kubernetesCA   *x509.CertPool
	workloadFacts  *workloadObservationClient
	materialReader *kubeobserve.ProfileIdentityReader
	plans          *workloadplans.PostgresDeploymentPodAdmissionReader
	fence          *effectreadback.WorkloadFenceClient
	target         ownerhttp.Config
	projection     *vaultprojection.WorkloadPlanPolicyClient
	images         *registry.OCIBackend
	jobs           *nativeJobObservation
}

func (cfg nativeVaultWorkloadObservation) registryMaterialFiles() []string {
	files := []string{cfg.Kubernetes.CAFile, cfg.Kubernetes.ReadTokenFile, cfg.DeliveryCAFile,
		cfg.PlanDatabase.DSNFile, cfg.PlanDatabase.CAFile, cfg.Render.VaultTLSCAFile}
	if cfg.Job != nil {
		files = append(files, cfg.Job.PodDatabase.DSNFile, cfg.Job.PodDatabase.CAFile, cfg.Job.ProxyCertificateFile)
	}
	return registryMaterialTLS(files,
		cfg.WAL.Owner.TLS, cfg.Fence.TLS, cfg.Target.TLS, cfg.Projection.TLS)
}

func (cfg nativeVaultWorkloadObservation) workloadSource(ctx context.Context, installation, cluster string) (*workloadObservationClient, error) {
	var fence *deploymentReadbackConfiguration
	if path := cfg.WorkloadFenceConfigFile; path != "" {
		if path != installedWorkloadFenceFile || cfg.Kubernetes != (workloadKubernetesReader{}) {
			return nil, workloadfence.ErrInvalid
		}
		installed, err := loadKubernetesReadbackConfiguration(path)
		if err != nil || installed.ControllerObservations == nil || installed.Fence == nil ||
			installed.InstallationID != installation || installed.TargetID != cfg.TargetID || installed.Fence.Install.ClusterID != cluster {
			return nil, workloadfence.ErrDenied
		}
		fence = &installed
	}
	return fence.bindWorkloadObservations(ctx, false)
}

func (cfg nativeVaultWorkloadObservation) open(ctx context.Context, installation, cluster, issuer string,
	profile protectedObservationProfile, endpoint vaultkv.Endpoint, budget time.Duration,
	reserved []string, identities []vaultRouteIdentity,
) (*nativeWorkloadObservation, error) {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(cluster) || !jwsv1.ValidID(cfg.TargetID) ||
		!jwsv1.ValidID(profile.ID) || !workloaddelivery.ValidMaterialDigest(profile.Digest) ||
		!workloaddelivery.ValidMaterialDigest(cfg.VaultProfileDigest) ||
		!workloaddelivery.ValidFederatedAudiences(cfg.SubjectTokenAudience, issuer, profile.VaultAudience) ||
		endpoint.AuthMode != vaultkv.AuthProtectedOAuth || endpoint.Validate() != nil ||
		!workloaddelivery.ValidDatabaseMounts(endpoint, cfg.DatabaseMounts) ||
		!exactHTTPSOrigin(cfg.DeliveryOrigin) || cfg.DeliveryOrigin == issuer || cfg.DeliveryOrigin == endpoint.Origin ||
		cfg.Render.VaultAgentImage != "" {
		return nil, errors.New("native workload observation requires installed cluster, delivery and Vault profile pins")
	}
	facts, err := cfg.workloadSource(ctx, installation, cluster)
	if err != nil {
		return nil, err
	}
	publicKey, err := decodeProofKey(cfg.WitnessPublicKey)
	if err != nil {
		return nil, err
	}
	deliveryCA, err := readMaterial(cfg.DeliveryCAFile, 1<<20, false)
	if err != nil {
		return nil, errors.New("could not read native workload delivery CA")
	}
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(deliveryCA); err != nil {
		return nil, errors.New("invalid native workload delivery CA")
	}
	var kubernetesCA *x509.CertPool
	var materialReader *kubeobserve.ProfileIdentityReader
	if facts == nil {
		kubernetesCA, err = LoadRoots(cfg.Kubernetes.CAFile)
		if err != nil {
			return nil, err
		}
		if !validMaterialPath(cfg.Kubernetes.ReadTokenFile) {
			return nil, errors.New("invalid native Kubernetes workload identity token path")
		}
		materialReader, err = kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
			ClusterID: cluster, Origin: cfg.Kubernetes.Origin, RootCAs: kubernetesCA, Timeout: budget,
			Credentials: effectTokenFile(cfg.Kubernetes.ReadTokenFile, true),
		})
		if err != nil {
			return nil, err
		}
	}
	peers := slices.Clone(reserved)
	for _, reader := range []struct {
		owner       ReadOwner
		proxyOrigin string
	}{
		{cfg.Fence, installationProxyFenceOrigin}, {cfg.Target, ""}, {cfg.Projection, installationProxyPolicyOrigin},
	} {
		owner := reader.owner
		shared := reader.proxyOrigin != "" && installedProxyEndpoint(owner.Origin, owner.PeerURI, reader.proxyOrigin)
		if !exactHTTPSOrigin(owner.Origin) || owner.Origin == endpoint.Origin ||
			(!shared && (owner.PeerURI == installationProxyServerURI || slices.Contains(peers, owner.PeerURI))) {
			return nil, errors.New("native workload observation requires exact independent reader peers")
		}
		peers = append(peers, owner.PeerURI)
	}
	identities = slices.Clone(identities)
	var fenceTransport, targetTransport, projectionTransport ownerhttp.Config
	for _, upstream := range []struct {
		owner ReadOwner
		out   *ownerhttp.Config
	}{
		{cfg.Fence, &fenceTransport}, {cfg.Target, &targetTransport}, {cfg.Projection, &projectionTransport},
	} {
		transport, err := loadWorkloadOwnerTransport(upstream.owner, budget, peers...)
		if err != nil {
			return nil, err
		}
		*upstream.out = transport
		identities = append(identities, vaultRouteIdentity{&upstream.out.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := componentRouteIdentities(peers, identities, fenceTransport, targetTransport, projectionTransport); err != nil {
		return nil, err
	}
	fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: installation, Target: store.FenceTarget{Kind: "workloads", TargetID: cfg.TargetID}, Owner: fenceTransport,
	})
	if err != nil {
		return nil, err
	}
	projectionTransport.Timeout = vaultprojection.WorkloadPlanPolicyTimeout
	projection, err := vaultprojection.NewWorkloadPlanPolicyClient(projectionTransport, installation)
	if err != nil {
		return nil, err
	}
	wal, err := cfg.WAL.load(installation)
	if err != nil {
		return nil, err
	}
	database, err := cfg.PlanDatabase.Load()
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	plans, err := workloadplans.OpenPostgresDeploymentPodAdmissionReader(startup, database, wal)
	if err != nil {
		return nil, err
	}
	images, err := cfg.Registry.open(budget, cfg.registryMaterialFiles()...)
	if err != nil {
		plans.Close()
		return nil, err
	}
	observation := &nativeWorkloadObservation{config: cfg, installation: installation, cluster: cluster, issuer: issuer, vaultProfile: cfg.VaultProfileDigest,
		profile: profile, endpoint: endpoint, timeout: budget, publicKey: publicKey, deliveryCA: deliveryCA, kubernetesCA: kubernetesCA,
		workloadFacts: facts, materialReader: materialReader, plans: plans, fence: fence, target: targetTransport, projection: projection, images: images}
	if err := observation.openJobObservation(ctx, projectionTransport); err != nil {
		observation.close()
		return nil, err
	}
	return observation, nil
}

func (o *nativeWorkloadObservation) close() {
	if o.jobs != nil {
		o.jobs.Close()
	}
	o.plans.Close()
	o.images.Close()
}

type nativeDeploymentRead struct {
	*nativeWorkloadObservation
	selection effectreadback.WorkloadProfileQuery
	witness   launchadmission.DeploymentPodWitness
	targets   *vaultgrant.WorkloadTargetClient
	factory   *workloadplanapproval.MaterialFactory
	renderer  *deploymentrender.Renderer
	key       workloadfence.Key
}

func (o *nativeWorkloadObservation) resolve(ctx context.Context, podUID string) (*nativeDeploymentRead, error) {
	record, err := o.plans.FindDeploymentPodAdmission(ctx, o.installation, o.cluster, podUID)
	if record == nil || err != nil {
		return nil, err
	}
	witness, err := launchadmission.VerifyDeploymentPodWitness(record.Data, o.publicKey)
	if err != nil {
		return nil, workloadfederation.ErrApprovalUnavailable
	}
	if !o.matchesWitness(record, witness, podUID) {
		return nil, nil
	}
	read, err := o.bind(record.Selection, witness)
	if err != nil {
		return nil, err
	}
	if target, err := read.readCurrent(ctx); target == nil || err != nil {
		return nil, err
	}
	return read, nil
}

func (o *nativeWorkloadObservation) matchesWitness(record *workloadplans.DeploymentPodAdmission, w launchadmission.DeploymentPodWitness, podUID string) bool {
	selection, q := record.Selection, w.Candidate.Query
	scope, address := selection.Scope, selection.Scope.Address
	return selection.InstallationID == o.installation && w.InstallationID == o.installation &&
		record.ClusterID == o.cluster && w.ClusterID == o.cluster && record.PodUID == podUID && w.Candidate.PodUID == podUID &&
		selection.Target.Kind == "workloads" && selection.Target.TargetID == o.config.TargetID && w.TargetID == o.config.TargetID &&
		selection.ProfileID == o.profile.ID && q.ProfileID == o.profile.ID && q.ProfileDigest == o.profile.Digest &&
		q.Namespace == address.AccountID && w.ProjectID == address.ProjectID && q.ServiceAccount == address.ApplicationID &&
		q.EnvironmentID == address.EnvironmentID && w.ComponentID == selection.ComponentID &&
		w.ProtectedTargetsDigest == scope.ProtectedTargetsDigest &&
		q.AssignmentGeneration == strconv.FormatInt(scope.AssignmentGeneration, 10) &&
		q.Revision == strconv.FormatInt(scope.SpecRevision, 10)
}

func (o *nativeWorkloadObservation) deliveryMaterialVerifier(key workloadfence.Key, object workloadfence.Object, sa kubeobserve.UID) (workloadplanapproval.MaterialVerifier, error) {
	if o.workloadFacts != nil {
		return o.workloadFacts.bind(key, object, sa)
	}
	if o.materialReader == nil {
		return nil, workloadfence.ErrUnavailable
	}
	return o.materialReader, nil
}

func (o *nativeWorkloadObservation) bind(selection effectreadback.WorkloadProfileQuery, w launchadmission.DeploymentPodWitness) (*nativeDeploymentRead, error) {
	address := selection.Scope.Address
	key := workloadfence.Key{InstallationID: o.installation, TargetID: o.config.TargetID, OwnerID: o.config.TargetID, Address: address}
	identity := vaultgrant.RuntimeBindingIdentity{AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: selection.ComponentID,
		ClusterID: o.cluster, NamespaceUID: w.NamespaceUID, ServiceAccountUID: w.ServiceAccountUID, ProfileID: o.profile.ID,
		ProfileDigest: o.profile.Digest, SubjectID: "service_account:" + w.KanameServiceAccountID, ClientID: w.KanameClientID}
	targets, err := vaultgrant.NewWorkloadTargetClient(o.target, o.installation, o.vaultProfile, identity, key.TargetID)
	if err != nil {
		return nil, err
	}
	effect := workloadEffectConfiguration{Render: o.config.Render, Slot: effectSlot{ComponentID: identity.ComponentID,
		ServiceAccountUID: identity.ServiceAccountUID, SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID}}}
	object := workloadfence.Object{ClusterID: o.cluster, Namespace: address.AccountID, NamespaceUID: w.NamespaceUID,
		Name: address.EnvironmentID, UID: w.DeploymentUID}
	renderer, err := deploymentrender.New(effect.rendererConfig(key, object, o.images, nil))
	if err != nil {
		return nil, err
	}
	reader, err := o.deliveryMaterialVerifier(key, object, kubeobserve.UID(w.ServiceAccountUID))
	if err != nil {
		return nil, err
	}
	factory, err := workloadplanapproval.NewMaterialFactory(workloadplanapproval.MaterialConfig{
		Key: key, ComponentID: identity.ComponentID, ProfileID: identity.ProfileID, ProfileDigest: identity.ProfileDigest,
		Identity: kubeobserve.ProfileIdentityQuery{ClusterID: o.cluster, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
			NamespaceUID: kubeobserve.UID(w.NamespaceUID), ServiceAccountUID: kubeobserve.UID(w.ServiceAccountUID)},
		SubjectID: identity.SubjectID, ClientID: identity.ClientID, KanameOrigin: o.issuer, SubjectTokenAudience: o.config.SubjectTokenAudience,
		FederationTokenAudience: o.issuer, VaultAudience: o.profile.VaultAudience, Vault: o.endpoint, DatabaseMounts: o.config.DatabaseMounts,
		OwnerOrigin: o.config.DeliveryOrigin, OwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(o.deliveryCA)), OwnerCA: o.deliveryCA,
		Renderer: renderer, Reader: reader,
	})
	if err != nil {
		return nil, err
	}
	return &nativeDeploymentRead{nativeWorkloadObservation: o, selection: selection, witness: w,
		targets: targets, factory: factory, renderer: renderer, key: key}, nil
}

func (r *nativeDeploymentRead) readCurrent(ctx context.Context) (*ioriv1.ControllerTarget, error) {
	workloadobservation.MarkOrdinaryProofStep(ctx, "active_target_read")
	target, err := r.targets.GetTarget(ctx, r.key.Address.EnvironmentID)
	if errors.Is(err, vaultgrant.ErrWorkloadTargetWithdrawn) {
		workloadobservation.MarkOrdinaryProofStep(ctx, "active_target_withdrawn")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	workloadobservation.MarkOrdinaryProofStep(ctx, "active_target_scope")
	scope, current := currentPreparationScope(r.key, target)
	if !current || scope != r.selection.Scope {
		return nil, nil
	}
	workloadobservation.MarkOrdinaryProofStep(ctx, "active_target_identity")
	identity, err := currentWorkloadPreparationSelection(target, r.cluster, r.profile.VaultAudience)
	if err != nil {
		return nil, err
	}
	if identity.serviceAccountID != r.witness.KanameServiceAccountID || identity.clientID != r.witness.KanameClientID {
		return nil, nil
	}
	return target, nil
}

func (r *nativeDeploymentRead) ReadWorkloadFence(ctx context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	observation, err := r.fence.ReadWorkloadFence(ctx, q)
	identity := workloadfence.WorkloadIdentity{ClusterID: r.cluster, NamespaceUID: r.witness.NamespaceUID,
		DeploymentUID: r.witness.DeploymentUID, ServiceAccountUID: r.witness.ServiceAccountUID}
	if err != nil || observation.WorkloadIdentity != identity {
		workloadobservation.MarkOrdinaryProofFailure(ctx, err)
		return effectreadback.WorkloadFenceObservation{}, workloadfederation.ErrApprovalUnavailable
	}
	return observation, nil
}

func (r *nativeDeploymentRead) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, component, profile string,
	observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	if key != r.key || component != r.selection.ComponentID || (profile != "" && profile != r.profile.ID) {
		return nil
	}
	target, err := r.readCurrent(ctx)
	if target == nil || err != nil {
		return err
	}
	unconfirmed := "approved_plan_unverified"
	verify := func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		workloadobservation.MarkOrdinaryProofStep(ctx, "approved_plan_witness")
		if plan.LaunchPlanDigest != r.witness.Candidate.Query.LaunchPlanDigest {
			unconfirmed = "approved_plan_witness_mismatch"
			return false, nil
		}
		unconfirmed = "approved_delivery_material_mismatch"
		workloadobservation.MarkOrdinaryProofStep(ctx, "approved_delivery_material")
		verified, err := r.factory.Verify(ctx, plan)
		workloadobservation.MarkOrdinaryProofFailure(ctx, err)
		return verified, err
	}
	before := func(ctx context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
		workloadobservation.MarkOrdinaryProofStep(ctx, "approved_plan_fence_open")
		fence, err := r.ReadWorkloadFence(ctx, q)
		if err == nil {
			workloadobservation.MarkOrdinaryProofStep(ctx, "approved_plan_wal_read")
		}
		return fence, err
	}
	var planFound bool
	checked, err := effectreadback.ReadFencedApprovedWorkloadPlan(ctx, r.selection, r.plans, verify, before,
		func(ctx context.Context, q effectreadback.WorkloadFenceQuery, material effectreadback.WorkloadPlanMaterialObservation) (effectreadback.WorkloadFenceObservation, error) {
			planFound = material.SnapshotID != ""
			workloadobservation.MarkOrdinaryProofStep(ctx, "approved_plan_fence_close")
			return r.ReadWorkloadFence(ctx, q)
		})
	if err != nil {
		return err
	}
	if checked == nil {
		if !planFound {
			unconfirmed = "approved_plan_missing"
		}
		workloadobservation.MarkOrdinaryProofStep(ctx, unconfirmed)
		return nil
	}
	workloadobservation.MarkOrdinaryProofStep(ctx, "approved_plan_result")
	plan, err := checked.Plan()
	if err != nil {
		return err
	}
	return observe(ctx, target, plan)
}

func (r *nativeDeploymentRead) ReadWorkloadProjection(ctx context.Context, q workloadfederation.WorkloadProjectionQuery) (*workloadfederation.WorkloadProjection, error) {
	saved, err := r.plans.FindApprovedWorkloadPlan(ctx, r.selection)
	if saved == nil || err != nil {
		return nil, err
	}
	plan, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(r.selection, *saved)
	if err != nil {
		return nil, err
	}
	if q.Vault != r.endpoint || q.ServiceAccountID != r.witness.KanameServiceAccountID || q.ClientID != r.witness.KanameClientID ||
		q.Scope.LaunchPlanDigest != plan.LaunchPlanDigest || q.Scope.ProfileDigest != plan.ProfileDigest ||
		plan.DirectDelivery == nil || q.MaterialDigest != plan.DirectDelivery.MaterialDigest || q.ACLDigest != plan.ACLDigest {
		return nil, nil
	}
	revision, err := r.projection.ReadAppliedRevision(ctx, plan)
	if err != nil {
		return nil, err
	}
	applied := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(revision.Number, 10), Digest: revision.Digest}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: applied, Applied: applied}, nil
}

func (o *nativeWorkloadObservation) podIdentity(namespace, namespaceUID string, labels map[string]string) kubeobserve.PodProvenanceConfig {
	cfg := kubeobserve.Config{Namespace: namespace, MatchLabels: labels}
	if o.workloadFacts == nil {
		cfg.Origin, cfg.RootCAs, cfg.Timeout = o.config.Kubernetes.Origin, o.kubernetesCA, o.timeout
		cfg.Credentials = effectTokenFile(o.config.Kubernetes.ReadTokenFile, true)
	}
	return kubeobserve.PodProvenanceConfig{Config: cfg, NamespaceUID: kubeobserve.UID(namespaceUID)}
}

func (r *nativeDeploymentRead) confirmPod(ctx context.Context, query kubeobserve.PodProvenanceQuery,
	approved *deploymentrender.ApprovedLaunch,
) (bool, error) {
	w := r.witness
	if !approved.IsDeployment(r.key.Address.EnvironmentID, w.DeploymentUID) || query.Name != w.Candidate.PodName ||
		string(query.UID) != w.Candidate.PodUID || query.FinalCreateDigest != w.Candidate.ShapeDigest ||
		query.Owner.Name != w.Candidate.Query.ReplicaSetName || string(query.Owner.UID) != w.Candidate.Query.ReplicaSetUID {
		return false, workloadfence.ErrDenied
	}
	approval, err := approved.PodObservationApproval()
	if err != nil {
		return false, err
	}
	repository, manifest, _ := approved.OCI()
	return r.workloadFacts.persistedPod(ctx, workloadPodRequest{Target: r.key.TargetID, Address: r.key.Address, NamespaceUID: w.NamespaceUID,
		ServiceAccountUID: w.ServiceAccountUID, DeploymentUID: w.DeploymentUID, ApplicationImage: repository + "@" + manifest, Approval: approval}, query)
}

func (r *nativeDeploymentRead) observer() (*workloadfederation.ApprovalObserver, error) {
	address, w := r.key.Address, r.witness
	identity := r.podIdentity(address.AccountID, w.NamespaceUID, map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID})
	identity.Deployment = &kubeobserve.DeploymentProvenancePin{Name: address.EnvironmentID, UID: kubeobserve.UID(w.DeploymentUID),
		ServiceAccountName: address.ApplicationID, ServiceAccountUID: kubeobserve.UID(w.ServiceAccountUID)}
	witness := &workloadfederation.DeploymentPodWitnessConfig{Reader: r.plans, PublicKey: r.publicKey}
	if r.workloadFacts != nil {
		witness.Confirm = r.confirmPod
	}
	return workloadfederation.NewApprovalObserver(workloadfederation.ApprovalObserverConfig{
		Key: r.key, ClusterID: r.cluster, ComponentID: r.selection.ComponentID,
		ServiceAccountID: w.KanameServiceAccountID, ClientID: w.KanameClientID, FederationTokenAudience: r.issuer,
		Vault: r.endpoint, Renderer: r.renderer, Authority: r, Targets: r.targets, Fence: r, Projection: r,
		Kubernetes: identity, PodWitness: witness,
	})
}
