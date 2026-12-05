// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadeffectapi"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type workloadEffectConfiguration struct {
	Version                int                               `json:"version"`
	InstallationID         string                            `json:"installationId"`
	OwnerID                string                            `json:"ownerId"`
	TargetID               string                            `json:"targetId"`
	Timeout                Duration                          `json:"timeout"`
	Reader                 ControllerListener                `json:"reader"`
	Readers                []effectreadback.WorkloadPlanPeer `json:"readers"`
	RetirementReaders      []effectreadback.WorkloadPlanPeer `json:"retirementReaders,omitempty"`
	RetirementRuntimeOwner *ReadOwner                        `json:"retirementRuntimeOwner,omitempty"`
	Control                ControllerListener                `json:"control"`
	Controller             effectController                  `json:"controller"`
	Slot                   effectSlot                        `json:"slot"`
	Kubernetes             effectKubernetes                  `json:"kubernetes"`
	Render                 effectRendering                   `json:"render"`
	PlanOwner              ReadOwner                         `json:"planOwner"`
	Registry               registryOwnerUpstream             `json:"registry"`
	Proofs                 AssignmentProof                   `json:"proofs"`
	Signer                 effectSigner                      `json:"signer"`
	Database               Database                          `json:"database"`
	WAL                    WALConfig                         `json:"wal"`
}

type effectController struct {
	ID              string    `json:"id"`
	ControlPeerURI  string    `json:"controlPeerUri"`
	Connection      ReadOwner `json:"connection"`
	PrivateAudience string    `json:"privateAudience"`
	BearerFile      string    `json:"bearerFile"`
}

type effectSlot struct {
	AccountID         string            `json:"accountId"`
	ProjectID         string            `json:"projectId"`
	ApplicationID     string            `json:"applicationId"`
	EnvironmentID     string            `json:"environmentId"`
	ComponentID       string            `json:"componentId"`
	ClusterID         string            `json:"clusterId"`
	NamespaceUID      string            `json:"namespaceUid"`
	ServiceAccountUID string            `json:"serviceAccountUid"`
	DeploymentName    string            `json:"deploymentName"`
	DeploymentUID     string            `json:"deploymentUid"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
}

type effectKubernetes struct {
	Origin                  string `json:"origin"`
	CAFile                  string `json:"caFile"`
	TokenFile               string `json:"tokenFile"`
	RetirementReadTokenFile string `json:"retirementReadTokenFile,omitempty"`
}

type effectRendering struct {
	CarrierImage     string `json:"carrierImage"`
	VaultAgentImage  string `json:"vaultAgentImage"`
	VaultAddress     string `json:"vaultAddress"`
	VaultTLSSecret   string `json:"vaultTlsSecret,omitempty"`
	VaultTLSCAFile   string `json:"vaultTlsCaFile,omitempty"`
	RuntimeClassName string `json:"runtimeClassName,omitempty"`
	RunAsUser        int    `json:"runAsUser"`
	RunAsGroup       int    `json:"runAsGroup"`
}

type effectSigner struct {
	Issuer   string `json:"issuer"`
	KeyID    string `json:"keyId"`
	SeedFile string `json:"seedFile"`
}

// OpenWorkloadEffectOwner prepares the external executor and its two private
// listeners. The slot and journal are installed before starting this process.
func OpenWorkloadEffectOwner(ctx context.Context, path string) (reader, control *http.Server, release func(), err error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, errors.New("could not read trusted workload effect owner configuration")
	}
	defer clear(raw)
	var cfg workloadEffectConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload effect owner configuration"); err != nil {
		return nil, nil, nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 15*time.Second || cfg.Reader.Address == cfg.Control.Address ||
		!validMaterialPath(cfg.Controller.BearerFile) || !validMaterialPath(cfg.Kubernetes.TokenFile) ||
		cfg.Controller.BearerFile == cfg.Kubernetes.TokenFile {
		return nil, nil, nil, errors.New("workload effect owner requires version 1, separate listeners and bounded credential and request profiles")
	}
	if len(cfg.RetirementReaders) != 0 {
		if cfg.Kubernetes.RetirementReadTokenFile == "" {
			return nil, nil, nil, errors.New("workload retirement readers require a separate read-only Kubernetes credential")
		}
		if cfg.RetirementRuntimeOwner == nil {
			return nil, nil, nil, errors.New("workload retirement readers require an independent runtime owner")
		}
	}
	reader, err = ownerListener(cfg.Reader, "workload fence reader", min(budget, 3*time.Second))
	if err != nil {
		return nil, nil, nil, err
	}
	control, err = ownerListener(cfg.Control, "workload command listener", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	client, plans, runtime, err := cfg.effectClients(min(budget, 3*time.Second))
	if err != nil {
		return nil, nil, nil, err
	}
	owner, authority, release, err := cfg.openOwner(ctx, client, plans)
	if err != nil {
		return nil, nil, nil, err
	}
	var retirement *effectreadback.WorkloadRetirementReadConfig
	if runtime != nil {
		retirement = &effectreadback.WorkloadRetirementReadConfig{Readers: cfg.RetirementReaders,
			ControllerID: cfg.Controller.ID, ComponentID: cfg.Slot.ComponentID, Runtime: runtime}
	}
	reader.Handler, err = effectreadback.NewWorkloadFenceOwnerWithRetirements(cfg.Readers, owner, min(budget, 3*time.Second), retirement)
	if err == nil {
		control.Handler, err = workloadeffectapi.New(workloadeffectapi.Config{
			ControllerID: cfg.Controller.ID, ComponentID: cfg.Slot.ComponentID, PeerURI: cfg.Controller.ControlPeerURI, Timeout: budget,
		}, owner, authority)
	}
	if err != nil {
		release()
		return nil, nil, nil, err
	}
	return reader, control, release, nil
}

func (cfg workloadEffectConfiguration) openOwner(ctx context.Context, client *controllertarget.Client,
	plans *effectreadback.WorkloadPlanClient) (*workloadfence.Owner, *controllertarget.Authority, func(), error) {
	closeSteps := []func(){func() { _ = client.Close() }}
	closed := func() {
		for i := len(closeSteps) - 1; i >= 0; i-- {
			closeSteps[i]()
		}
	}
	ready := false
	defer func() {
		if !ready {
			closed()
		}
	}()
	slot, render := cfg.Slot, cfg.Render
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.OwnerID, TargetID: cfg.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	object := workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
		Name: slot.DeploymentName, UID: slot.DeploymentUID}
	proofs, err := cfg.signerTrust()
	if err != nil {
		return nil, nil, nil, err
	}
	budget := min(cfg.Timeout.Value(), 3*time.Second)
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, nil, err
	}
	backend, err := kubeobserve.NewWorkloadFence(kubeobserve.WorkloadFenceConfig{
		Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: object.Namespace,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: budget},
		Object: object, SlotIdentity: &kubeobserve.WorkloadSlotIdentity{
			ServiceAccount: slot.ApplicationID, ServiceAccountUID: slot.ServiceAccountUID, SelectorLabels: slot.SelectorLabels},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	var effectBackend workloadfence.Backend = backend
	if readTokenFile := cfg.Kubernetes.RetirementReadTokenFile; readTokenFile != "" {
		if !validMaterialPath(readTokenFile) || readTokenFile == cfg.Kubernetes.TokenFile || readTokenFile == cfg.Controller.BearerFile {
			return nil, nil, nil, errors.New("workload retirement requires a separate read-only Kubernetes credential")
		}
		inventory, err := kubeobserve.New(kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: object.Namespace,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(readTokenFile, true), Timeout: budget})
		if err != nil {
			return nil, nil, nil, err
		}
		effectBackend, err = kubeobserve.NewWorkloadRetirementBackend(backend, inventory)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	images, err := cfg.Registry.open(budget)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, images.Close)
	renderer, err := deploymentrender.New(deploymentrender.Config{Key: key, Object: object, ComponentID: slot.ComponentID,
		ServiceAccountUID: slot.ServiceAccountUID, CarrierImage: render.CarrierImage, VaultAgentImage: render.VaultAgentImage,
		VaultAddress: render.VaultAddress, VaultTLSSecret: render.VaultTLSSecret, VaultTLSCAFile: render.VaultTLSCAFile,
		RuntimeClassName: render.RuntimeClassName, Labels: slot.SelectorLabels, RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup),
		ImageSource: images})
	if err != nil {
		return nil, nil, nil, err
	}
	authority, err := controllertarget.NewAuthority(controllertarget.AuthorityConfig{Key: key, Object: object,
		ControllerID: cfg.Controller.ID, ComponentID: slot.ComponentID, Targets: client, Plans: plans, Renderer: renderer})
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	journal, err := workloadfence.OpenPostgresStore(startup, db, wal)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, journal.Close)
	if _, err := backend.Read(startup); err != nil {
		return nil, nil, nil, errors.New("workload Deployment slot identity could not be verified")
	}
	owner, err := workloadfence.NewOwner(key, object, journal, effectBackend, authority, proofs)
	if err != nil {
		return nil, nil, nil, err
	}
	ready = true
	return owner, authority, closed, nil
}

func (cfg workloadEffectConfiguration) effectClients(budget time.Duration) (*controllertarget.Client, *effectreadback.WorkloadPlanClient,
	*effectreadback.WorkloadRetirementRuntimeClient, error) {
	controlPeer := cfg.Controller.ControlPeerURI
	if !ownerhttp.ValidPeerURI(controlPeer) {
		return nil, nil, nil, errors.New("workload controller control peer must have a pinned SPIFFE URI")
	}
	reserved := []string{controlPeer}
	for _, peers := range [][]effectreadback.WorkloadPlanPeer{cfg.Readers, cfg.RetirementReaders} {
		for _, reader := range peers {
			if reader.PeerURI == controlPeer {
				return nil, nil, nil, errors.New("workload effect readers and controller need separate identities")
			}
			reserved = append(reserved, reader.PeerURI)
		}
	}
	grpc, err := loadWorkloadOwnerTransport(cfg.Controller.Connection, budget, reserved...)
	if err != nil {
		return nil, nil, nil, err
	}
	reserved = append(reserved, grpc.ClientCertificate.Leaf.URIs[0].String())
	plan, err := loadWorkloadOwnerTransport(cfg.PlanOwner, budget, reserved...)
	if err != nil {
		return nil, nil, nil, err
	}
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{InstallationID: cfg.InstallationID,
		Target: store.FenceTarget{Kind: "workloads", TargetID: cfg.TargetID}, Owner: plan})
	if err != nil {
		return nil, nil, nil, err
	}
	var runtime *effectreadback.WorkloadRetirementRuntimeClient
	if len(cfg.RetirementReaders) != 0 {
		owner := *cfg.RetirementRuntimeOwner
		reserved = append(reserved, plan.ClientCertificate.Leaf.URIs[0].String(), plan.PeerURI, grpc.PeerURI, cfg.WAL.Owner.PeerURI)
		if slices.Contains(reserved, owner.PeerURI) {
			return nil, nil, nil, errors.New("workload retirement runtime owner requires a separate peer identity")
		}
		transport, err := loadWorkloadOwnerTransport(owner, budget, append(reserved, owner.PeerURI)...)
		if err != nil {
			return nil, nil, nil, err
		}
		runtime, err = effectreadback.NewWorkloadRetirementRuntimeClient(transport)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	client, err := controllertarget.Open(controllertarget.Config{Origin: grpc.Origin, PeerURI: grpc.PeerURI, RootCAs: grpc.RootCAs,
		ClientCertificate: grpc.ClientCertificate, Timeout: budget, Credential: effectTokenFile(cfg.Controller.BearerFile, false),
		ControllerID: cfg.Controller.ID, AccountID: cfg.Slot.AccountID, PrivateAudience: cfg.Controller.PrivateAudience})
	if err != nil {
		return nil, nil, nil, err
	}
	return client, plans, runtime, nil
}

func (cfg workloadEffectConfiguration) signerTrust() (workloadfence.BarrierTrust, error) {
	verifier, err := cfg.Proofs.load()
	if err != nil {
		return workloadfence.BarrierTrust{}, err
	}
	seed, err := readMaterial(cfg.Signer.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return workloadfence.BarrierTrust{}, errors.New("could not load the dedicated workload fence Ed25519 seed")
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	scope := FenceScope{Kind: "workloads", TargetID: cfg.TargetID, Mechanism: "fenced_at_owner"}
	matched := slices.ContainsFunc(cfg.Proofs.Keys, func(key ProofKey[FenceScope]) bool {
		public, err := decodeProofKey(key.PublicKey)
		return err == nil && key.Issuer == cfg.Signer.Issuer && key.KeyID == cfg.Signer.KeyID &&
			bytes.Equal(public, private.Public().(ed25519.PublicKey)) && slices.Contains(key.Scopes, scope)
	})
	if !matched {
		return workloadfence.BarrierTrust{}, errors.New("workload fence signer does not match its installed verification key")
	}
	signer, err := fenceproof.NewSigner(cfg.Proofs.Audience, cfg.Signer.Issuer, cfg.Signer.KeyID, private, []fenceproof.Scope{fenceproof.Scope(scope)})
	return workloadfence.BarrierTrust{Verifier: verifier, Signer: signer}, err
}

func effectTokenFile(path string, kubernetes bool) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		raw, err := readMaterial(path, 16<<10, true)
		if err != nil && kubernetes && validMaterialPath(path) {
			raw, err = readProjectedKubernetesToken(path, 16<<10)
		}
		defer clear(raw)
		if err != nil {
			return "", errors.New("could not read the pinned effect owner credential")
		}
		return string(bytes.TrimSpace(raw)), nil
	}
}
