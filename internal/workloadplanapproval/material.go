// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// MaterialConfig pins the enrolled identities, Vault endpoint, delivery
// audiences and public owner trust for this slot.
type MaterialConfig struct {
	Key                                           workloadfence.Key
	Identity                                      kubeobserve.ProfileIdentityQuery
	ComponentID, ProfileID, ProfileDigest         string
	SubjectID, ClientID, KanameOrigin             string
	SubjectTokenAudience, FederationTokenAudience string
	VaultAudience                                 string
	Vault                                         vaultkv.Endpoint
	DatabaseMounts                                []string
	OwnerOrigin, OwnerCADigest                    string
	OwnerCA                                       []byte
	Renderer                                      *deploymentrender.Renderer
	Reader                                        *kubeobserve.ProfileIdentityReader
}

type MaterialFactory struct {
	config      MaterialConfig
	target      store.FenceTarget
	jobRenderer *deploymentrender.JobRenderer
	migration   *jobMigration
}

func NewMaterialFactory(cfg MaterialConfig) (*MaterialFactory, error) {
	if cfg.Renderer == nil {
		return nil, workloadfence.ErrInvalid
	}
	return newMaterialFactory(cfg, "workloads")
}

func newMaterialFactory(cfg MaterialConfig, kind string) (*MaterialFactory, error) {
	key, identity := cfg.Key, cfg.Identity
	owner, ownerErr := ioriclient.NormalizeOrigin(cfg.OwnerOrigin)
	kaname, kanameErr := ioriclient.NormalizeOrigin(cfg.KanameOrigin)
	if cfg.Reader == nil || !jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) ||
		!jwsv1.ValidID(key.TargetID) || !jwsv1.ValidID(key.Address.AccountID) || !jwsv1.ValidID(key.Address.ProjectID) ||
		!jwsv1.ValidApplicationID(key.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(key.Address.EnvironmentID) ||
		identity.AccountID != key.Address.AccountID || identity.ApplicationID != key.Address.ApplicationID ||
		!jwsv1.ValidID(identity.ClusterID) || !jwsv1.ValidJTI(string(identity.NamespaceUID)) || !jwsv1.ValidJTI(string(identity.ServiceAccountUID)) ||
		!jwsv1.ValidID(cfg.ComponentID) || !jwsv1.ValidID(cfg.ProfileID) || !workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) ||
		!workloaddelivery.ValidSubjectID(cfg.SubjectID) || !jwsv1.ValidID(cfg.ClientID) ||
		!workloaddelivery.ValidFederatedAudiences(cfg.SubjectTokenAudience, cfg.FederationTokenAudience, cfg.VaultAudience) ||
		cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Vault.Validate() != nil || !workloaddelivery.ValidDatabaseMounts(cfg.Vault, cfg.DatabaseMounts) ||
		kanameErr != nil || kaname != cfg.KanameOrigin || ownerErr != nil || owner != cfg.OwnerOrigin || owner == kaname || owner == cfg.Vault.Origin ||
		!publicCertificateBundle(cfg.OwnerCA) || fmt.Sprintf("sha256:%x", sha256.Sum256(cfg.OwnerCA)) != cfg.OwnerCADigest {
		return nil, workloadfence.ErrInvalid
	}
	cfg.OwnerCA = bytes.Clone(cfg.OwnerCA)
	cfg.DatabaseMounts = slices.Clone(cfg.DatabaseMounts)
	return &MaterialFactory{config: cfg, target: store.FenceTarget{Kind: kind, TargetID: key.TargetID}}, nil
}

func publicCertificateBundle(raw []byte) bool {
	// A ConfigMap carries public trust bytes. Keep their exact encoding for
	// the separately pinned digest.
	remaining := bytes.TrimSpace(raw)
	if len(remaining) == 0 || len(raw) > 1<<20 {
		return false
	}
	for len(remaining) != 0 {
		block, next := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(remaining[:len(remaining)-len(next)], []byte("-----BEGIN ")) != 1 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		remaining = bytes.TrimSpace(next)
	}
	return true
}

// DeliveryConfigMap is the immutable object an authorized provisioner can
// create idempotently. It contains delivery metadata and public trust.
type DeliveryConfigMap struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"metadata"`
	Immutable bool              `json:"immutable"`
	Data      map[string]string `json:"data"`
}

// Prepare derives the plan and immutable ConfigMap from the active accepted
// target. The policy authority rechecks the supplied database metadata before
// approval.
func (f *MaterialFactory) Prepare(ctx context.Context, target *ioriv1.ControllerTarget, database []referencemeta.DatabaseWorkloadBinding,
) (effectreadback.WorkloadPlan, DeliveryConfigMap, error) {
	if f == nil || f.config.Renderer == nil || ctx == nil || ctx.Err() != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, workloadfence.ErrInvalid
	}
	cfg := f.config
	plan := f.newPlan()
	var err error
	plan.Bindings, plan.Render, err = deploymentrender.ResolveNativeBindings(cfg.Key.Address, cfg.ComponentID, cfg.Vault, cfg.DatabaseMounts, target, database,
		f.deliveryScope(target.GetTarget().GetGeneration(), target.GetCurrent().GetRevision(), ""))
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	plan.Scope, plan.LaunchPlanDigest, err = cfg.Renderer.DeriveNativeLaunchPlan(ctx, cfg.Key, target, deploymentrender.NativeLaunchInputs{
		Bindings: plan.Bindings, Render: plan.Render, SubjectTokenAudience: cfg.SubjectTokenAudience,
		FederationTokenAudience: cfg.FederationTokenAudience, VaultAudience: cfg.VaultAudience,
	})
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	return f.seal(plan)
}

func (f *MaterialFactory) newPlan() effectreadback.WorkloadPlan {
	cfg := f.config
	return effectreadback.WorkloadPlan{Target: f.target, ComponentID: cfg.ComponentID, ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest,
		ClusterID: cfg.Identity.ClusterID, NamespaceUID: string(cfg.Identity.NamespaceUID), ServiceAccountUID: string(cfg.Identity.ServiceAccountUID),
		VaultAudience: cfg.VaultAudience}
}

func (f *MaterialFactory) seal(plan effectreadback.WorkloadPlan) (effectreadback.WorkloadPlan, DeliveryConfigMap, error) {
	raw, direct, err := f.material(&plan)
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	plan.DirectDelivery = &direct
	if f.migration != nil {
		plan.JobMigrationApproval = bytes.Clone(f.migration.receipt)
	}
	configMap := DeliveryConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true, Data: map[string]string{
		workloaddelivery.ConfigFileName: string(raw), workloaddelivery.OwnerCAFileName: string(f.config.OwnerCA),
	}}
	configMap.Metadata.Namespace = f.config.Identity.AccountID
	configMap.Metadata.Name = direct.ConfigMap
	return plan, configMap, nil
}

// Verify independently fetches the immutable ConfigMap and pinned identities
// through the Kubernetes reader.
func (f *MaterialFactory) Verify(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
	if f == nil || ctx == nil || ctx.Err() != nil {
		return false, workloadfence.ErrUnavailable
	}
	raw, direct, err := f.material(plan)
	if err != nil || plan.DirectDelivery == nil || *plan.DirectDelivery != direct ||
		(f.migration == nil && plan.JobMigrationApproval != nil) ||
		(f.migration != nil && !bytes.Equal(plan.JobMigrationApproval, f.migration.receipt)) {
		return false, nil
	}
	material, err := f.config.Reader.ReadDeliveryMaterial(ctx, f.config.Identity, direct.ConfigMap)
	if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(raw, material.Config) && bytes.Equal(f.config.OwnerCA, material.OwnerCA), nil
}

func (f *MaterialFactory) material(plan *effectreadback.WorkloadPlan) ([]byte, effectreadback.DirectDeliveryPlan, error) {
	cfg := f.config
	if plan == nil || plan.Scope.Address != cfg.Key.Address || plan.Target != f.target || plan.ComponentID != cfg.ComponentID ||
		plan.ProfileID != cfg.ProfileID || plan.ProfileDigest != cfg.ProfileDigest || plan.ClusterID != cfg.Identity.ClusterID ||
		plan.NamespaceUID != string(cfg.Identity.NamespaceUID) || plan.ServiceAccountUID != string(cfg.Identity.ServiceAccountUID) ||
		plan.VaultAudience != cfg.VaultAudience || plan.VaultAuthMount != "" || plan.VaultRole != "" ||
		!workloaddelivery.ValidMaterialDigest(plan.Scope.ProtectedTargetsDigest) {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	bindings, err := f.materialBindings(plan)
	if err != nil {
		return nil, effectreadback.DirectDeliveryPlan{}, err
	}
	migration := f.migrationSelection()
	if !migration.IsZero() && (plan.Target.Kind != "jobs" || f.jobRenderer == nil) {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	file := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			JobMigration: migration,
			Version:      1,
			Scope:        f.deliveryScope(plan.Scope.AssignmentGeneration, plan.Scope.SpecRevision, plan.LaunchPlanDigest),
			KanameOrigin: cfg.KanameOrigin, VaultOrigin: cfg.Vault.Origin, SubjectTokenAudience: cfg.SubjectTokenAudience,
			VaultAudience: cfg.VaultAudience, Issuer: cfg.FederationTokenAudience, SubjectID: cfg.SubjectID, KeyID: cfg.ClientID, Bindings: bindings,
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: cfg.OwnerOrigin, FederationTokenAudience: cfg.FederationTokenAudience},
	}
	raw, err := json.Marshal(file)
	if err != nil || len(raw) > workloaddelivery.MaxFileConfigBytes || len(raw)+len(cfg.OwnerCA) > 1<<20 ||
		!file.ApprovedPaths() || file.Delivery.Validate() != nil {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrInvalid
	}
	digest := workloaddelivery.ProtectedMaterialDigest(raw, cfg.OwnerCA)
	name := strings.TrimPrefix(digest, "sha256:")
	return raw, effectreadback.DirectDeliveryPlan{ConfigMap: "iori-delivery." + name[:32] + "." + name[32:], MaterialDigest: digest,
		SubjectTokenAudience: cfg.SubjectTokenAudience, FederationTokenAudience: cfg.FederationTokenAudience, JobMigration: migration}, nil
}

func (f *MaterialFactory) deliveryScope(generation, revision int64, launchDigest string) workloaddelivery.Scope {
	cfg := f.config
	address := cfg.Key.Address
	return workloaddelivery.Scope{
		InstallationID: cfg.Key.InstallationID, ClusterID: cfg.Identity.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: cfg.ComponentID,
		NamespaceUID: string(cfg.Identity.NamespaceUID), ServiceAccountUID: string(cfg.Identity.ServiceAccountUID),
		ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest, LaunchPlanDigest: launchDigest, VaultNamespace: cfg.Vault.Namespace,
		AssignmentGeneration: strconv.FormatInt(generation, 10), Revision: strconv.FormatInt(revision, 10),
	}
}
