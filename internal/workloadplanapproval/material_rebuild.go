// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// DeliveryMaterialPins are local scope, identity, and trust inputs for the
// protected delivery material.
type DeliveryMaterialPins struct {
	InstallationID                                string
	Address                                       store.Address
	Target                                        store.FenceTarget
	Identity                                      kubeobserve.ProfileIdentityQuery
	ComponentID, ProfileID, ProfileDigest         string
	SubjectID, ClientID, KanameOrigin             string
	SubjectTokenAudience, FederationTokenAudience string
	VaultAudience                                 string
	Vault                                         vaultkv.Endpoint
	DatabaseMounts                                []string
	OwnerOrigin, OwnerCADigest                    string
	OwnerCA                                       []byte
}

// RebuildDeliveryMaterial reconstructs delivery.json from an approved plan
// and local pins, and checks the resulting ConfigMap name and material digest
// against the plan. The caller independently confirms the actual ConfigMap
// and its contents.
func RebuildDeliveryMaterial(pins DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) ([]byte, effectreadback.DirectDeliveryPlan, error) {
	if !pins.valid() {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrInvalid
	}
	if plan == nil || plan.DirectDelivery == nil {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	raw, direct, err := pins.build(plan, plan.DirectDelivery.JobMigration)
	if err != nil {
		return nil, effectreadback.DirectDeliveryPlan{}, err
	}
	if *plan.DirectDelivery != direct {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	return raw, direct, nil
}

func (pins DeliveryMaterialPins) valid() bool {
	address, identity := pins.Address, pins.Identity
	owner, ownerErr := ioriclient.NormalizeOrigin(pins.OwnerOrigin)
	kaname, kanameErr := ioriclient.NormalizeOrigin(pins.KanameOrigin)
	return jwsv1.ValidID(pins.InstallationID) && jwsv1.ValidID(pins.Target.TargetID) &&
		(pins.Target.Kind == "workloads" || pins.Target.Kind == "jobs" && len(pins.DatabaseMounts) == 0) &&
		jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		identity.AccountID == address.AccountID && identity.ApplicationID == address.ApplicationID &&
		jwsv1.ValidID(identity.ClusterID) && jwsv1.ValidJTI(string(identity.NamespaceUID)) && jwsv1.ValidJTI(string(identity.ServiceAccountUID)) &&
		jwsv1.ValidID(pins.ComponentID) && jwsv1.ValidID(pins.ProfileID) && workloaddelivery.ValidMaterialDigest(pins.ProfileDigest) &&
		workloaddelivery.ValidSubjectID(pins.SubjectID) && jwsv1.ValidID(pins.ClientID) &&
		workloaddelivery.ValidFederatedAudiences(pins.SubjectTokenAudience, pins.FederationTokenAudience, pins.VaultAudience) &&
		pins.Vault.AuthMode == vaultkv.AuthProtectedOAuth && pins.Vault.Validate() == nil && workloaddelivery.ValidDatabaseMounts(pins.Vault, pins.DatabaseMounts) &&
		kanameErr == nil && kaname == pins.KanameOrigin && ownerErr == nil && owner == pins.OwnerOrigin && owner != kaname && owner != pins.Vault.Origin &&
		publicCertificateBundle(pins.OwnerCA) && fmt.Sprintf("sha256:%x", sha256.Sum256(pins.OwnerCA)) == pins.OwnerCADigest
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

func (pins DeliveryMaterialPins) build(plan *effectreadback.WorkloadPlan, migration workloaddelivery.JobMigrationSelection) ([]byte, effectreadback.DirectDeliveryPlan, error) {
	if plan == nil || plan.Scope.Address != pins.Address || plan.Target != pins.Target || plan.ComponentID != pins.ComponentID ||
		plan.ProfileID != pins.ProfileID || plan.ProfileDigest != pins.ProfileDigest || plan.ClusterID != pins.Identity.ClusterID ||
		plan.NamespaceUID != string(pins.Identity.NamespaceUID) || plan.ServiceAccountUID != string(pins.Identity.ServiceAccountUID) ||
		plan.VaultAudience != pins.VaultAudience || plan.VaultAuthMount != "" || plan.VaultRole != "" ||
		!workloaddelivery.ValidMaterialDigest(plan.Scope.ProtectedTargetsDigest) || (!migration.IsZero() && plan.Target.Kind != "jobs") {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	bindings, err := pins.materialBindings(plan)
	if err != nil {
		return nil, effectreadback.DirectDeliveryPlan{}, err
	}
	file := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			JobMigration: migration,
			Version:      1,
			Scope:        pins.deliveryScope(plan.Scope.AssignmentGeneration, plan.Scope.SpecRevision, plan.LaunchPlanDigest),
			KanameOrigin: pins.KanameOrigin, VaultOrigin: pins.Vault.Origin, SubjectTokenAudience: pins.SubjectTokenAudience,
			VaultAudience: pins.VaultAudience, Issuer: pins.FederationTokenAudience, SubjectID: pins.SubjectID, KeyID: pins.ClientID, Bindings: bindings,
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: pins.OwnerOrigin, FederationTokenAudience: pins.FederationTokenAudience},
	}
	raw, err := json.Marshal(file)
	if err != nil || len(raw) > workloaddelivery.MaxFileConfigBytes || len(raw)+len(pins.OwnerCA) > 1<<20 ||
		!file.ApprovedPaths() || file.Delivery.Validate() != nil {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrInvalid
	}
	digest := workloaddelivery.ProtectedMaterialDigest(raw, pins.OwnerCA)
	return raw, effectreadback.DirectDeliveryPlan{ConfigMap: workloaddelivery.MaterialConfigMapName(digest), MaterialDigest: digest,
		SubjectTokenAudience: pins.SubjectTokenAudience, FederationTokenAudience: pins.FederationTokenAudience, JobMigration: migration}, nil
}

func (pins DeliveryMaterialPins) deliveryScope(generation, revision int64, launchDigest string) workloaddelivery.Scope {
	address := pins.Address
	return workloaddelivery.Scope{
		InstallationID: pins.InstallationID, ClusterID: pins.Identity.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: pins.ComponentID,
		NamespaceUID: string(pins.Identity.NamespaceUID), ServiceAccountUID: string(pins.Identity.ServiceAccountUID),
		ProfileID: pins.ProfileID, ProfileDigest: pins.ProfileDigest, LaunchPlanDigest: launchDigest, VaultNamespace: pins.Vault.Namespace,
		AssignmentGeneration: strconv.FormatInt(generation, 10), Revision: strconv.FormatInt(revision, 10),
	}
}
