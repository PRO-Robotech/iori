// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type deliveryMaterialPins struct {
	digest                                   string
	ownerOrigin, federationAudience, ownerCA string
	kanameCA, vaultCA, signingKey            string
}

func expectedDeliveryMaterial(installation string, a workloadPlanMaterialAuthority, plan *effectreadback.WorkloadPlan) ([sha256.Size]byte, bool) {
	if plan == nil || plan.DirectDelivery == nil {
		return [sha256.Size]byte{}, false
	}
	direct := plan.DirectDelivery
	if !workloaddelivery.ValidMaterialDigest(direct.MaterialDigest) ||
		(!direct.JobMigration.IsZero() && (plan.Target.Kind != "jobs" || direct.FederationTokenAudience == "")) {
		return [sha256.Size]byte{}, false
	}

	pins := deliveryMaterialPins{digest: direct.MaterialDigest}
	if direct.FederationTokenAudience != "" {
		if a.ProtectedOwnerOrigin == "" || direct.FederationTokenAudience != a.Issuer ||
			!workloaddelivery.ValidMaterialDigest(a.ProtectedOwnerCADigest) {
			return [sha256.Size]byte{}, false
		}
		pins.ownerOrigin = a.ProtectedOwnerOrigin
		pins.federationAudience = direct.FederationTokenAudience
		pins.ownerCA = a.ProtectedOwnerCADigest
	} else {
		if a.ProtectedOwnerOrigin != "" || !workloaddelivery.ValidMaterialDigest(a.KanameCADigest) ||
			!workloaddelivery.ValidMaterialDigest(a.VaultCADigest) || !workloaddelivery.ValidMaterialDigest(a.SigningKeyDigest) {
			return [sha256.Size]byte{}, false
		}
		pins.kanameCA, pins.vaultCA, pins.signingKey = a.KanameCADigest, a.VaultCADigest, a.SigningKeyDigest
	}

	bindings, ok := plan.DeliveryBindings()
	if !ok {
		return [sha256.Size]byte{}, false
	}
	address := plan.Scope.Address
	delivery := workloaddelivery.Config{
		Scope: workloaddelivery.Scope{
			InstallationID: installation, ClusterID: plan.ClusterID, AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: plan.ComponentID,
			NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID, ProfileID: plan.ProfileID,
			ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest, VaultNamespace: a.VaultNamespace,
			AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10),
		},
		KanameOrigin: a.KanameOrigin, VaultOrigin: a.VaultOrigin,
		SubjectTokenAudience: direct.SubjectTokenAudience, VaultAudience: plan.VaultAudience, Issuer: a.Issuer,
		SubjectID: a.Subjects[address.AccountID+"/"+address.ApplicationID], KeyID: a.KeyID,
		JobMigration: direct.JobMigration, Bindings: bindings,
	}
	return deliveryMaterialFingerprint(delivery, pins), true
}

func observedDeliveryMaterial(material kubeobserve.DeliveryMaterial, digest string) ([sha256.Size]byte, bool) {
	config, err := workloaddelivery.DecodeFileConfig(material.Config)
	if err != nil || !config.ApprovedPaths() || config.Delivery.Validate() != nil {
		return [sha256.Size]byte{}, false
	}

	delivery := config.Delivery
	kaname, kanameErr := ioriclient.NormalizeOrigin(delivery.KanameOrigin)
	vault, vaultErr := ioriclient.NormalizeOrigin(delivery.VaultOrigin)
	if kanameErr != nil || vaultErr != nil {
		return [sha256.Size]byte{}, false
	}
	delivery.KanameOrigin, delivery.VaultOrigin = kaname, vault

	var pins deliveryMaterialPins
	if config.Protected != nil {
		if _, err := workloaddelivery.DecodeProtectedOwnerRoots(material.OwnerCA); err != nil {
			return [sha256.Size]byte{}, false
		}
		pins.digest = workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
		pins.ownerOrigin = config.Protected.Origin
		pins.federationAudience = config.Protected.FederationTokenAudience
		pins.ownerCA = deliveryTrustDigest(material.OwnerCA)
	} else {
		if len(material.OwnerCA) != 0 {
			return [sha256.Size]byte{}, false
		}
		if _, err := workloaddelivery.DecodeTrust(material.KanameCA, material.VaultCA, material.SigningKey); err != nil {
			return [sha256.Size]byte{}, false
		}
		pins.digest = workloaddelivery.MaterialDigest(material.Config, material.KanameCA, material.VaultCA, material.SigningKey)
		pins.kanameCA = deliveryTrustDigest(material.KanameCA)
		pins.vaultCA = deliveryTrustDigest(material.VaultCA)
		pins.signingKey = deliveryTrustDigest(material.SigningKey)
	}
	if pins.digest != digest {
		return [sha256.Size]byte{}, false
	}
	return deliveryMaterialFingerprint(delivery, pins), true
}

func deliveryTrustDigest(raw []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

// The typed readers validate fixed config version and paths. Frame each
// compared string verbatim, and order the private binding list by unique file
// name. The result is the only value needed across the observation boundary.
func deliveryMaterialFingerprint(delivery workloaddelivery.Config, pins deliveryMaterialPins) [sha256.Size]byte {
	slices.SortFunc(delivery.Bindings, func(a, b workloaddelivery.Binding) int {
		return strings.Compare(a.FileName, b.FileName)
	})

	digest := sha256.New()
	digest.Write([]byte("iori-workload-delivery-fingerprint/v1\x00"))
	writeFields := func(fields ...string) {
		var size [8]byte
		for _, field := range fields {
			binary.BigEndian.PutUint64(size[:], uint64(len(field)))
			digest.Write(size[:])
			digest.Write([]byte(field))
		}
	}
	scope := delivery.Scope
	writeFields(pins.digest, pins.ownerOrigin, pins.federationAudience, pins.ownerCA, pins.kanameCA, pins.vaultCA, pins.signingKey,
		scope.InstallationID, scope.ClusterID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID,
		scope.ComponentID, scope.NamespaceUID, scope.ServiceAccountUID, scope.ProfileID, scope.ProfileDigest, scope.LaunchPlanDigest,
		scope.VaultNamespace, scope.AssignmentGeneration, scope.Revision, delivery.KanameOrigin, delivery.VaultOrigin,
		delivery.SubjectTokenAudience, delivery.VaultAudience, delivery.Issuer, delivery.SubjectID, delivery.KeyID,
		delivery.JobMigration.DecisionID, delivery.JobMigration.ApprovalDigest, strconv.Itoa(len(delivery.Bindings)))
	for _, binding := range delivery.Bindings {
		writeFields(binding.Path, binding.Version, binding.Kind, binding.Key, binding.FileName, binding.DatabaseBindingDigest)
	}
	var result [sha256.Size]byte
	digest.Sum(result[:0])
	return result
}
