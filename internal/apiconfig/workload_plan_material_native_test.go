//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
)

func TestNativeGuardDeploymentPlanMaterial(t *testing.T) {
	directory := os.Getenv("IORI_TEST_NATIVE_GUARD_PLAN_MATERIAL_DIR")
	if directory == "" {
		t.Skip("requires the private native Deployment Plan material fixture")
	}
	input := os.Getenv("IORI_TEST_NATIVE_GUARD_JOIN_INPUT_FILE")
	if !filepath.IsAbs(directory) || !filepath.IsAbs(input) {
		t.Fatal("native Plan material fixture requires absolute input paths")
	}
	var release struct {
		Version int                          `json:"version"`
		Plan    *effectreadback.WorkloadPlan `json:"plan"`
	}
	releaseFile, err := readMaterial(input, 1<<20, true)
	if err != nil || json.Unmarshal(releaseFile, &release) != nil || release.Version != 1 || release.Plan == nil {
		t.Fatal("cannot read versioned Plan from the canonical rendered release")
	}
	plan := release.Plan
	installation, authority := readNativeGuardPlanMaterialAuthority(t, directory, plan, true)
	verify, err := authority.loadControllerReader(installation, 12*time.Second)
	if err != nil {
		t.Fatal("cannot configure the installed Plan material authority")
	}
	if matched, err := verify(t.Context(), plan); err != nil || !matched {
		t.Fatal("live Kubernetes material did not match the exact approved Plan")
	}

	// Use the same immutable ConfigMap and change only the digest in the Plan.
	different := *plan
	delivery := *plan.DirectDelivery
	delivery.MaterialDigest = "sha256:" + strings.Repeat("0", 64)
	if delivery.MaterialDigest == plan.DirectDelivery.MaterialDigest {
		delivery.MaterialDigest = "sha256:" + strings.Repeat("1", 64)
	}
	different.DirectDelivery = &delivery
	if matched, err := verify(t.Context(), &different); err != nil || matched {
		t.Fatal("Plan material authority did not reject the mismatched digest")
	}
}

func readNativeGuardPlanMaterialAuthority(t *testing.T, directory string, plan *effectreadback.WorkloadPlan, controllerReader bool) (string, workloadPlanMaterialAuthority) {
	t.Helper()
	if !filepath.IsAbs(directory) {
		t.Fatal("native Plan material fixture directory must be absolute")
	}
	var pins struct {
		Origin               string `json:"origin"`
		ClusterID            string `json:"clusterId"`
		Namespace            string `json:"namespace"`
		NamespaceUID         string `json:"namespaceUid"`
		ServiceAccount       string `json:"serviceAccount"`
		ServiceAccountUID    string `json:"serviceAccountUid"`
		ConfigMap            string `json:"configMap"`
		MaterialDigest       string `json:"materialDigest"`
		OwnerCADigest        string `json:"ownerCaDigest"`
		InstallationID       string `json:"installationId"`
		IoriKVMount          string `json:"ioriKvMount"`
		KanameOrigin         string `json:"kanameOrigin"`
		VaultOrigin          string `json:"vaultOrigin"`
		VaultNamespace       string `json:"vaultNamespace"`
		FederationIssuer     string `json:"federationIssuer"`
		DeliveryKeyID        string `json:"deliveryKeyId"`
		ProtectedOwnerOrigin string `json:"protectedOwnerOrigin"`
		SubjectID            string `json:"subjectId"`
	}
	pinsFile, err := readMaterial(filepath.Join(directory, "plan-material.json"), 16<<10, true)
	if err != nil || json.Unmarshal(pinsFile, &pins) != nil {
		t.Fatal("cannot read the independently installed Plan material pins")
	}
	if plan.ClusterID != pins.ClusterID || plan.NamespaceUID != pins.NamespaceUID || plan.ServiceAccountUID != pins.ServiceAccountUID ||
		plan.Scope.Address.AccountID != pins.Namespace || plan.Scope.Address.ApplicationID != pins.ServiceAccount ||
		plan.DirectDelivery == nil || plan.DirectDelivery.ConfigMap != pins.ConfigMap ||
		plan.DirectDelivery.MaterialDigest != pins.MaterialDigest || plan.DirectDelivery.FederationTokenAudience != pins.FederationIssuer {
		t.Fatal("installed Plan material pins and canonical release disagree")
	}
	authority := workloadPlanMaterialAuthority{
		ClusterID:   pins.ClusterID,
		IoriKVMount: pins.IoriKVMount, KanameOrigin: pins.KanameOrigin,
		VaultOrigin: pins.VaultOrigin, VaultNamespace: pins.VaultNamespace,
		Issuer: pins.FederationIssuer, KeyID: pins.DeliveryKeyID,
		ProtectedOwnerOrigin: pins.ProtectedOwnerOrigin, ProtectedOwnerCADigest: pins.OwnerCADigest,
		Subjects: map[string]string{pins.Namespace + "/" + pins.ServiceAccount: pins.SubjectID},
	}
	if controllerReader {
		authority.Kubernetes = workloadKubernetesReader{
			Origin: pins.Origin, CAFile: filepath.Join(directory, "ca.pem"),
			ReadTokenFile: filepath.Join(directory, "plan-material.token"),
		}
	}
	return pins.InstallationID, authority
}
