//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/service"
)

func TestInitialWorkloadStatusReadbackOnlySharesExactAPIProxyProfile(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	shared := effectTestCertificate(t, dir, ca, caKey, "api-proxy", installationAPIProxyURI, x509.ExtKeyUsageClientAuth, 2)
	otherLeaf := effectTestCertificate(t, dir, ca, caKey, "alternate-api-proxy", installationAPIProxyURI, x509.ExtKeyUsageClientAuth, 3)
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	fixture := newInitialStatusFixture(t)
	placement := InitialWorkloadPlacementConfig{WorkloadTargetID: "initial-workload", AccountID: "installation-account", ControllerID: "installation-controller"}
	projection := &apiruntime.VaultProjectionAuthorityConfig{NativeWorkloads: &apiruntime.NativeWorkloadProjectionConfig{
		Installation: service.VaultWorkloadInstallation{TargetID: placement.WorkloadTargetID,
			ControllerHomeAccountID: placement.AccountID, ControllerSubjectID: placement.ControllerID},
		ProfileID: "workload-profile", ProfileDigest: "sha256:" + strings.Repeat("a", 64),
		Fence: fixture.evidence.fence,
	}}
	readback := ReadOwner{Origin: installationProxyReadbackOrigin, PeerURI: installationProxyServerURI, TLS: shared}
	fence := ReadOwner{Origin: installationProxyFenceOrigin + ":443", PeerURI: installationProxyServerURI, TLS: shared}
	cfg := Config{
		InstallationID: "installation",
		Platform: PlatformConfig{
			Placement: PlacementConfig{InitialWorkload: &placement},
			Evidence:  EvidenceConfig{InitialWorkloadReadback: &initialWorkloadStatusReadbackConfig{ClusterID: "cluster", Owner: readback}},
		},
		Runtime:                  RuntimeConfig{WorkloadEnrollment: &workloadEnrollmentConfig{ClusterID: "cluster"}},
		VaultProjectionAuthority: &VaultProjectionAuthorityConfig{NativeWorkloads: &nativeVaultWorkloads{Fence: fence}},
	}
	if _, err := cfg.loadInitialWorkloadStatusReadback(fixture.evidence.readback, projection); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*ReadOwner){
		"wrong service": func(owner *ReadOwner) { owner.Origin = "https://outside.example" },
		"wrong peer":    func(owner *ReadOwner) { owner.PeerURI = "spiffe://outside.example/server" },
		"wrong leaf":    func(owner *ReadOwner) { owner.TLS = otherLeaf },
		"wrong roots":   func(owner *ReadOwner) { owner.TLS.CAFile = otherCA },
	} {
		t.Run(name, func(t *testing.T) {
			changed := cfg
			profile := *cfg.Platform.Evidence.InitialWorkloadReadback
			edit(&profile.Owner)
			changed.Platform.Evidence.InitialWorkloadReadback = &profile
			if _, err := changed.loadInitialWorkloadStatusReadback(fixture.evidence.readback, projection); err == nil {
				t.Fatal("readback accepted shared API TLS outside its installed proxy profile")
			}
		})
	}
}
