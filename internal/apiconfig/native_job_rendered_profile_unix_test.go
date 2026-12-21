//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestNativeJobRenderedProfilesUseTheProductionTypes(t *testing.T) {
	dir := os.Getenv("IORI_TEST_NATIVE_JOB_PROFILE_DIR")
	if dir == "" {
		t.Skip("requires the fixture's rendered Job profiles")
	}
	controllerPins := publicPinFixture(22)
	controllerPins[publicPinJobOwner] = publicPinFixture(23)[publicPinWorkloadOwner]
	controller := readNativeJobRenderedProfile(t, dir, "controller", func(cfg *assignmentControllerConfig, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, func() (map[string]string, error) { return controllerPins, nil })
	})
	if err := controller.validateEffectOwnerControls(); err != nil {
		t.Fatal(err)
	}
	if controller.AccountTemplate == nil || controller.AccountTemplate.InstallationWorkload == nil {
		t.Fatal("controller did not receive its installation workload")
	}
	assignment := controller.AccountTemplate.InstallationWorkload.Job
	if assignment == nil || assignment.TargetID != "native-jobs" || assignment.Native == nil ||
		!jwsv1.ValidJTI(assignment.Native.PodCreatorUID) || assignment.Native.PlanOwnerCertificate != "/var/run/iori/controller/proxy-server.crt" {
		t.Fatal("controller did not receive the installed native Job admission and proxy pin")
	}
	loadPins := func() (map[string]string, error) { return publicPinFixture(22), nil }
	walAPI := readNativeJobRenderedProfile(t, dir, "wal-api", func(cfg *walOwnerConfiguration, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, loadPins)
	})
	genesis := readNativeJobRenderedProfile[genesisConfig](t, dir, "wal-genesis", nil)
	controllerCaller := walAPI.AllowedCallers["assignmentController"]
	if !walAPI.ControllerObservations || walAPI.validateObservationSource() != nil ||
		!genesis.AssignmentController || !genesis.installedWALObservationPaths() || genesis.TemplateIdentity == "" || genesis.InstallationID != controller.InstallationID ||
		walAPI.InstallationID != genesis.InstallationID || controllerCaller.URI != installationControllerProxyURI ||
		controllerCaller.SPKISHA256 != publicPinFixture(22)[publicPinControllerCaller] {
		t.Fatal("WAL publication and controller profiles do not agree on their installed authority")
	}
	fenceRaw, err := os.ReadFile(filepath.Join(dir, "fence-api.json"))
	if err != nil {
		t.Fatal(err)
	}
	fence, err := loadKubernetesReadbackConfiguration(writeFile(t, protectedFixtureDir(t), "fence.json", fenceRaw, 0644))
	if err != nil {
		t.Fatal(err)
	}
	api := readNativeJobRenderedProfile[Config](t, dir, "fence-infrastructure", nil)
	apiScope, apiErr := api.workloadObservationScope()
	fenceScope, fenceErr := fence.observationScope()
	if apiErr != nil || fenceErr != nil || apiScope != fenceScope || fence.ControllerObservations == nil ||
		fenceScope.Installation != controller.InstallationID || fenceScope.Controller != controller.Iori.ControllerID ||
		fenceScope.SystemAccount != controller.Iori.AccountID {
		t.Fatalf("inconsistent infrastructure workload observation scope: %v, %v", apiErr, fenceErr)
	}
	proof := readNativeJobRenderedProfile(t, dir, "proof", func(cfg *vaultProjectionOwnerConfig, raw []byte) error {
		return cfg.installedJobProfileReferences().resolveWithLoader(raw, loadPins)
	})
	if proof.Proof == nil || proof.Proof.NativeJobs == nil || proof.Runtime == nil || proof.NativeWorkloads == nil || proof.NativeWorkloads.Job == nil {
		t.Fatal("proxy did not receive native Job approval and ACL configuration")
	}
	plan := proof.Proof.NativeJobs
	if plan.ControllerID != controller.Iori.ControllerID || plan.ControllerHomeAccountID != controller.Iori.AccountID ||
		plan.KubernetesVersion != jobplatform.ProtectedKindJobTemplateKubernetesVersion ||
		plan.Target != *proof.Runtime || plan.KubernetesVersion != assignment.Native.KubernetesVersion || !validMaterialPath(assignment.Native.AdmissionCAFile) ||
		plan.Activation.PodCreatorUID != assignment.Native.PodCreatorUID || plan.Render.PodCreatorUID != assignment.Native.PodCreatorUID ||
		proof.NativeWorkloads.Job.PodCreatorUID != assignment.Native.PodCreatorUID {
		t.Fatal("controller and independent proxy proof selected different installed identities")
	}
	guard := readNativeJobRenderedProfile(t, dir, "guard", func(cfg *vaultWorkloadRouteConfiguration, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, loadPins)
	})
	delivery := readNativeJobRenderedProfile(t, dir, "delivery", func(cfg *workloadDeliveryOwnerConfiguration, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, loadPins)
	})
	if err := delivery.validate(); err != nil {
		t.Fatal(err)
	}
	if guard.NativeObservation == nil || guard.NativeObservation.Job == nil || delivery.NativeObservation == nil ||
		guard.NativeObservation.Kubernetes != (workloadKubernetesReader{}) || delivery.NativeObservation.Kubernetes != (workloadKubernetesReader{}) ||
		guard.NativeObservation.WorkloadFenceConfigFile != installedWorkloadFenceFile ||
		delivery.NativeObservation.WorkloadFenceConfigFile != installedWorkloadFenceFile ||
		delivery.NativeObservation.Job == nil || delivery.JobIssuance == nil ||
		*guard.NativeObservation.Job != *delivery.NativeObservation.Job ||
		guard.Proof.ProfileDigest != delivery.ProfileDigest || plan.ProfileDigest != delivery.ProfileDigest ||
		guard.NativeObservation.Job.PodCreatorUID != assignment.Native.PodCreatorUID ||
		plan.Material.ClusterID != proof.NativeWorkloads.ClusterID || plan.Material.KanameOrigin != guard.KanameIssuer ||
		guard.NativeObservation.Job.PodDatabase.DSNFile != "/var/run/iori/job-pod-reader/pod-reader.dsn" ||
		delivery.JobIssuance.Database.DSNFile != "/var/run/iori/job-issuance/issuance.dsn" {
		t.Fatal("guard and delivery did not receive separate verified Pod and issuance SQL roles")
	}
}

func TestNativeJobMigrationRenderedProfileUsesTheInstalledAuthorities(t *testing.T) {
	dir := os.Getenv("IORI_TEST_NATIVE_JOB_V3_PROFILE_DIR")
	if dir == "" {
		t.Skip("requires the fixture's rendered V3 delivery profile")
	}
	for _, profile := range []string{"v3", "holder"} {
		t.Run(profile, func(t *testing.T) { checkMigrationProfile(t, dir, profile) })
	}
}

func TestNativeJobMigrationRejectsDirectEndpointConfiguration(t *testing.T) {
	for _, field := range []string{"capture", "databaseProof"} {
		t.Run(field, func(t *testing.T) {
			var cfg workloadDeliveryOwnerConfiguration
			input := []byte(`{"nativeJobMigration":{"brokerHolder":{},"centralDatabaseProof":{},"` + field + `":{}}}`)
			if err := decodeStrictJSON(input, &cfg, "workload delivery owner configuration"); err == nil {
				t.Fatalf("accepted the legacy migration endpoint %q", field)
			}
		})
	}
}

func checkMigrationProfile(t *testing.T, dir, profile string) {
	cfg := readNativeJobRenderedProfile(t, dir, "delivery-"+profile, func(cfg *workloadDeliveryOwnerConfiguration, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, func() (map[string]string, error) { return publicPinFixture(22), nil })
	})
	cnpg := readNativeJobRenderedProfile[assignmentDatabaseCNPGFile](t, dir, "cnpg-"+profile, nil)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	migration := cfg.NativeJobMigration
	if migration == nil || cnpg.Migration == nil || !cnpg.Kubernetes.ManagedQualification ||
		!jwsv1.ValidJTI(cnpg.Migration.BootstrapUID) || migration.Stage.Owner.PeerURI != cnpgMigrationStageServerURI ||
		migration.CentralDatabaseProof == nil ||
		migration.CentralDatabaseProof.Owner.Origin != cnpgKindWriterFenceOrigin ||
		migration.CentralDatabaseProof.Owner.PeerURI != cnpgKindWriterFenceServer ||
		migration.CentralDatabaseProof.Owner.TLS != migration.Stage.Owner.TLS ||
		migration.CentralDatabaseProof.PeerSPKISHA256File != cnpgKindProjectionPinFile ||
		migration.Lease.WAL != cfg.NativeObservation.WAL {
		t.Fatal("the migration must use the installed central API, pin directory and Job WAL authority")
	}
	holder := migration.BrokerHolder
	if holder == nil || cnpg.Kubernetes.ServerCA == nil || holder.RecipientUID != cnpg.Kubernetes.QualifierUID ||
		holder.CADERSHA256 != cnpg.Kubernetes.ServerCA.RootDERSHA256 || !validMaterialPath(holder.PublicCAFile) {
		t.Fatal("migration must stay with the confirmed credential holder")
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadDeliveryOwnerConfiguration, *NativeCNPGJobMigrationConfig)
	}{
		{"legacy delivery", func(c *workloadDeliveryOwnerConfiguration, _ *NativeCNPGJobMigrationConfig) {
			c.NativeObservation = nil
		}},
		{"borrowed issuance role", func(c *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			p.Lease.Database = c.JobIssuance.Database
		}},
		{"missing broker holder", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			p.BrokerHolder = nil
		}},
		{"missing central database proof", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			p.CentralDatabaseProof = nil
		}},
		{"missing API pin projection", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			central := *p.CentralDatabaseProof
			central.PeerSPKISHA256File = ""
			p.CentralDatabaseProof = &central
		}},
		{"substituted API pin projection", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			central := *p.CentralDatabaseProof
			central.PeerSPKISHA256File = p.LeaseWALPeerSPKIFile
			p.CentralDatabaseProof = &central
		}},
		{"misdirected database proof", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			central := *p.CentralDatabaseProof
			central.Owner.Origin = p.Stage.Owner.Origin
			p.CentralDatabaseProof = &central
		}},
		{"other WAL authority", func(_ *workloadDeliveryOwnerConfiguration, p *NativeCNPGJobMigrationConfig) {
			p.Lease.WAL.Owner.Origin = "https://other.iori.test"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, invalid := cfg, *migration
			c.NativeJobMigration = &invalid
			tc.edit(&c, &invalid)
			if c.validate() == nil {
				t.Fatal("accepted a migration profile outside the installed Job, SQL or WAL authority")
			}
		})
	}
}

func TestNativeJobRenderedProfilesWithCNPGWorkloadObservations(t *testing.T) {
	dir := os.Getenv("IORI_TEST_NATIVE_JOB_CNPG_PROFILE_DIR")
	if dir == "" {
		t.Skip("requires the fixture's rendered CNPG workload profile")
	}
	pins := publicPinFixture(22)
	otherPins := publicPinFixture(23)
	pins[publicPinDatabaseProvider] = otherPins[publicPinAPICaller]
	pins[publicPinJobOwner] = otherPins[publicPinWorkloadOwner]
	api := readNativeJobRenderedProfile(t, dir, "fence-infrastructure-cnpg", func(cfg *Config, raw []byte) error {
		return cfg.installedPublicReferences().resolveWithLoader(raw, func() (map[string]string, error) { return pins, nil })
	})
	if directory := api.DatabaseEnrollmentDirectory; directory == nil || directory.WriterSPKISHA256 != pins[publicPinControllerCaller] {
		t.Fatal("rendered database enrollment did not resolve the installed assignment writer pin")
	}
	scope, err := api.workloadObservationScope()
	if err != nil || api.CNPGKindWriterFence == nil || scope.Node != api.CNPGKindWriterFence.ControlPlaneNode {
		t.Fatalf("database and workload controllers do not agree on the installed node: %v", err)
	}
	api.WorkloadObservations.NodeName = "different-control-plane"
	if _, err := api.workloadObservationScope(); err == nil {
		t.Fatal("accepted inconsistent workload and CNPG placement")
	}
}

func readNativeJobRenderedProfile[T any](t *testing.T, dir, name string, resolve func(*T, []byte) error) T {
	t.Helper()
	var decoded T
	data, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := decodeStrictJSON(data, &decoded, name); err != nil {
		t.Fatal(err)
	}
	if resolve != nil {
		if err := resolve(&decoded, data); err != nil {
			t.Fatal(err)
		}
	}
	return decoded
}
