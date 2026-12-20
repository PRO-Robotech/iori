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
	controller := readNativeJobRenderedProfile[assignmentControllerConfig](t, dir, "controller", nil)
	if controller.AccountTemplate == nil || controller.AccountTemplate.InstallationWorkload == nil {
		t.Fatal("controller did not receive its installation workload")
	}
	assignment := controller.AccountTemplate.InstallationWorkload.Job
	if assignment == nil || assignment.TargetID != "native-jobs" || assignment.Native == nil ||
		!jwsv1.ValidJTI(assignment.Native.PodCreatorUID) || assignment.Native.PlanOwnerCertificate != "/var/run/iori/controller/job-proxy.crt" {
		t.Fatal("controller did not receive the installed native Job admission and proxy pin")
	}
	loadPins := func() (map[string]string, error) { return publicPinFixture(22), nil }
	proof := readNativeJobRenderedProfile(t, dir, "proof", func(cfg *vaultProjectionOwnerConfig, raw []byte) error {
		return cfg.installedJobProfileReferences().resolveWithLoader(raw, loadPins)
	})
	if proof.Proof == nil || proof.Proof.NativeJobs == nil || proof.Runtime == nil || proof.NativeWorkloads == nil || proof.NativeWorkloads.Job == nil {
		t.Fatal("proxy did not receive native Job approval and ACL configuration")
	}
	plan := proof.Proof.NativeJobs
	if plan.ControllerID != controller.Iori.ControllerID || plan.ControllerHomeAccountID != controller.Iori.AccountID ||
		plan.KubernetesVersion != jobplatform.ProtectedKindJobTemplateKubernetesVersion ||
		plan.Target != *proof.Runtime || plan.Material.Kubernetes != plan.Activation.Kubernetes ||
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
		delivery.NativeObservation.Job == nil || delivery.JobIssuance == nil ||
		*guard.NativeObservation.Job != *delivery.NativeObservation.Job ||
		guard.Proof.ProfileDigest != delivery.ProfileDigest || plan.ProfileDigest != delivery.ProfileDigest ||
		guard.NativeObservation.Job.PodCreatorUID != assignment.Native.PodCreatorUID ||
		plan.Activation.Kubernetes != guard.NativeObservation.Kubernetes ||
		guard.NativeObservation.Job.PodDatabase.DSNFile != "/var/run/iori/job-pod-reader/pod-reader.dsn" ||
		delivery.JobIssuance.Database.DSNFile != "/var/run/iori/job-issuance/issuance.dsn" {
		t.Fatal("guard and delivery did not receive separate verified Pod and issuance SQL roles")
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
