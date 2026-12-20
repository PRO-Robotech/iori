// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// JobPodRuntime pins the local launcher policy for observing a sealed Job.
// These values are fixed at installation and independent of the Pod and plan.
type JobPodRuntime struct {
	CarrierImage, RuntimeClassName string
	PodCreator, PodCreatorUID      string
	Labels                         map[string]string
	RunAsUser, RunAsGroup          int64
}

type SealedJobPodVerifier struct{ runtime JobPodRuntime }

func NewSealedJobPodVerifier(runtime JobPodRuntime) (*SealedJobPodVerifier, error) {
	if err := validateJobPodRuntime(runtime); err != nil {
		return nil, err
	}
	runtime.Labels = maps.Clone(runtime.Labels)
	return &SealedJobPodVerifier{runtime: runtime}, nil
}

func validateJobPodRuntime(runtime JobPodRuntime) error {
	if !validImageReference(runtime.CarrierImage) || !workloaddelivery.ValidConfigMapName(runtime.RuntimeClassName) ||
		!jobPodCreator.MatchString(runtime.PodCreator) || runtime.PodCreator == "system:anonymous" ||
		(runtime.PodCreatorUID != "" && !jwsv1.ValidID(runtime.PodCreatorUID)) ||
		runtime.RunAsUser < 1 || runtime.RunAsUser > 1<<31-1 || runtime.RunAsGroup < 1 || runtime.RunAsGroup > 1<<31-1 ||
		!validLabels(runtime.Labels) {
		return jobDenied("invalid installed Job Pod runtime")
	}
	for _, key := range []string{"controller-uid", "batch.kubernetes.io/controller-uid", "job-name", "batch.kubernetes.io/job-name"} {
		if _, exists := runtime.Labels[key]; exists {
			return jobDenied("the Job controller owns the native Job labels")
		}
	}
	return nil
}

// Open verifies the pre-default PodTemplate seal and restores the exact Pod
// shape without a Registry read. The selected OCI digest and original argv
// were committed when the Job owner selected this protected plan.
func (v *SealedJobPodVerifier) Open(run jobledger.ActiveRunQuery, plan *effectreadback.WorkloadPlan, template json.RawMessage,
	imageDigest, manifestDigest string,
) (*ApprovedJobLaunch, error) {
	if v == nil || plan == nil || plan.DirectDelivery == nil || !sha256Value.MatchString(run.ChangeDigest) ||
		len(template) == 0 || len(template) > maxJobTemplate || !sha256Value.MatchString(imageDigest) || !sha256Value.MatchString(manifestDigest) {
		return nil, jobDenied("missing sealed Job Pod template")
	}
	gate, key, slot := run.Gate, run.Key, run.Slot
	address := gate.Scope.Address
	wantScope := statusevidence.Scope{Address: address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	if !gate.Open || !validJobScope(gate.Scope) || key.InstallationID != gate.Scope.InstallationID || key.Address != address ||
		plan.Scope != wantScope || plan.Target != (store.FenceTarget{Kind: jobTargetKind, TargetID: gate.Scope.TargetID}) ||
		plan.ComponentID != key.ComponentID || plan.ClusterID != slot.ClusterID || plan.NamespaceUID != slot.NamespaceUID ||
		slot.Namespace != address.AccountID || slot.Name != jobledger.JobName(key) ||
		!workloaddelivery.ValidFederatedAudiences(plan.DirectDelivery.SubjectTokenAudience, plan.DirectDelivery.FederationTokenAudience, plan.VaultAudience) {
		return nil, jobDenied("sealed Job profile differs from the selected run")
	}
	canonical, err := jcs.Transform(template)
	if err != nil || !bytes.Equal(canonical, template) || run.ChangeDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) {
		return nil, jobDenied("Job Pod template differs from the approved seal")
	}
	var shape launchPod
	if json.Unmarshal(canonical, &shape) != nil || len(shape.Spec.Containers) != 1 || !jobMigrationBindingsMatch(plan) ||
		(plan.DirectDelivery.JobMigration.Valid() && !hasMigrationLaunchArguments(shape.Spec.Containers[0].Args)) {
		return nil, jobDenied("sealed Job Pod template has an invalid application shape")
	}
	native := v.runtime
	pod := podTemplateConfig{namespace: address.AccountID, serviceAccount: address.ApplicationID, carrierImage: native.CarrierImage,
		runtimeClass: native.RuntimeClassName, runAsUser: native.RunAsUser, runAsGroup: native.RunAsGroup, labels: native.Labels}
	imageReference := shape.Spec.Containers[0].Image
	image, err := spec.ParseImage(imageReference)
	if err != nil || image.Digest != manifestDigest || shape.Spec.ServiceAccount != address.ApplicationID ||
		shape.Spec.RuntimeClass != native.RuntimeClassName || !maps.Equal(shape.Metadata.Labels, native.Labels) ||
		!maps.Equal(shape.Metadata.Annotations, pod.annotations(plan)) {
		return nil, jobDenied("sealed Job Pod template differs from the installed launcher and profile")
	}
	approved, err := newApprovedPod(pod, canonical, plan, registry.LaunchImage{Reference: imageReference, ManifestDigest: manifestDigest})
	if err != nil {
		return nil, jobDenied("could not restore the sealed Job Pod shape")
	}
	approved.direct.Job = &launchadmission.DirectJobApproval{Name: slot.Name, Creator: native.PodCreator, CreatorUID: native.PodCreatorUID}
	return &ApprovedJobLaunch{Plan: jobledger.Plan{Slot: slot, ImageDigest: imageDigest, PodTemplate: canonical},
		ChangeDigest: run.ChangeDigest, ManifestDigest: manifestDigest, pod: approved}, nil
}
