// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ProtectedTemplate describes the launch identity that must be preserved from
// the sealed Job template to the final native template. The Job authority
// independently approves the complete post-default template.
type ProtectedTemplate struct {
	Image                                                          spec.Image
	ProfileID, ProfileDigest, LaunchPlanDigest                     string
	Generation, Revision                                           string
	ConfigMap, MaterialDigest, SubjectAudience, FederationAudience string
}

func ReadProtectedTemplate(raw json.RawMessage, applicationID string) (ProtectedTemplate, bool) {
	var template struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			RestartPolicy                string `json:"restartPolicy"`
			ServiceAccountName           string `json:"serviceAccountName"`
			ServiceAccountAlias          string `json:"serviceAccount"`
			AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
			Containers                   []struct {
				Name    string   `json:"name"`
				Image   string   `json:"image"`
				Command []string `json:"command"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if json.Unmarshal(raw, &template) != nil || template.Spec.RestartPolicy != "Never" || applicationID == "" ||
		template.Spec.ServiceAccountName != applicationID || (template.Spec.ServiceAccountAlias != "" && template.Spec.ServiceAccountAlias != applicationID) ||
		template.Spec.AutomountServiceAccountToken == nil || *template.Spec.AutomountServiceAccountToken || len(template.Spec.Containers) != 1 {
		return ProtectedTemplate{}, false
	}
	app := template.Spec.Containers[0]
	image, err := spec.ParseImage(app.Image)
	if err != nil || app.Name != "app" || !slices.Equal(app.Command, []string{"/opt/iori-launch-bin/iori-launch"}) {
		return ProtectedTemplate{}, false
	}
	annotations := template.Metadata.Annotations
	proof := ProtectedTemplate{Image: image,
		ProfileID: annotations[launchadmission.ProfileAnnotation], ProfileDigest: annotations[launchadmission.ProfileDigestAnnotation],
		LaunchPlanDigest: annotations[launchadmission.LaunchPlanAnnotation], Generation: annotations[launchadmission.GenerationAnnotation],
		Revision: annotations[launchadmission.RevisionAnnotation], ConfigMap: annotations[workloaddelivery.ConfigMapAnnotation],
		MaterialDigest: annotations[workloaddelivery.MaterialDigestAnnotation], SubjectAudience: annotations[workloaddelivery.SubjectAudienceAnnotation],
		FederationAudience: annotations[workloaddelivery.FederationAudienceAnnotation],
	}
	if annotations[workloaddelivery.DurableJobPrepareAnnotation] != workloaddelivery.DurableJobPrepareProfile ||
		annotations[workloaddelivery.ModeAnnotation] != workloaddelivery.ModeKanameJWT || !jwsv1.ValidID(proof.ProfileID) ||
		!workloaddelivery.ValidMaterialDigest(proof.ProfileDigest) || !workloaddelivery.ValidMaterialDigest(proof.LaunchPlanDigest) ||
		!workloaddelivery.ValidMaterialDigest(proof.MaterialDigest) || proof.Generation == "" || proof.Revision == "" ||
		!workloaddelivery.ValidConfigMapName(proof.ConfigMap) || !workloaddelivery.ValidSubjectTokenAudience(proof.SubjectAudience) ||
		!workloaddelivery.ValidSubjectTokenAudience(proof.FederationAudience) || proof.SubjectAudience == proof.FederationAudience {
		return ProtectedTemplate{}, false
	}
	return proof, true
}
