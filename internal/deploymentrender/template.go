// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	ProfileAnnotation       = launchadmission.ProfileAnnotation
	GenerationAnnotation    = launchadmission.GenerationAnnotation
	RevisionAnnotation      = launchadmission.RevisionAnnotation
	LaunchPlanAnnotation    = launchadmission.LaunchPlanAnnotation
	ProfileDigestAnnotation = launchadmission.ProfileDigestAnnotation

	vaultPrefix       = "vault.hashicorp.com/"
	applicationName   = "app"
	carrierName       = "iori-launch-init"
	launcherVolume    = "launcher-bin"
	launcherDirectory = "/opt/iori-launch-bin"
	secretsDirectory  = "/vault/secrets"
	vaultAuthVolume   = "vault-auth"
)

func (r *Renderer) template(component *ioriv1.ComponentSpec, plan *effectreadback.WorkloadPlan, image registry.LaunchImage,
	entries []effectreadback.WorkloadRenderBinding, argv []string) map[string]any {
	annotations := r.annotations(plan)
	valueDirectory := secretsDirectory
	if plan.DirectDelivery != nil {
		valueDirectory = workloaddelivery.OutputDirectory
	}
	args := make([]string, 0, 2*len(entries)+1+len(argv))
	for i, entry := range entries {
		version := strconv.FormatInt(int64(entry.VaultKVVersion), 10)
		if plan.DirectDelivery == nil {
			suffix := fmt.Sprintf("bind-%02d", i)
			query := entry.VaultDataPath + "?version=" + version
			annotations[vaultPrefix+"agent-inject-secret-"+suffix] = query
			annotations[vaultPrefix+"agent-inject-file-"+suffix] = entry.FileName
			annotations[vaultPrefix+"agent-inject-perms-"+suffix] = "0400"
			annotations[vaultPrefix+"agent-inject-template-"+suffix] = launchadmission.VaultBindingTemplate(query, entry.Key)
		}
		args = append(args, "--value-file", entry.EnvName+"="+version+":"+valueDirectory+"/"+entry.FileName)
	}
	args = append(args, "--")
	for _, arg := range argv {
		args = append(args, strings.ReplaceAll(arg, "$", "$$"))
	}

	application := r.application(component, image, args)
	carrier := map[string]any{
		"name": carrierName, "image": r.config.CarrierImage,
		"command": []string{"/iori-launch"}, "args": []string{"--install"},
		"securityContext": r.securityContext(true),
		"volumeMounts":    []any{map[string]any{"name": launcherVolume, "mountPath": "/out"}},
	}
	volumes := []any{map[string]any{"name": launcherVolume, "emptyDir": map[string]any{}}}
	if plan.DirectDelivery == nil {
		volumes = append(volumes, map[string]any{"name": vaultAuthVolume, "projected": map[string]any{"sources": []any{
			map[string]any{"serviceAccountToken": map[string]any{
				"path": "token", "audience": plan.VaultAudience, "expirationSeconds": 600,
			}},
		}}})
	}
	spec := map[string]any{
		"serviceAccountName":           r.config.Key.Address.ApplicationID,
		"automountServiceAccountToken": false,
		"enableServiceLinks":           false,
		"os":                           map[string]any{"name": "linux"},
		"nodeSelector":                 map[string]string{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
		"securityContext": map[string]any{
			"fsGroup":        r.config.RunAsGroup,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"initContainers": []any{carrier},
		"containers":     []any{application},
		"volumes":        volumes,
	}
	if r.config.RuntimeClassName != "" {
		spec["runtimeClassName"] = r.config.RuntimeClassName
	}
	return map[string]any{
		"metadata": map[string]any{"labels": r.config.Labels, "annotations": annotations},
		"spec":     spec,
	}
}

func (r *Renderer) application(component *ioriv1.ComponentSpec, image registry.LaunchImage, args []string) map[string]any {
	repository, _, _ := strings.Cut(image.Reference, "@")
	application := map[string]any{
		"name":            applicationName,
		"image":           repository + "@" + image.ManifestDigest,
		"command":         []string{launcherDirectory + "/iori-launch"},
		"args":            args,
		"securityContext": r.securityContext(r.config.ReadOnlyRootFilesystem),
		"volumeMounts": []any{map[string]any{
			"name": launcherVolume, "mountPath": launcherDirectory, "readOnly": true,
		}},
	}
	if component.Kind == "web" {
		application["ports"] = []any{map[string]any{"containerPort": component.GetContainerPort(), "protocol": "TCP"}}
	}
	if probe := component.ReadinessProbe; probe != nil {
		application["readinessProbe"] = map[string]any{
			"httpGet":       map[string]any{"path": probe.Path, "port": probe.Port, "scheme": "HTTP"},
			"periodSeconds": probe.GetPeriodSeconds(), "timeoutSeconds": probe.GetTimeoutSeconds(), "failureThreshold": probe.GetFailureThreshold(),
		}
	}
	return application
}

func (r *Renderer) securityContext(readOnlyRoot bool) map[string]any {
	return map[string]any{
		"runAsUser": r.config.RunAsUser, "runAsGroup": r.config.RunAsGroup, "runAsNonRoot": true,
		"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": readOnlyRoot,
		"capabilities": map[string]any{"drop": []string{"ALL"}},
	}
}

func (r *Renderer) annotations(plan *effectreadback.WorkloadPlan) map[string]string {
	annotations := map[string]string{
		ProfileAnnotation:       plan.ProfileID,
		GenerationAnnotation:    strconv.FormatInt(plan.Scope.AssignmentGeneration, 10),
		RevisionAnnotation:      strconv.FormatInt(plan.Scope.SpecRevision, 10),
		LaunchPlanAnnotation:    plan.LaunchPlanDigest,
		ProfileDigestAnnotation: plan.ProfileDigest,
	}
	if direct := plan.DirectDelivery; direct != nil {
		annotations[workloaddelivery.ModeAnnotation] = workloaddelivery.ModeKanameJWT
		annotations[workloaddelivery.ConfigMapAnnotation] = direct.ConfigMap
		annotations[workloaddelivery.MaterialDigestAnnotation] = direct.MaterialDigest
		annotations[workloaddelivery.SubjectAudienceAnnotation] = direct.SubjectTokenAudience
		if direct.FederationTokenAudience != "" {
			annotations[workloaddelivery.FederationAudienceAnnotation] = direct.FederationTokenAudience
		}
		return annotations
	}
	authPath := "auth/" + strings.TrimPrefix(plan.VaultAuthMount, "auth/")
	maps.Copy(annotations, map[string]string{
		vaultPrefix + "agent-inject":                            "true",
		vaultPrefix + "agent-pre-populate":                      "true",
		vaultPrefix + "agent-pre-populate-only":                 "true",
		vaultPrefix + "agent-inject-token":                      "false",
		vaultPrefix + "agent-inject-containers":                 applicationName,
		vaultPrefix + "agent-service-account-token-volume-name": vaultAuthVolume,
		vaultPrefix + "agent-run-as-same-user":                  "true",
		vaultPrefix + "agent-run-as-group":                      strconv.FormatInt(r.config.RunAsGroup, 10),
		vaultPrefix + "agent-set-security-context":              "true",
		vaultPrefix + "agent-share-process-namespace":           "false",
		vaultPrefix + "agent-cache-enable":                      "false",
		vaultPrefix + "agent-image":                             r.config.VaultAgentImage,
		vaultPrefix + "auth-type":                               "kubernetes",
		vaultPrefix + "auth-path":                               authPath,
		vaultPrefix + "role":                                    plan.VaultRole,
		vaultPrefix + "service":                                 r.config.VaultAddress,
		vaultPrefix + "namespace":                               "",
		vaultPrefix + "proxy-address":                           "",
		vaultPrefix + "tls-skip-verify":                         "false",
		vaultPrefix + "secret-volume-path":                      secretsDirectory,
	})
	if r.config.VaultTLSSecret != "" {
		annotations[vaultPrefix+"tls-secret"] = r.config.VaultTLSSecret
		annotations[vaultPrefix+"ca-cert"] = "/vault/tls/" + r.config.VaultTLSCAFile
	}
	return annotations
}
