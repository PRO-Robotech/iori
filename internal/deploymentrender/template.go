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

type podTemplateConfig struct {
	namespace, serviceAccount     string
	carrierImage, vaultAgentImage string
	vaultAddress, vaultTLSSecret  string
	vaultTLSCAFile, runtimeClass  string
	readOnlyRootFilesystem        bool
	labels                        map[string]string
	runAsUser, runAsGroup         int64
}

func (r *Renderer) podTemplateConfig() podTemplateConfig {
	cfg := r.config
	return podTemplateConfig{
		namespace: cfg.Object.Namespace, serviceAccount: cfg.Key.Address.ApplicationID,
		carrierImage: cfg.CarrierImage, vaultAgentImage: cfg.VaultAgentImage,
		vaultAddress: cfg.VaultAddress, vaultTLSSecret: cfg.VaultTLSSecret, vaultTLSCAFile: cfg.VaultTLSCAFile,
		runtimeClass: cfg.RuntimeClassName, readOnlyRootFilesystem: cfg.ReadOnlyRootFilesystem,
		labels: cfg.Labels, runAsUser: cfg.RunAsUser, runAsGroup: cfg.RunAsGroup,
	}
}

func (cfg podTemplateConfig) template(component *ioriv1.ComponentSpec, plan *effectreadback.WorkloadPlan, image registry.LaunchImage,
	entries []effectreadback.WorkloadRenderBinding, argv []string) map[string]any {
	annotations := cfg.annotations(plan)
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
	if plan.DirectDelivery != nil && plan.DirectDelivery.JobMigration.Valid() {
		args = append(args,
			"--value-file", migrationValueArgument(workloaddelivery.MigrationDatabaseURLEnv, workloaddelivery.MigrationDatabaseURLFile),
			"--value-file", migrationValueArgument(workloaddelivery.MigrationDatabaseCAEnv, workloaddelivery.MigrationDatabaseCAFile))
	}
	args = append(args, "--")
	for _, arg := range argv {
		args = append(args, strings.ReplaceAll(arg, "$", "$$"))
	}

	application := cfg.application(component, image, args)
	carrier := map[string]any{
		"name": carrierName, "image": cfg.carrierImage,
		"command": []string{"/iori-launch"}, "args": []string{"--install"},
		"securityContext": cfg.securityContext(true),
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
		"serviceAccountName":           cfg.serviceAccount,
		"automountServiceAccountToken": false,
		"enableServiceLinks":           false,
		"os":                           map[string]any{"name": "linux"},
		"nodeSelector":                 map[string]string{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
		"securityContext": map[string]any{
			"fsGroup":        cfg.runAsGroup,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"initContainers": []any{carrier},
		"containers":     []any{application},
		"volumes":        volumes,
	}
	if cfg.runtimeClass != "" {
		spec["runtimeClassName"] = cfg.runtimeClass
	}
	if component.Kind == "job" {
		spec["restartPolicy"] = "Never"
	}
	return map[string]any{
		"metadata": map[string]any{"labels": cfg.labels, "annotations": annotations},
		"spec":     spec,
	}
}

func (cfg podTemplateConfig) application(component *ioriv1.ComponentSpec, image registry.LaunchImage, args []string) map[string]any {
	repository, _, _ := strings.Cut(image.Reference, "@")
	application := map[string]any{
		"name":            applicationName,
		"image":           repository + "@" + image.ManifestDigest,
		"command":         []string{launcherDirectory + "/iori-launch"},
		"args":            args,
		"securityContext": cfg.securityContext(cfg.readOnlyRootFilesystem),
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

func (cfg podTemplateConfig) securityContext(readOnlyRoot bool) map[string]any {
	return map[string]any{
		"runAsUser": cfg.runAsUser, "runAsGroup": cfg.runAsGroup, "runAsNonRoot": true,
		"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": readOnlyRoot,
		"capabilities": map[string]any{"drop": []string{"ALL"}},
	}
}

func (cfg podTemplateConfig) annotations(plan *effectreadback.WorkloadPlan) map[string]string {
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
		if plan.Target.Kind == jobTargetKind {
			annotations[workloaddelivery.DurableJobPrepareAnnotation] = workloaddelivery.DurableJobPrepareProfile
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
		vaultPrefix + "agent-run-as-group":                      strconv.FormatInt(cfg.runAsGroup, 10),
		vaultPrefix + "agent-set-security-context":              "true",
		vaultPrefix + "agent-share-process-namespace":           "false",
		vaultPrefix + "agent-cache-enable":                      "false",
		vaultPrefix + "agent-image":                             cfg.vaultAgentImage,
		vaultPrefix + "auth-type":                               "kubernetes",
		vaultPrefix + "auth-path":                               authPath,
		vaultPrefix + "role":                                    plan.VaultRole,
		vaultPrefix + "service":                                 cfg.vaultAddress,
		vaultPrefix + "namespace":                               "",
		vaultPrefix + "proxy-address":                           "",
		vaultPrefix + "tls-skip-verify":                         "false",
		vaultPrefix + "secret-volume-path":                      secretsDirectory,
	})
	if cfg.vaultTLSSecret != "" {
		annotations[vaultPrefix+"tls-secret"] = cfg.vaultTLSSecret
		annotations[vaultPrefix+"ca-cert"] = "/vault/tls/" + cfg.vaultTLSCAFile
	}
	return annotations
}
