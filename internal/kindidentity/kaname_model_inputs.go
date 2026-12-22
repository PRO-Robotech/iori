// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"
)

const (
	kanameModelProfile          = "kaname-model-installation/v1"
	kanameModelHead             = 20261220130000
	kanameProfileAnnotation     = "kaname.cloud/publication-profile"
	kanameFingerprintAnnotation = "kaname.cloud/publication-delivery-fingerprint"
	kanameModelOwner            = "kaname-publication-owner"
	kanameModelFiles            = "kaname-authority-delivery"
	kanameModelDB               = "kaname-model-database"
	kanameModelRecord           = "kaname-publication-receipt"
	kanameModelReceiptEnv       = "IORI_MODEL_PUBLICATION_RECEIPT"
	kanameModelStateEnv         = "IORI_MODEL_INSTALLATION_STATE"
	kanameModelReceiptKey       = "receipt.json"
	kanameModelStateKey         = "state.json"
	kanameModelStateVolume      = "publication-state"
	kanameModelStateMount       = "/etc/kaname/publication"
	kanameConfigPath            = "/api/v1/namespaces/" + Namespace + "/configmaps/"
	kanameClusterPath           = "/apis/postgresql.cnpg.io/v1/namespaces/" + Namespace + "/clusters/kaname-postgres"
	kanameDeploymentPath        = "/apis/apps/v1/namespaces/" + Namespace + "/deployments/kaname"
)

var (
	kanameImageReference = regexp.MustCompile(`^[^@[:space:]]+@sha256:[0-9a-f]{64}$`)
	kanameModelHash      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kanamePrimaryName    = regexp.MustCompile(`^kaname-postgres-[1-9][0-9]*$`)
)

type kanameOwnerDelivery struct {
	Profile        string `json:"profile"`
	KanameImage    string `json:"kanameImage"`
	DatabaseImage  string `json:"databaseImage"`
	ManifestSHA256 string `json:"manifestSha256"`
	MigrationHead  int64  `json:"migrationHead"`
}

type kanameModelDelivery struct {
	Profile             string `json:"profile"`
	ManifestSHA256      string `json:"manifestSha256"`
	BootstrapSHA256     string `json:"bootstrapPemSha256"`
	FederationSHA256    string `json:"initialFederationSha256"`
	ACLFederationSHA256 string `json:"aclInitialFederationSha256"`
}

type kanameModelSelection struct {
	Delivery                                                            kanameModelDelivery
	Fingerprint                                                         string
	OwnerUID, ManifestUID, CertificateUID, FederationUID, DeploymentUID string
	ClusterUID, SystemIdentifier, Primary                               string
}

func kanameModelJSON(value any) string {
	// The delivery contract contains only structs, strings and integers.
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

// Accept PostgreSQL JSONB key ordering, never duplicate, folded, missing,
// unknown or null members. Decode the original numbers without float coercion.
func exactKanameModelJSON(raw []byte, target any) bool {
	canonical, err := jcs.Transform(raw)
	if err != nil || json.Unmarshal(raw, target) != nil {
		return false
	}
	expected, err := jcs.Transform([]byte(kanameModelJSON(target)))
	return err == nil && bytes.Equal(canonical, expected)
}

func kanameReleaseResource(meta configMetadata, name string) bool {
	return meta.Namespace == Namespace && meta.Name == name && meta.UID != "" && meta.ResourceVersion != "" &&
		meta.DeletionTimestamp == nil && len(meta.OwnerReferences) == 0 &&
		meta.Annotations[releaseOwner] == kanameRelease && meta.Annotations["meta.helm.sh/release-namespace"] == Namespace &&
		meta.Labels["app.kubernetes.io/managed-by"] == "Helm"
}

func kanameDeliveryAnnotations(meta configMetadata, fingerprint string) bool {
	return meta.Annotations[kanameProfileAnnotation] == kanameModelProfile && meta.Annotations[kanameFingerprintAnnotation] == fingerprint
}

func (api *kubernetesAPI) kanameModelMap(ctx context.Context, name, fingerprint string) (publishedConfigMap, error) {
	var cm publishedConfigMap
	if err := api.get(ctx, kanameConfigPath+name, &cm); err != nil {
		return cm, fmt.Errorf("read Kaname ConfigMap %s: %w", name, err)
	}
	if cm.APIVersion != "v1" || cm.Kind != "ConfigMap" || !kanameReleaseResource(cm.Metadata, name) ||
		len(cm.BinaryData) != 0 || (fingerprint == "" && !cm.Immutable) ||
		(fingerprint != "" && !kanameDeliveryAnnotations(cm.Metadata, fingerprint)) {
		return publishedConfigMap{}, fmt.Errorf("unexpected Kaname ConfigMap %s or delivery identity", name)
	}
	return cm, nil
}

func (api *kubernetesAPI) kanameModelInputs(ctx context.Context) (kanameModelSelection, error) {
	var selected kanameModelSelection
	owner, err := api.kanameModelMap(ctx, kanameModelOwner, "")
	if err != nil {
		return selected, err
	}
	raw := []byte(owner.Data["delivery.json"])
	var plan kanameOwnerDelivery
	if len(owner.Data) != 2 || len(raw) > 4096 || !exactKanameModelJSON(raw, &plan) || plan.Profile != kanameModelProfile ||
		plan.MigrationHead != kanameModelHead || owner.Data["migration-version"] != strconv.FormatInt(plan.MigrationHead, 10)+"\n" ||
		!kanameImageReference.MatchString(plan.KanameImage) || !kanameImageReference.MatchString(plan.DatabaseImage) {
		return selected, errors.New("invalid Kaname installation owner or migration head")
	}
	selected.Fingerprint, selected.OwnerUID = "sha256:"+digest(raw), owner.Metadata.UID
	if !kanameDeliveryAnnotations(owner.Metadata, selected.Fingerprint) {
		return selected, errors.New("Kaname installation owner fingerprint differs from its delivery")
	}
	files, err := api.kanameModelMap(ctx, kanameModelFiles, "")
	if err != nil {
		return selected, err
	}
	if len(files.Data) != 4 || files.Data["iori.iam.yaml"] == "" || files.Data["iori-controller.iam.yaml"] == "" ||
		files.Data["iori-acl-controller.iam.yaml"] == "" ||
		files.Data["iori-installation.iam.yaml"] == "" || digest([]byte(kanameModelJSON(files.Data))) != plan.ManifestSHA256 {
		return selected, errors.New("Kaname authority manifests differ from the installed delivery")
	}
	public, err := api.kanameModelMap(ctx, kanamePublicMap, "")
	if err != nil {
		return selected, err
	}
	federation, err := api.kanameModelMap(ctx, ConfigMapName, "")
	if err != nil {
		return selected, err
	}
	if len(public.Data) != 1 || !kanameModelHash.MatchString(public.Data[kanamePublicDigest]) ||
		len(federation.Data) != 5 || federation.Data[signerKey] == "" || federation.Data[intentFile] == "" ||
		federation.Data[aclIntentFile] == "" || digest([]byte(federation.Data[intentFile])) != federation.Data[intentDigest] ||
		digest([]byte(federation.Data[aclIntentFile])) != federation.Data[aclIntentDigest] ||
		federation.Data[aclIntentDigest] == federation.Data[intentDigest] {
		return selected, errors.New("Kaname public bootstrap or federation receipt is invalid")
	}
	selected.ManifestUID, selected.CertificateUID, selected.FederationUID = files.Metadata.UID, public.Metadata.UID, federation.Metadata.UID
	selected.Delivery = kanameModelDelivery{plan.Profile, plan.ManifestSHA256, public.Data[kanamePublicDigest],
		federation.Data[intentDigest], federation.Data[aclIntentDigest]}
	uid, err := api.kanameModelDeployment(ctx, plan.KanameImage, selected.Fingerprint)
	if err != nil {
		return selected, err
	}
	selected.DeploymentUID = uid
	if err := api.kanameModelCluster(ctx, plan.DatabaseImage, &selected); err != nil {
		return selected, err
	}
	return selected, nil
}

type kanameModelContainer struct {
	Name          string                   `json:"name"`
	Image         string                   `json:"image"`
	RestartPolicy string                   `json:"restartPolicy,omitempty"`
	Env           []kanameModelEnv         `json:"env,omitempty"`
	EnvFrom       []kanameModelEnvFrom     `json:"envFrom,omitempty"`
	VolumeMounts  []platformKeyVolumeMount `json:"volumeMounts,omitempty"`
}

type kanameModelEnv struct {
	Name      string                     `json:"name"`
	Value     string                     `json:"value,omitempty"`
	ValueFrom map[string]json.RawMessage `json:"valueFrom,omitempty"`
}

type kanameModelEnvFrom struct {
	ConfigMapRef struct {
		Name string `json:"name"`
	} `json:"configMapRef"`
}

type kanameModelConfigMapKeyRef struct {
	Name     string `json:"name"`
	Key      string `json:"key"`
	Optional bool   `json:"optional"`
}

func (c kanameModelContainer) matchesPublicationEnv(requireReceipt bool) bool {
	for _, source := range c.EnvFrom {
		if source.ConfigMapRef.Name == kanameModelRecord {
			return false
		}
	}
	found := false
	for _, env := range c.Env {
		var ref kanameModelConfigMapKeyRef
		if raw, ok := env.ValueFrom["configMapKeyRef"]; ok && json.Unmarshal(raw, &ref) != nil {
			return false
		}
		gateName := env.Name == kanameModelReceiptEnv || env.Name == kanameModelStateEnv
		gateKey := ref.Name == kanameModelRecord && (ref.Key == kanameModelReceiptKey || ref.Key == kanameModelStateKey)
		if !gateName && !gateKey {
			continue
		}
		if !requireReceipt || found || env.Name != kanameModelReceiptEnv || env.Value != "" || len(env.ValueFrom) != 1 ||
			ref.Name != kanameModelRecord || ref.Key != kanameModelReceiptKey || ref.Optional {
			return false
		}
		found = true
	}
	return found == requireReceipt
}

func (c kanameModelContainer) matchesPublicationMount(required bool) bool {
	expected := platformKeyVolumeMount{Name: kanameModelStateVolume, MountPath: kanameModelStateMount, ReadOnly: true}
	found := false
	for _, mount := range c.VolumeMounts {
		mountPath := path.Clean(mount.MountPath)
		if mount.Name != expected.Name && mountPath != expected.MountPath && !strings.HasPrefix(mountPath, expected.MountPath+"/") {
			continue
		}
		if found || !required || mount != expected {
			return false
		}
		found = true
	}
	return found == required
}

func kanameModelPublicationVolume(volumes []map[string]json.RawMessage) bool {
	var projection struct {
		DefaultMode int                          `json:"defaultMode"`
		Sources     []map[string]json.RawMessage `json:"sources"`
	}
	found := false
	for _, volume := range volumes {
		var name string
		if json.Unmarshal(volume["name"], &name) != nil {
			return false
		}
		if name != kanameModelStateVolume {
			continue
		}
		if found || len(volume) != 2 || json.Unmarshal(volume["projected"], &projection) != nil {
			return false
		}
		found = true
	}
	if !found || projection.DefaultMode != 0o440 || len(projection.Sources) != 2 {
		return false
	}
	for i, key := range []string{kanameModelStateKey, kanameModelReceiptKey} {
		source := projection.Sources[i]
		var ref struct {
			Name     string `json:"name"`
			Optional bool   `json:"optional"`
			Items    []struct {
				Key  string `json:"key"`
				Path string `json:"path"`
				Mode *int   `json:"mode"`
			} `json:"items"`
		}
		if len(source) != 1 || json.Unmarshal(source["configMap"], &ref) != nil ||
			ref.Name != kanameModelRecord || ref.Optional != (i == 1) || len(ref.Items) != 1 ||
			ref.Items[0].Key != key || ref.Items[0].Path != key || ref.Items[0].Mode != nil {
			return false
		}
	}
	return true
}

func (api *kubernetesAPI) kanameModelDeployment(ctx context.Context, image, fingerprint string) (string, error) {
	var deployment struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   configMetadata `json:"metadata"`
		Spec       struct {
			Template struct {
				Metadata configMetadata `json:"metadata"`
				Spec     struct {
					SA         string                       `json:"serviceAccountName"`
					Init       []kanameModelContainer       `json:"initContainers"`
					Containers []kanameModelContainer       `json:"containers"`
					Volumes    []map[string]json.RawMessage `json:"volumes"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := api.get(ctx, kanameDeploymentPath, &deployment); err != nil {
		return "", err
	}
	pod := deployment.Spec.Template.Spec
	if deployment.APIVersion != "apps/v1" || deployment.Kind != "Deployment" || !kanameReleaseResource(deployment.Metadata, kanameRelease) ||
		!kanameDeliveryAnnotations(deployment.Metadata, fingerprint) || !kanameDeliveryAnnotations(deployment.Spec.Template.Metadata, fingerprint) ||
		pod.SA != kanameRelease || len(pod.Containers) != 1 || pod.Containers[0].Name != kanameRelease || pod.Containers[0].Image != image ||
		len(pod.Init) != 3 || pod.Init[0].Name != "openbao-private-agent" || pod.Init[0].RestartPolicy != "Always" ||
		!kanameImageReference.MatchString(pod.Init[0].Image) ||
		pod.Init[1].Name != "migrate" || pod.Init[1].Image != image || pod.Init[1].RestartPolicy != "" ||
		pod.Init[2].Name != "publish-model" || pod.Init[2].Image != image || pod.Init[2].RestartPolicy != "" {
		return "", errors.New("Kaname deployment does not match the model installation delivery")
	}
	if !pod.Containers[0].matchesPublicationEnv(true) || !pod.Init[0].matchesPublicationEnv(false) ||
		!pod.Init[1].matchesPublicationEnv(false) || !pod.Init[2].matchesPublicationEnv(false) {
		return "", errors.New("Kaname deployment does not match the model publication environment")
	}
	if !kanameModelPublicationVolume(pod.Volumes) || !pod.Containers[0].matchesPublicationMount(false) ||
		!pod.Init[0].matchesPublicationMount(false) || !pod.Init[1].matchesPublicationMount(false) ||
		!pod.Init[2].matchesPublicationMount(true) {
		return "", errors.New("Kaname deployment does not match the model publication projection")
	}
	return deployment.Metadata.UID, nil
}

func (api *kubernetesAPI) kanameModelCluster(ctx context.Context, image string, selected *kanameModelSelection) error {
	var cluster struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   configMetadata `json:"metadata"`
		Spec       struct {
			ImageName string `json:"imageName"`
			Superuser *bool  `json:"enableSuperuserAccess"`
			Bootstrap struct {
				InitDB struct {
					Database string `json:"database"`
					Owner    string `json:"owner"`
				} `json:"initdb"`
			} `json:"bootstrap"`
		} `json:"spec"`
		Status struct {
			Primary    string                          `json:"currentPrimary"`
			SystemID   string                          `json:"systemID"`
			Ready      int                             `json:"readyInstances"`
			Conditions []struct{ Type, Status string } `json:"conditions"`
		} `json:"status"`
	}
	if err := api.get(ctx, kanameClusterPath, &cluster); err != nil {
		return err
	}
	spec, status := cluster.Spec, cluster.Status
	id, err := strconv.ParseInt(status.SystemID, 10, 64)
	ready := 0
	for _, cond := range status.Conditions {
		if cond.Type == "Ready" {
			if cond.Status != "True" {
				return errors.New("Kaname PostgreSQL is not ready")
			}
			ready++
		}
	}
	uid := cluster.Metadata.UID
	if cluster.APIVersion != "postgresql.cnpg.io/v1" || cluster.Kind != "Cluster" || !kanameReleaseResource(cluster.Metadata, "kaname-postgres") ||
		!entityID.MatchString(uid) || uid == "00000000-0000-0000-0000-000000000000" || spec.ImageName != image ||
		spec.Superuser == nil || *spec.Superuser || spec.Bootstrap.InitDB.Database != "kaname" || spec.Bootstrap.InitDB.Owner != "kaname_migrator" ||
		err != nil || id == 0 || strconv.FormatInt(id, 10) != status.SystemID || ready != 1 || status.Ready < 1 || !kanamePrimaryName.MatchString(status.Primary) {
		return errors.New("Kaname PostgreSQL cluster is not the expected ready CNPG installation")
	}
	selected.ClusterUID, selected.Primary, selected.SystemIdentifier = uid, status.Primary, status.SystemID
	return nil
}
