// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	platformKeyState         = "bao-agent-keys-state"
	platformKeyPollPeriod    = time.Second
	platformAgentStartup     = time.Minute
	platformAgentProbePeriod = time.Second
	platformReaderAgentImage = "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
	platformEnvoyNamespace   = "prt-envoy"
	platformEnvoyStockDigest = "@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
)

type ensurePlatformKey func(context.Context, platformsecrets.Key, platformsecrets.Mode) error

var (
	errPlatformKeyConsumerPending = errors.New("the platform key consumer Deployment has no current replica")
	platformEnvoyDigestImage      = regexp.MustCompile(`^[^/@[:space:]]+/[^@[:space:]]+@sha256:[a-f0-9]{64}$`)
)

// WaitForPlatformKeyConsumer waits for the Helm consumer Deployment to have
// a current replica. It does not require the consumer or its Agent to be Ready.
func WaitForPlatformKeyConsumer(ctx context.Context, namespace string, origin *string) error {
	consumer, err := platformKeyConsumer(namespace)
	if err != nil {
		return err
	}
	var api *kubernetesAPI
	if origin == nil {
		api, err = openPlatformKeyAPI()
	} else {
		api, err = openPlatformAPIOrigin(*origin)
	}
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	envoyImage, err := api.platformConsumerImage(ctx, namespace)
	if err != nil {
		return err
	}
	return api.waitForPlatformKeyConsumer(ctx, consumer.Reader, envoyImage)
}

func platformKeyConsumer(namespace string) (FoundationConsumer, error) {
	for _, consumer := range FoundationConsumers() {
		if consumer.Reader.Namespace == namespace {
			return consumer, nil
		}
	}
	return FoundationConsumer{}, errors.New("invalid namespace for platform key initialization")
}

// A Job with a pinned egress rule must dial the IP and port selected by the chart. The service
// VIP can be translated to a different host outside the allowed egress rule.
// TLS still validates the Kubernetes server name and the projected cluster CA.
func platformAPIAuthority(origin string) (string, error) {
	authority, https := strings.CutPrefix(origin, "https://")
	address, err := netip.ParseAddrPort(authority)
	if !https || err != nil || address.String() != authority || address.Port() == 0 ||
		!usableAPIAddress(address.Addr()) || !address.Addr().IsGlobalUnicast() {
		return "", errors.New("invalid Kubernetes API origin for OpenBao bootstrap")
	}
	return authority, nil
}

func openPlatformAPIOrigin(origin string) (*kubernetesAPI, error) {
	authority, err := platformAPIAuthority(origin)
	if err != nil {
		return nil, err
	}
	return openAPIAddress(authority)
}

// The platform key initialization Job uses the Kubernetes Service. Jobs
// with a chart-pinned origin must not fall back to the Service on error.
func openPlatformKeyAPI() (*kubernetesAPI, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.String() != host || !usableAPIAddress(addr) {
		return nil, errors.New("invalid Kubernetes Service IP for platform key initialization")
	}
	return openAPI(host)
}

func (api *kubernetesAPI) platformConsumerImage(ctx context.Context, namespace string) (string, error) {
	if namespace != platformEnvoyNamespace {
		return "", nil
	}
	const name = "bao-agent-keys-config"
	var profile publishedConfigMap
	if err := api.get(ctx, "/api/v1/namespaces/"+namespace+"/configmaps/"+name, &profile); err != nil {
		return "", err
	}
	image := profile.Data["envoy-image"]
	if !publicTrustOwner(profile, name, namespace, "envoy") || !profile.Immutable || len(profile.Data) != 1 ||
		!platformEnvoyDigestImage.MatchString(image) || strings.HasSuffix(image, platformEnvoyStockDigest) {
		return "", errors.New("the Helm Envoy Gateway HMAC image pin is missing or invalid")
	}
	return image, nil
}

func (api *kubernetesAPI) waitForPlatformKeyConsumer(ctx context.Context, reader FoundationRole, envoyImage string) error {
	probe := time.NewTicker(platformKeyPollPeriod)
	defer probe.Stop()
	for {
		_, err := api.platformKeyConsumerUID(ctx, reader, envoyImage)
		if !errors.Is(err, errPlatformKeyConsumerPending) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for platform key consumer Deployment %s/%s: %w", reader.Namespace, reader.ServiceAccount, ctx.Err())
		case <-probe.C:
		}
	}
}

type platformKeyContainer struct {
	Name          string                   `json:"name"`
	Image         string                   `json:"image"`
	Command       []string                 `json:"command"`
	Args          []string                 `json:"args"`
	RestartPolicy string                   `json:"restartPolicy"`
	VolumeMounts  []platformKeyVolumeMount `json:"volumeMounts"`
}

type platformKeyVolumeMount struct {
	Name        string `json:"name"`
	MountPath   string `json:"mountPath"`
	ReadOnly    bool   `json:"readOnly"`
	SubPath     string `json:"subPath"`
	SubPathExpr string `json:"subPathExpr"`
}

type platformKeyEmptyDir struct {
	Medium string `json:"medium"`
}

type platformKeyVolume struct {
	Name     string               `json:"name"`
	EmptyDir *platformKeyEmptyDir `json:"emptyDir"`
}

type platformKeyDeployment struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		configMetadata
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas int32 `json:"replicas"`
		Template struct {
			Spec struct {
				ServiceAccount string                 `json:"serviceAccountName"`
				InitContainers []platformKeyContainer `json:"initContainers"`
				Containers     []platformKeyContainer `json:"containers"`
				Volumes        []platformKeyVolume    `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		Replicas           int32 `json:"replicas"`
		UpdatedReplicas    int32 `json:"updatedReplicas"`
	} `json:"status"`
}

func (api *kubernetesAPI) platformKeyConsumerUID(ctx context.Context, reader FoundationRole, envoyImage string) (string, error) {
	return api.helmKeyConsumerUID(ctx, reader, strings.TrimPrefix(reader.Namespace, "prt-"), envoyImage)
}

func (api *kubernetesAPI) helmKeyConsumerUID(ctx context.Context, reader FoundationRole, release, envoyImage string) (string, error) {
	namespace, name := reader.Namespace, reader.ServiceAccount
	// Each catalog reader's ServiceAccount has the same name as its Deployment.
	path := "/apis/apps/v1/namespaces/" + namespace + "/deployments/" + name
	var deployment platformKeyDeployment
	if err := api.get(ctx, path, &deployment); err != nil {
		if errors.Is(err, errKubernetesNotFound) {
			return "", errPlatformKeyConsumerPending
		}
		return "", fmt.Errorf("could not read platform key consumer Deployment %s/%s: %w", namespace, name, errors.Join(err, ctx.Err()))
	}
	m := deployment.Metadata
	if deployment.APIVersion != "apps/v1" || deployment.Kind != "Deployment" ||
		m.Name != name || m.Namespace != namespace || m.UID == "" || m.ResourceVersion == "" || m.Generation < 1 ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != release || m.Annotations["meta.helm.sh/release-namespace"] != namespace ||
		deployment.Spec.Template.Spec.ServiceAccount != reader.ServiceAccount || !deployment.hasPlatformKeyConsumerContainer(namespace, name, envoyImage) {
		return "", fmt.Errorf("unexpected installation for platform key consumer Deployment %s/%s", namespace, name)
	}
	if deployment.Spec.Replicas < 1 || deployment.Status.ObservedGeneration != m.Generation ||
		deployment.Status.Replicas < 1 || deployment.Status.UpdatedReplicas < 1 {
		return "", errPlatformKeyConsumerPending
	}
	return m.UID, nil
}

func (d *platformKeyDeployment) hasPlatformKeyConsumerContainer(namespace, name, envoyImage string) bool {
	pod := d.Spec.Template.Spec
	if namespace == "prt-kaname" {
		return slices.ContainsFunc(pod.InitContainers, func(c platformKeyContainer) bool {
			return c.Name == "openbao-private-agent" && c.Image == platformReaderAgentImage && c.RestartPolicy == "Always" &&
				slices.Equal(c.Command, []string{"/usr/bin/bao"}) && slices.Equal(c.Args, []string{"agent", "-config=/etc/iori/bao-private-agent/agent.hcl"}) &&
				slices.Contains(c.VolumeMounts, platformKeyVolumeMount{Name: "bao-private", MountPath: "/var/run/kaname/bao-private"}) &&
				slices.Contains(c.VolumeMounts, platformKeyVolumeMount{Name: "bao-keys", MountPath: "/var/run/kaname/bao-keys"})
		}) && memoryKeyVolume(pod.Volumes, "bao-private") && memoryKeyVolume(pod.Volumes, "bao-keys")
	}
	if name == foundationD5LeaseSigner().ServiceAccount {
		return slices.ContainsFunc(pod.InitContainers, func(c platformKeyContainer) bool {
			return c.Name == "openbao-d5-key-agent" && c.Image == platformReaderAgentImage && c.RestartPolicy == "" &&
				slices.Equal(c.Command, []string{"/usr/bin/bao"}) && slices.Equal(c.Args, []string{"agent", "-config=/etc/iori-d5-agent/agent.hcl"}) &&
				slices.Contains(c.VolumeMounts, platformKeyVolumeMount{Name: "d5-agent-output", MountPath: "/var/run/iori/d5-agent"})
		}) && memoryKeyVolume(pod.Volumes, "d5-agent-output")
	}
	const configPath = "-config=/etc/iori-openbao-agent/agent.hcl"
	agent := slices.IndexFunc(pod.InitContainers, func(c platformKeyContainer) bool {
		return c.Name == "openbao-agent" && c.Image == platformReaderAgentImage && c.RestartPolicy == "" &&
			slices.Equal(c.Command, []string{"/usr/bin/bao"}) && slices.Equal(c.Args, []string{"agent", configPath})
	})
	if agent < 0 || namespace != platformEnvoyNamespace {
		return agent >= 0
	}
	const hmacVolume, hmacPath = "envoy-hmac", "/run/iori/envoy-hmac"
	return envoyImage != "" &&
		memoryKeyVolume(pod.Volumes, hmacVolume) &&
		slices.Contains(pod.InitContainers[agent].VolumeMounts, platformKeyVolumeMount{Name: hmacVolume, MountPath: hmacPath}) &&
		slices.ContainsFunc(pod.Containers, func(c platformKeyContainer) bool {
			return c.Name == "envoy-gateway" && c.Image == envoyImage && len(c.Command) == 0 &&
				slices.Equal(c.Args, []string{"server", "--config-path=/config/envoy-gateway.yaml"}) &&
				slices.Contains(c.VolumeMounts, platformKeyVolumeMount{Name: hmacVolume, MountPath: hmacPath, ReadOnly: true})
		})
}

func memoryKeyVolume(volumes []platformKeyVolume, name string) bool {
	return slices.ContainsFunc(volumes, func(v platformKeyVolume) bool {
		return v.Name == name && v.EmptyDir != nil && v.EmptyDir.Medium == "Memory"
	})
}

func (api *kubernetesAPI) reconcilePlatformKeys(ctx context.Context, consumer FoundationConsumer, envoyImage string, ensure ensurePlatformKey) error {
	namespace, keys := consumer.Reader.Namespace, consumer.Keys
	path := "/api/v1/namespaces/" + namespace + "/configmaps/" + platformKeyState
	current, err := api.readPlatformKeyState(ctx, path, namespace)
	if err != nil {
		return err
	}
	consumerUID, err := api.platformKeyConsumerUID(ctx, consumer.Reader, envoyImage)
	if err != nil {
		return err
	}
	if !current.Immutable {
		for _, key := range keys {
			saved, err := api.readPlatformKeyState(ctx, path, namespace)
			if err != nil {
				return err
			}
			if saved.Metadata.UID != current.Metadata.UID {
				return errors.New("the platform key state ConfigMap was replaced")
			}
			changed := saved.Metadata.ResourceVersion != current.Metadata.ResourceVersion
			if saved.Immutable && changed {
				// A concurrent reconciliation completed the same reservation.
				current = saved
				break
			}
			if saved.Immutable || changed {
				return errors.New("the platform key reservation changed during bootstrap")
			}
			uid, err := api.platformKeyConsumerUID(ctx, consumer.Reader, envoyImage)
			if err != nil {
				return err
			}
			if uid != consumerUID {
				return errors.New("the platform key consumer Deployment was replaced during bootstrap")
			}
			if err := ensure(ctx, key, platformsecrets.ModeBootstrap); err != nil {
				return errors.Join(fmt.Errorf("could not initialize platform key %s", key), ctx.Err())
			}
		}
	}

	for _, key := range keys {
		if err := ensure(ctx, key, platformsecrets.ModeVerify); err != nil {
			return errors.Join(fmt.Errorf("could not verify platform key %s", key), ctx.Err())
		}
	}
	if observed, err := api.platformKeyConsumerUID(ctx, consumer.Reader, envoyImage); err != nil || observed != consumerUID {
		return errors.Join(errors.New("the platform key consumer changed before readiness publication"), err)
	}
	return api.confirmPlatformKeyState(ctx, path, namespace, current)
}

func (api *kubernetesAPI) readPlatformKeyState(ctx context.Context, path, namespace string) (publishedConfigMap, error) {
	var cm publishedConfigMap
	if err := api.get(ctx, path, &cm); err != nil {
		return publishedConfigMap{}, errors.Join(errors.New("could not read the Helm platform key state ConfigMap"), err, ctx.Err())
	}
	m := cm.Metadata
	if cm.APIVersion != "v1" || cm.Kind != "ConfigMap" || m.Name != platformKeyState || m.Namespace != namespace ||
		m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" || m.Annotations["meta.helm.sh/release-name"] != strings.TrimPrefix(namespace, "prt-") ||
		m.Annotations["meta.helm.sh/release-namespace"] != namespace || len(cm.BinaryData) != 0 {
		return publishedConfigMap{}, errors.New("unexpected owner or type for the platform key state ConfigMap")
	}
	if cm.Immutable {
		if len(cm.Data) != 2 || cm.Data["phase"] != "ready" || cm.Data["format"] != "1" {
			return publishedConfigMap{}, errors.New("invalid immutable platform key state")
		}
	} else if len(cm.Data) != 0 {
		return publishedConfigMap{}, errors.New("the mutable platform key reservation contains data")
	}
	return cm, nil
}

func (api *kubernetesAPI) confirmPlatformKeyState(ctx context.Context, path, namespace string, current publishedConfigMap) error {
	var writeErr error
	if !current.Immutable {
		payload, err := json.Marshal(struct {
			Metadata  map[string]string `json:"metadata"`
			Immutable bool              `json:"immutable"`
			Data      map[string]string `json:"data"`
		}{
			Metadata:  map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion},
			Immutable: true,
			Data:      map[string]string{"phase": "ready", "format": "1"},
		})
		if err != nil {
			return errors.New("could not prepare the immutable platform key state")
		}
		writeErr = api.request(ctx, http.MethodPatch, path, payload, nil)
	}
	// Reconcile a conflict or a lost response using the original object UID
	// and an observed new resource version with the full ready state.
	saved, err := api.readPlatformKeyState(ctx, path, namespace)
	if err != nil || saved.Metadata.UID != current.Metadata.UID || !saved.Immutable ||
		(!current.Immutable && saved.Metadata.ResourceVersion == current.Metadata.ResourceVersion) {
		return errors.Join(errors.New("could not confirm the immutable platform key state"), writeErr, err)
	}
	return nil
}
