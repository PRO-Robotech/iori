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
	platformKeyRelease       = "bao-agent-keys"
	platformKeyState         = platformKeyRelease + "-state"
	platformKeyPollPeriod    = time.Second
	platformAgentStartup     = time.Minute
	platformAgentProbePeriod = time.Second
	platformReaderAgentImage = "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
	platformEnvoyNamespace   = "prt-envoy"
	platformEnvoyImageFile   = "/var/run/iori/kind-identity/kubernetes/envoy-image"
	platformEnvoyStockDigest = "@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
)

type ensurePlatformKey func(context.Context, platformsecrets.Key, platformsecrets.Mode) error

var (
	errPlatformKeyConsumerPending = errors.New("the platform key consumer Deployment has no current replica")
	platformEnvoyDigestImage      = regexp.MustCompile(`^[^/@[:space:]]+/[^@[:space:]]+@sha256:[a-f0-9]{64}$`)
)

// InitializePlatformKeys runs in the system installation Job. The Helm
// reservation grants bootstrap for this namespace until the keys are verified
// and the reservation becomes immutable.
func InitializePlatformKeys(ctx context.Context, namespace string) error {
	consumer, err := platformKeyConsumer(namespace)
	if err != nil {
		return err
	}
	api, err := openPlatformKeyAPI()
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	envoyImage, err := readPlatformEnvoyImage(namespace)
	if err != nil {
		return err
	}
	return api.initializePlatformKeys(ctx, consumer, envoyImage, platformsecrets.EnsureWithAgent)
}

// WaitForPlatformKeyConsumer runs before the Job's OpenBao Agent starts.
// A replica can be present while the application's init containers await keys.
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
	envoyImage, err := readPlatformEnvoyImage(namespace)
	if err != nil {
		return err
	}
	return api.waitForPlatformKeyConsumer(ctx, consumer.Reader, envoyImage)
}

func platformKeyConsumer(namespace string) (FoundationConsumer, error) {
	for _, consumer := range FoundationConsumers() {
		if consumer.Initializer.Namespace == namespace {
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

// The standalone bao-agent-keys chart uses the Kubernetes Service. Jobs
// with a chart-pinned origin must not fall back to the Service on error.
func openPlatformKeyAPI() (*kubernetesAPI, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.String() != host || !usableAPIAddress(addr) {
		return nil, errors.New("invalid Kubernetes Service IP for platform key initialization")
	}
	return openAPI(host)
}

func readPlatformEnvoyImage(namespace string) (string, error) {
	if namespace != platformEnvoyNamespace {
		return "", nil
	}
	image, err := readProjected(platformEnvoyImageFile)
	if err != nil || !platformEnvoyDigestImage.Match(image) || strings.HasSuffix(string(image), platformEnvoyStockDigest) {
		return "", errors.New("the projected Envoy Gateway HMAC image pin is missing or invalid")
	}
	return string(image), nil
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
	release := strings.TrimPrefix(namespace, "prt-")
	m := deployment.Metadata
	if deployment.APIVersion != "apps/v1" || deployment.Kind != "Deployment" ||
		m.Name != name || m.Namespace != namespace || m.UID == "" || m.ResourceVersion == "" || m.Generation < 1 ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != release || m.Annotations["meta.helm.sh/release-namespace"] != namespace ||
		deployment.Spec.Template.Spec.ServiceAccount != reader.ServiceAccount || !deployment.hasPlatformKeyConsumerContainer(namespace, envoyImage) {
		return "", fmt.Errorf("unexpected installation for platform key consumer Deployment %s/%s", namespace, name)
	}
	if deployment.Spec.Replicas < 1 || deployment.Status.ObservedGeneration != m.Generation ||
		deployment.Status.Replicas < 1 || deployment.Status.UpdatedReplicas < 1 {
		return "", errPlatformKeyConsumerPending
	}
	return m.UID, nil
}

func (d *platformKeyDeployment) hasPlatformKeyConsumerContainer(namespace, envoyImage string) bool {
	pod := d.Spec.Template.Spec
	configPath := "-config=/etc/iori-openbao-agent/agent.hcl"
	if namespace == "prt-kaname" {
		configPath = "-config=/etc/iori/bao-agent/agent.hcl"
	}
	agent := slices.IndexFunc(pod.InitContainers, func(c platformKeyContainer) bool {
		return c.Name == "openbao-agent" && c.Image == platformReaderAgentImage && c.RestartPolicy == "" &&
			slices.Equal(c.Command, []string{"/usr/bin/bao"}) && slices.Equal(c.Args, []string{"agent", configPath})
	})
	if agent < 0 || namespace != platformEnvoyNamespace {
		return agent >= 0
	}
	const hmacVolume, hmacPath = "envoy-hmac", "/run/iori/envoy-hmac"
	return envoyImage != "" &&
		slices.ContainsFunc(pod.Volumes, func(v platformKeyVolume) bool {
			return v.Name == hmacVolume && v.EmptyDir != nil && v.EmptyDir.Medium == "Memory"
		}) &&
		slices.Contains(pod.InitContainers[agent].VolumeMounts, platformKeyVolumeMount{Name: hmacVolume, MountPath: hmacPath}) &&
		slices.ContainsFunc(pod.Containers, func(c platformKeyContainer) bool {
			return c.Name == "envoy-gateway" && c.Image == envoyImage && len(c.Command) == 0 &&
				slices.Equal(c.Args, []string{"server", "--config-path=/config/envoy-gateway.yaml"}) &&
				slices.Contains(c.VolumeMounts, platformKeyVolumeMount{Name: hmacVolume, MountPath: hmacPath, ReadOnly: true})
		})
}

func (api *kubernetesAPI) initializePlatformKeys(ctx context.Context, consumer FoundationConsumer, envoyImage string, ensure ensurePlatformKey) error {
	namespace, keys := consumer.Initializer.Namespace, consumer.Keys
	path := "/api/v1/namespaces/" + namespace + "/configmaps/" + platformKeyState
	current, err := api.readPlatformKeyState(ctx, path, namespace)
	if err != nil {
		return err
	}
	consumerUID, err := api.platformKeyConsumerUID(ctx, consumer.Reader, envoyImage)
	if err != nil {
		return err
	}
	// Probe using verification so a retry while the Agent starts cannot repeat
	// a write. Confirmed absence is a valid readiness signal on a cold install.
	probeErr := waitForPlatformAgent(ctx, keys[0], ensure)
	if probeErr != nil && !errors.Is(probeErr, platformsecrets.ErrNotFound) {
		return probeErr
	}
	if current.Immutable {
		if probeErr != nil {
			return fmt.Errorf("required platform key %s is absent", keys[0])
		}
		keys = keys[1:] // The successful startup probe verified the first key.
	} else {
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
				// A concurrent Job completed the same reservation.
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
	return api.confirmPlatformKeyState(ctx, path, namespace, current)
}

func waitForPlatformAgent(ctx context.Context, key platformsecrets.Key, ensure ensurePlatformKey) error {
	startup, cancel := context.WithTimeout(ctx, platformAgentStartup)
	defer cancel()
	probe := time.NewTicker(platformAgentProbePeriod)
	defer probe.Stop()
	for startup.Err() == nil {
		err := ensure(startup, key, platformsecrets.ModeVerify)
		if startup.Err() == nil && (err == nil || errors.Is(err, platformsecrets.ErrNotFound)) {
			return err
		}
		select {
		case <-startup.Done():
		case <-probe.C:
		}
	}
	return fmt.Errorf("platform key Agent did not become ready: %w", startup.Err())
}

func (api *kubernetesAPI) readPlatformKeyState(ctx context.Context, path, namespace string) (publishedConfigMap, error) {
	var cm publishedConfigMap
	if err := api.get(ctx, path, &cm); err != nil {
		return publishedConfigMap{}, errors.Join(errors.New("could not read the Helm platform key state ConfigMap"), err, ctx.Err())
	}
	m := cm.Metadata
	if cm.APIVersion != "v1" || cm.Kind != "ConfigMap" || m.Name != platformKeyState || m.Namespace != namespace ||
		m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" || m.Annotations["meta.helm.sh/release-name"] != platformKeyRelease ||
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
