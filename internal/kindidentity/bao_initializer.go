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
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	platformKeyRelease       = "bao-agent-keys"
	platformKeyState         = platformKeyRelease + "-state"
	platformAgentStartup     = time.Minute
	platformAgentProbePeriod = time.Second
)

type ensurePlatformKey func(context.Context, platformsecrets.Key, platformsecrets.Mode) error

// InitializePlatformKeys runs in the system installation Job. The Helm
// reservation grants bootstrap for this namespace until the keys are verified
// and the reservation becomes immutable.
func InitializePlatformKeys(ctx context.Context, namespace string) error {
	var keys []platformsecrets.Key
	for _, consumer := range FoundationConsumers() {
		if consumer.Initializer.Namespace == namespace {
			keys = consumer.Keys
			break
		}
	}
	if len(keys) == 0 {
		return errors.New("invalid namespace for platform key initialization")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.String() != host || !usableAPIAddress(addr) {
		return errors.New("invalid Kubernetes Service IP for platform key initialization")
	}
	api, err := openAPI(host)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	return api.initializePlatformKeys(ctx, namespace, keys, platformsecrets.EnsureWithAgent)
}

func (api *kubernetesAPI) initializePlatformKeys(ctx context.Context, namespace string, keys []platformsecrets.Key, ensure ensurePlatformKey) error {
	path := "/api/v1/namespaces/" + namespace + "/configmaps/" + platformKeyState
	current, err := api.readPlatformKeyState(ctx, path, namespace)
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
