// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestPlatformKeyInitializationModes(t *testing.T) {
	for _, consumer := range FoundationConsumers() {
		for _, ready := range []bool{false, true} {
			label := "/bootstrap"
			if ready {
				label = "/verify"
			}
			t.Run(consumer.Initializer.Namespace+label, func(t *testing.T) {
				f := newPlatformKeyFixture(t, consumer)
				if ready {
					f.markReady()
				}
				var calls []platformKeyCall
				ensure := func(_ context.Context, key platformsecrets.Key, mode platformsecrets.Mode) error {
					calls = append(calls, platformKeyCall{key, mode})
					if !ready && len(calls) == 1 {
						return platformsecrets.ErrNotFound
					}
					return nil
				}
				want := []platformKeyCall{{consumer.Keys[0], platformsecrets.ModeVerify}}
				remaining := consumer.Keys[1:]
				wantPatches := 0
				if !ready {
					for _, key := range consumer.Keys {
						want = append(want, platformKeyCall{key, platformsecrets.ModeBootstrap})
					}
					wantPatches = 1
					remaining = consumer.Keys
				}
				for _, key := range remaining {
					want = append(want, platformKeyCall{key, platformsecrets.ModeVerify})
				}
				f.onPatch = func() (int, error) {
					if !slices.Equal(calls, want) {
						t.Fatal("the state was patched before all keys were verified")
					}
					f.markReady()
					return http.StatusOK, nil
				}
				if err := f.run(t.Context(), ensure); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(calls, want) || f.patches != wantPatches {
					t.Fatalf("unexpected key calls %v or patch count %d", calls, f.patches)
				}
				if f.gets < 2 || !f.state.Immutable {
					t.Fatal("expected an immutable readback")
				}
			})
		}
	}
}

func TestPlatformKeyInitializationRejectsInvalidReservation(t *testing.T) {
	for name, mutate := range map[string]func(*publishedConfigMap){
		"former subrelease": func(cm *publishedConfigMap) { cm.Metadata.Annotations["meta.helm.sh/release-name"] = "bao-agent-keys" },
		"foreign release":   func(cm *publishedConfigMap) { cm.Metadata.Annotations["meta.helm.sh/release-name"] = "foreign" },
		"foreign namespace": func(cm *publishedConfigMap) { cm.Metadata.Annotations["meta.helm.sh/release-namespace"] = "foreign" },
		"foreign manager":   func(cm *publishedConfigMap) { cm.Metadata.Labels["app.kubernetes.io/managed-by"] = "foreign" },
		"wrong namespace":   func(cm *publishedConfigMap) { cm.Metadata.Namespace = "foreign" },
		"wrong name":        func(cm *publishedConfigMap) { cm.Metadata.Name = "foreign" },
		"wrong API version": func(cm *publishedConfigMap) { cm.APIVersion = "v2" },
		"wrong kind":        func(cm *publishedConfigMap) { cm.Kind = "Secret" },
		"UID absent":        func(cm *publishedConfigMap) { cm.Metadata.UID = "" },
		"version absent":    func(cm *publishedConfigMap) { cm.Metadata.ResourceVersion = "" },
		"deleting":          func(cm *publishedConfigMap) { now := time.Now(); cm.Metadata.DeletionTimestamp = &now },
		"owned":             func(cm *publishedConfigMap) { cm.Metadata.OwnerReferences = []json.RawMessage{json.RawMessage(`{}`)} },
		"binary data":       func(cm *publishedConfigMap) { cm.BinaryData = map[string]string{"foreign": "Zm9yZWlnbg=="} },
		"mutable ready":     func(cm *publishedConfigMap) { cm.Data = map[string]string{"phase": "ready", "format": "1"} },
		"immutable empty":   func(cm *publishedConfigMap) { cm.Immutable = true },
		"immutable old format": func(cm *publishedConfigMap) {
			cm.Immutable = true
			cm.Data = map[string]string{"phase": "ready", "format": "0"}
		},
		"immutable extra data": func(cm *publishedConfigMap) {
			cm.Immutable = true
			cm.Data = map[string]string{"phase": "ready", "format": "1", "extra": "foreign"}
		},
		"missing": func(cm *publishedConfigMap) { *cm = publishedConfigMap{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlatformKeyFixture(t, FoundationConsumers()[0])
			mutate(&f.state)
			if err := f.run(t.Context(), func(context.Context, platformsecrets.Key, platformsecrets.Mode) error {
				t.Fatal("Agent called for an invalid reservation")
				return nil
			}); err == nil || f.patches != 0 {
				t.Fatalf("invalid reservation accepted: %v", err)
			}
		})
	}
}

func TestPlatformKeyInitializationConfirmsSameState(t *testing.T) {
	for _, tc := range []struct {
		name    string
		patch   func(*platformKeyFixture) (int, error)
		wantErr bool
	}{
		{"lost response", func(f *platformKeyFixture) (int, error) {
			f.markReady()
			return 0, io.ErrUnexpectedEOF
		}, false},
		{"concurrent completion", func(f *platformKeyFixture) (int, error) {
			f.markReady()
			return http.StatusConflict, nil
		}, false},
		{"unrelated conflict", func(f *platformKeyFixture) (int, error) {
			f.state.Metadata.ResourceVersion = "2"
			return http.StatusConflict, nil
		}, true},
		{"replacement", func(f *platformKeyFixture) (int, error) {
			f.markReady()
			f.state.Metadata.UID = "replacement"
			return http.StatusOK, nil
		}, true},
		{"unchanged version", func(f *platformKeyFixture) (int, error) {
			f.markReady()
			f.state.Metadata.ResourceVersion = "1"
			return http.StatusOK, nil
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlatformKeyFixture(t, FoundationConsumers()[0])
			f.onPatch = func() (int, error) { return tc.patch(f) }
			err := f.run(t.Context(), func(context.Context, platformsecrets.Key, platformsecrets.Mode) error { return nil })
			if (err != nil) != tc.wantErr || f.patches != 1 || f.gets != 2+len(f.consumer.Keys) {
				t.Fatalf("unexpected PATCH reconciliation or request counts: %v", err)
			}
		})
	}
}

func TestPlatformKeyInitializationStopsWhenBootstrapReservationChanges(t *testing.T) {
	for name, mutate := range map[string]func(*platformKeyFixture){
		"completed":         func(f *platformKeyFixture) { f.markReady() },
		"changed version":   func(f *platformKeyFixture) { f.state.Metadata.ResourceVersion = "2" },
		"replacement":       func(f *platformKeyFixture) { f.state.Metadata.UID = "replacement" },
		"inconsistent read": func(f *platformKeyFixture) { f.markReady(); f.state.Metadata.ResourceVersion = "1" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlatformKeyFixture(t, FoundationConsumers()[0])
			writes := 0
			err := f.run(t.Context(), func(_ context.Context, _ platformsecrets.Key, mode platformsecrets.Mode) error {
				if mode == platformsecrets.ModeBootstrap {
					writes++
					mutate(f)
				}
				return nil
			})
			if (err == nil) != (name == "completed") || writes != 1 || f.patches != 0 {
				t.Fatalf("unexpected result after reservation change: %v, %d writes, %d patches", err, writes, f.patches)
			}
		})
	}
}

func TestPlatformKeyInitializationFailsClosedOnUnverifiedKeys(t *testing.T) {
	for _, ready := range []bool{false, true} {
		f := newPlatformKeyFixture(t, FoundationConsumers()[0])
		if ready {
			f.markReady()
		}
		err := f.run(t.Context(), func(_ context.Context, key platformsecrets.Key, mode platformsecrets.Mode) error {
			if ready && mode != platformsecrets.ModeVerify {
				t.Fatal("a sealed reservation allowed bootstrap")
			}
			if key == f.consumer.Keys[1] && mode == platformsecrets.ModeVerify {
				if ready {
					return platformsecrets.ErrNotFound
				}
				return errors.New("sensitive response content")
			}
			return nil
		})
		if err == nil || strings.Contains(err.Error(), "sensitive response content") || f.patches != 0 {
			t.Fatalf("unexpected result for an unverified key: %v", err)
		}
	}
}

const testEnvoyHMACImage = "fixture.test/iori-envoy-gateway:v1.10.1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestPlatformKeyAgentStartupRetriesVerificationOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, limit := range []time.Duration{platformAgentStartup, 2 * platformAgentProbePeriod} {
			ctx := t.Context()
			cancel := func() {}
			if limit < platformAgentStartup {
				ctx, cancel = context.WithTimeout(ctx, limit)
			}
			start := time.Now()
			attempts := 0
			err := waitForPlatformAgent(ctx, platformsecrets.IoriPreconditions, func(_ context.Context, _ platformsecrets.Key, mode platformsecrets.Mode) error {
				if mode != platformsecrets.ModeVerify {
					t.Fatal("startup probe attempted bootstrap")
				}
				attempts++
				return errors.New("Agent unavailable")
			})
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != limit || attempts < 2 {
				t.Fatalf("unexpected startup timing: %v, %d attempts", err, attempts)
			}
		}
		attempts := 0
		err := waitForPlatformAgent(t.Context(), platformsecrets.IoriPreconditions, func(_ context.Context, _ platformsecrets.Key, mode platformsecrets.Mode) error {
			if mode != platformsecrets.ModeVerify {
				t.Fatal("startup probe attempted bootstrap")
			}
			attempts++
			if attempts < 3 {
				return errors.New("Agent unavailable")
			}
			return platformsecrets.ErrNotFound
		})
		if !errors.Is(err, platformsecrets.ErrNotFound) || attempts != 3 {
			t.Fatalf("unexpected response once the Agent is ready: %v, %d attempts", err, attempts)
		}
	})
}

func TestPlatformKeyWaitUsesCurrentReplicaBeforeReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPlatformKeyFixture(t, FoundationConsumers()[0])
		deployment := f.deployment
		f.onDeploymentRead = func() {
			switch f.deploymentGets {
			case 1:
				f.deployment = platformKeyDeployment{}
			case 2:
				f.deployment = deployment
				f.deployment.Status.Replicas = 0
			case 3:
				f.deployment = deployment
				f.deployment.Metadata.Generation++
			case 4:
				f.deployment = deployment
				f.deployment.Status.UpdatedReplicas = 0
			case 5:
				f.deployment = deployment
			default:
				t.Fatal("did not accept a current replica")
			}
		}
		api := f.api()
		if err := api.waitForPlatformKeyConsumer(t.Context(), f.consumer.Reader, testEnvoyHMACImage); err != nil {
			t.Fatal(err)
		}
		if f.deploymentGets != 5 || f.gets != 0 || f.patches != 0 {
			t.Fatal("waiter did not restrict itself to the consumer Deployment")
		}
	})
}

func TestPlatformKeyWaitTimesOutWithoutReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPlatformKeyFixture(t, FoundationConsumers()[2])
		f.deployment.Status.Replicas = 0
		api := f.api()
		ctx, cancel := context.WithTimeout(t.Context(), 2*platformKeyPollPeriod)
		defer cancel()
		if err := api.waitForPlatformKeyConsumer(ctx, f.consumer.Reader, testEnvoyHMACImage); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unexpected wait result: %v", err)
		}
		if f.deploymentGets < 2 || f.gets != 0 || f.patches != 0 {
			t.Fatal("waiter did not poll only the Envoy Deployment")
		}
	})
}

func TestPlatformKeyInitializationRejectsUnqualifiedConsumer(t *testing.T) {
	upstreamAgentImage := strings.TrimPrefix(platformReaderAgentImage, "172.18.0.1:30555/iori/upstream/")
	for name, mutate := range map[string]func(*platformKeyDeployment){
		"wrong API version":     func(d *platformKeyDeployment) { d.APIVersion = "apps/v1beta1" },
		"wrong kind":            func(d *platformKeyDeployment) { d.Kind = "StatefulSet" },
		"wrong name":            func(d *platformKeyDeployment) { d.Metadata.Name = "other" },
		"wrong namespace":       func(d *platformKeyDeployment) { d.Metadata.Namespace = "other" },
		"missing UID":           func(d *platformKeyDeployment) { d.Metadata.UID = "" },
		"missing version":       func(d *platformKeyDeployment) { d.Metadata.ResourceVersion = "" },
		"missing generation":    func(d *platformKeyDeployment) { d.Metadata.Generation = 0 },
		"deleting":              func(d *platformKeyDeployment) { now := time.Now(); d.Metadata.DeletionTimestamp = &now },
		"foreign release":       func(d *platformKeyDeployment) { d.Metadata.Annotations["meta.helm.sh/release-name"] = "other" },
		"foreign manager":       func(d *platformKeyDeployment) { d.Metadata.Labels["app.kubernetes.io/managed-by"] = "other" },
		"foreign namespace":     func(d *platformKeyDeployment) { d.Metadata.Annotations["meta.helm.sh/release-namespace"] = "other" },
		"wrong service account": func(d *platformKeyDeployment) { d.Spec.Template.Spec.ServiceAccount = "other" },
		"wrong agent image":     func(d *platformKeyDeployment) { d.Spec.Template.Spec.InitContainers[0].Image = upstreamAgentImage },
		"wrong agent mode":      func(d *platformKeyDeployment) { d.Spec.Template.Spec.InitContainers[0].Args = []string{"version"} },
		"missing agent":         func(d *platformKeyDeployment) { d.Spec.Template.Spec.InitContainers = nil },
		"no reported replicas":  func(d *platformKeyDeployment) { d.Status.Replicas = 0 },
		"only old replicas":     func(d *platformKeyDeployment) { d.Status.UpdatedReplicas = 0 },
		"stale status":          func(d *platformKeyDeployment) { d.Status.ObservedGeneration-- },
		"scaled to zero":        func(d *platformKeyDeployment) { d.Spec.Replicas = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlatformKeyFixture(t, FoundationConsumers()[0])
			mutate(&f.deployment)
			if err := f.run(t.Context(), func(context.Context, platformsecrets.Key, platformsecrets.Mode) error {
				t.Fatal("Agent called without a qualifying consumer")
				return nil
			}); err == nil || f.patches != 0 {
				t.Fatalf("unqualified consumer accepted: %v", err)
			}
		})
	}
	for name, mutate := range map[string]func(*platformKeyDeployment){
		"missing Envoy container": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.Containers = nil
		},
		"stock Envoy image": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.Containers[0].Image = "docker.io/envoyproxy/gateway:v1.10.1" + platformEnvoyStockDigest
		},
		"missing Envoy Agent": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.InitContainers = nil
		},
		"Envoy Agent sidecar": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.InitContainers[0].RestartPolicy = "Always"
		},
		"unprotected Envoy mount": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.Containers[0].VolumeMounts[0].ReadOnly = false
		},
		"Envoy key volume backed by disk": func(d *platformKeyDeployment) {
			d.Spec.Template.Spec.Volumes[0].EmptyDir.Medium = ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlatformKeyFixture(t, FoundationConsumers()[2])
			mutate(&f.deployment)
			if err := f.run(t.Context(), func(context.Context, platformsecrets.Key, platformsecrets.Mode) error {
				t.Fatal("Agent called without the pinned Envoy HMAC consumer")
				return nil
			}); err == nil || f.patches != 0 {
				t.Fatalf("unqualified Envoy accepted: %v", err)
			}
		})
	}
}

func TestPlatformKeyInitializationRechecksConsumerAfterAgentStarts(t *testing.T) {
	f := newPlatformKeyFixture(t, FoundationConsumers()[1])
	err := f.run(t.Context(), func(_ context.Context, _ platformsecrets.Key, mode platformsecrets.Mode) error {
		if mode != platformsecrets.ModeVerify {
			t.Fatal("bootstrap permitted after the observed Deployment was replaced")
		}
		f.deployment.Metadata.UID = "replacement"
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "replaced during bootstrap") || f.patches != 0 {
		t.Fatalf("replacement accepted: %v", err)
	}
}

func TestInitializePlatformKeysRejectsUnpinnedInputs(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "kubernetes.example.test")
	if err := InitializePlatformKeys(t.Context(), "default"); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatal("unexpected result for a foreign namespace")
	}
	if err := InitializePlatformKeys(t.Context(), FoundationConsumers()[0].Initializer.Namespace); err == nil || !strings.Contains(err.Error(), "Service IP") {
		t.Fatal("unexpected result for a DNS hostname")
	}
	if err := WaitForPlatformKeyConsumer(t.Context(), FoundationConsumers()[0].Initializer.Namespace, nil); err == nil || !strings.Contains(err.Error(), "Service IP") {
		t.Fatal("waiter accepted a DNS hostname")
	}
}

type platformKeyCall struct {
	key  platformsecrets.Key
	mode platformsecrets.Mode
}

type platformKeyFixture struct {
	t                *testing.T
	consumer         FoundationConsumer
	state            publishedConfigMap
	deployment       platformKeyDeployment
	deploymentGets   int
	gets             int
	patches          int
	onDeploymentRead func()
	onPatch          func() (int, error)
}

func newPlatformKeyFixture(t *testing.T, consumer FoundationConsumer) *platformKeyFixture {
	namespace := consumer.Initializer.Namespace
	f := &platformKeyFixture{
		t: t, consumer: consumer,
		deployment: newPlatformKeyDeployment(consumer.Reader),
		state: publishedConfigMap{
			Kind: "ConfigMap", APIVersion: "v1",
			Metadata: configMetadata{
				Name: platformKeyState, Namespace: namespace, UID: "test-uid", ResourceVersion: "1",
				Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{
					"meta.helm.sh/release-name": strings.TrimPrefix(namespace, "prt-"), "meta.helm.sh/release-namespace": namespace,
				},
			},
		},
	}
	f.onPatch = func() (int, error) {
		f.markReady()
		return http.StatusOK, nil
	}
	return f
}

func newPlatformKeyDeployment(reader FoundationRole) platformKeyDeployment {
	d := platformKeyDeployment{Kind: "Deployment", APIVersion: "apps/v1"}
	d.Metadata.configMetadata = configMetadata{
		Name: reader.ServiceAccount, Namespace: reader.Namespace, UID: "deployment-uid", ResourceVersion: "5",
		Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
		Annotations: map[string]string{
			"meta.helm.sh/release-name": strings.TrimPrefix(reader.Namespace, "prt-"), "meta.helm.sh/release-namespace": reader.Namespace,
		},
	}
	d.Metadata.Generation = 2
	d.Spec.Replicas = 1
	d.Status.Replicas = 1
	d.Status.UpdatedReplicas = 1
	d.Status.ObservedGeneration = 2
	d.Spec.Template.Spec.ServiceAccount = reader.ServiceAccount
	switch reader.Namespace {
	case "prt-envoy":
		d.Spec.Template.Spec.Containers = []platformKeyContainer{{
			Name: "envoy-gateway", Image: testEnvoyHMACImage, Args: []string{"server", "--config-path=/config/envoy-gateway.yaml"},
			VolumeMounts: []platformKeyVolumeMount{{Name: "envoy-hmac", MountPath: "/run/iori/envoy-hmac", ReadOnly: true}},
		}}
		d.Spec.Template.Spec.InitContainers = []platformKeyContainer{{
			Name: "openbao-agent", Image: platformReaderAgentImage, Command: []string{"/usr/bin/bao"}, Args: []string{"agent", "-config=/etc/iori-openbao-agent/agent.hcl"},
			VolumeMounts: []platformKeyVolumeMount{{Name: "envoy-hmac", MountPath: "/run/iori/envoy-hmac"}},
		}}
		d.Spec.Template.Spec.Volumes = []platformKeyVolume{{Name: "envoy-hmac", EmptyDir: &platformKeyEmptyDir{Medium: "Memory"}}}
	case "prt-kaname":
		d.Spec.Template.Spec.InitContainers = []platformKeyContainer{{
			Name: "openbao-agent", Image: platformReaderAgentImage, Command: []string{"/usr/bin/bao"}, Args: []string{"agent", "-config=/etc/iori/bao-agent/agent.hcl"},
		}}
	case "prt-iori":
		d.Spec.Template.Spec.InitContainers = []platformKeyContainer{{
			Name: "openbao-agent", Image: platformReaderAgentImage, Command: []string{"/usr/bin/bao"}, Args: []string{"agent", "-config=/etc/iori-openbao-agent/agent.hcl"},
		}}
	}
	return d
}

func (f *platformKeyFixture) markReady() {
	f.state.Immutable = true
	f.state.Data = map[string]string{"phase": "ready", "format": "1"}
	f.state.Metadata.ResourceVersion = "2"
}

func (f *platformKeyFixture) run(ctx context.Context, ensure ensurePlatformKey) error {
	api := f.api()
	return api.initializePlatformKeys(ctx, f.consumer, testEnvoyHMACImage, ensure)
}

func (f *platformKeyFixture) api() kubernetesAPI {
	return kubernetesAPI{
		origin: url.URL{Scheme: "https", Host: "kubernetes.test:443"},
		client: &http.Client{Transport: f},
		token:  "fixture",
	}
}

func (f *platformKeyFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture" {
		f.t.Fatal("unexpected Kubernetes request query or identity")
	}
	deploymentPath := "/apis/apps/v1/namespaces/" + f.consumer.Reader.Namespace + "/deployments/" + f.consumer.Reader.ServiceAccount
	if r.URL.Path == deploymentPath {
		if r.Method != http.MethodGet {
			f.t.Fatal("unexpected operation on the platform key consumer Deployment")
		}
		f.deploymentGets++
		if f.onDeploymentRead != nil {
			f.onDeploymentRead()
		}
		status := http.StatusOK
		if f.deployment.Kind == "" {
			status = http.StatusNotFound
		}
		return f.response(r, status, f.deployment)
	}
	path := "/api/v1/namespaces/" + f.consumer.Initializer.Namespace + "/configmaps/bao-agent-keys-state"
	if r.URL.Path != path {
		f.t.Fatal("unexpected Kubernetes state request destination")
	}
	status := http.StatusOK
	switch r.Method {
	case http.MethodGet:
		f.gets++
		if f.state.Kind == "" {
			status = http.StatusNotFound
		}
	case http.MethodPatch:
		f.patches++
		var fields map[string]json.RawMessage
		var patch publishedConfigMap
		var meta map[string]string
		if r.Header.Get("Content-Type") != "application/merge-patch+json" ||
			json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != 3 ||
			json.Unmarshal(fields["immutable"], &patch.Immutable) != nil || !patch.Immutable ||
			json.Unmarshal(fields["data"], &patch.Data) != nil || len(patch.Data) != 2 ||
			patch.Data["phase"] != "ready" || patch.Data["format"] != "1" ||
			json.Unmarshal(fields["metadata"], &meta) != nil || len(meta) != 2 ||
			meta["uid"] != f.state.Metadata.UID || meta["resourceVersion"] != f.state.Metadata.ResourceVersion {
			f.t.Fatal("patch lacks the original UID, version, or exact ready state")
		}
		var err error
		status, err = f.onPatch()
		if err != nil {
			return nil, err
		}
	default:
		f.t.Fatal("unexpected operation for the platform key reservation")
	}
	return f.response(r, status, f.state)
}

func (f *platformKeyFixture) response(r *http.Request, status int, object any) (*http.Response, error) {
	body, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status, Request: r, Body: io.NopCloser(bytes.NewReader(body)),
		Header: http.Header{"Content-Type": {"application/json"}},
	}, nil
}
