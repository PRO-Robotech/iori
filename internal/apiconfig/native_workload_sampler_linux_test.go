// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func openNativeRouteObservationController(path string) (controlpull.Handler, func(), error) {
	cfg, err := loadNativeWorkloadSamplerConfig(path)
	if err != nil {
		return nil, nil, err
	}
	return cfg.openObservationController()
}

func TestOpenNativeRouteObservationController(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, _ := writeInstallationCertificate(t, dir)
	owner := func(role, endpoint, peer string) ReadOwner {
		cert, key := writeProfilePlanIdentity(t, "spiffe://installed.test/client/"+role)
		return ReadOwner{Origin: "https://" + endpoint + ".test", PeerURI: "spiffe://installed.test/server/" + peer,
			TLS: MTLS{CertificateFile: cert, KeyFile: key, CAFile: ca}}
	}
	slot := effectSlot{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001", ComponentID: "worker", ClusterID: "cluster-a", NamespaceUID: "namespace-a",
		ServiceAccountUID: "service-account-a", DeploymentName: "worker", DeploymentUID: "deployment-a", SelectorLabels: map[string]string{"slot": "a"}}
	scope := kubeobserve.ManifestBirthScope{InstallationID: "installed", ClusterID: slot.ClusterID, NodeUID: "node-uid",
		RuntimeEpoch: "f1248d6e-61c4-4f11-a2db-d86994af6c08", RuntimeIncarnation: "9ecd94e5-79a2-4a0a-8786-e123154dddeb.1.1"}
	scopeJSON, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	peer := 0
	hash := strings.Repeat("a", 64)
	application := "registry.test/images/app@sha256:" + hash
	runtime := nativeWorkloadRuntime{Socket: "/run/containerd/containerd.sock", NodeName: "worker-node", PeerUID: &peer,
		ScopeFile: writeFile(t, dir, "scope.json", scopeJSON, 0600), BirthOwner: owner("manifest-exec", "runtime", "runtime"),
		LauncherSHA256: hash, Applications: map[string]string{application: hash}}
	controller := effectController{ID: "controller-a", PrivateAudience: "iori-private", Connection: owner("target", "iori", "iori"),
		BearerFile: writeFile(t, dir, "kaname", []byte("synthetic.kaname.token"), 0600)}
	kubernetes := samplerKubernetes{Origin: "https://kube.test", CAFile: ca,
		TokenFile: writeFile(t, dir, "kube", []byte("synthetic.kube.token"), 0600)}
	approvedPlan := owner("approved-plan", "plan", "plan")
	publisher := owner("publish", "publisher", "publisher")
	projection := workloadProjectionReader{Owner: owner("projection-read", "projection", "projection"),
		Origin: "https://vault.test", Namespace: "iori", IoriMount: "iori"}
	profile := map[string]any{
		"clusterId": slot.ClusterID, "targetId": "slot-a", "planOwner": owner("live-profile", "plan", "plan"),
		"kubernetes":       workloadKubernetesReader{Origin: kubernetes.Origin, CAFile: ca, ReadTokenFile: kubernetes.TokenFile},
		"directProjection": projection,
	}
	const (
		callerURI   = "spiffe://installed.test/client/trigger-native"
		listenerURI = "spiffe://installed.test/server/native-sampler"
	)
	config := map[string]any{
		"node":      routeNodeIdentity{APIUID: 65532, GroupID: 65531},
		"callerUri": callerURI, "listenerUri": listenerURI,
		"managedRoute": nativeWorkloadRoute{TargetID: "route-target", RouteID: "route-a", RouteVersion: "version-a"},
		"version":      1, "installationId": scope.InstallationID, "workloadOwnerId": "workload-owner", "slotTargetId": "slot-a",
		"evidenceTargetId": "evidence-a", "timeout": "2s", "slot": slot,
		"render": effectRendering{CarrierImage: "registry.test/images/launcher@sha256:" + hash,
			RuntimeClassName: "observed", ReadOnlyRootFilesystem: true, RunAsUser: 1000, RunAsGroup: 1000},
		"kubernetes": kubernetes, "registry": registryOwnerUpstream{Origin: "https://registry.test", CAFile: ca},
		"controller": controller, "planOwner": approvedPlan, "profileAuthority": profile, "publisher": publisher, "runtime": runtime,
		"audit": nativeWorkloadAudit{Path: writeFile(t, dir, "audit.jsonl", nil, 0600), WebhookName: "launch.iori.test",
			PodCreator: "system:serviceaccount:kube-system:replicaset-controller"},
	}
	writeConfig := func(t *testing.T, config map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, protectedFixtureDir(t), "native-sampler.json", raw, 0600)
	}

	t.Run("node peers required", func(t *testing.T) {
		for _, bad := range []any{nil, routeNodeIdentity{APIUID: 65532}, routeNodeIdentity{GroupID: 65531}} {
			changed := maps.Clone(config)
			if bad == nil {
				delete(changed, "node")
			} else {
				changed["node"] = bad
			}
			if _, err := loadNativeWorkloadSamplerConfig(writeConfig(t, changed)); err == nil || !strings.Contains(err.Error(), "node API UID") {
				t.Fatalf("invalid node identity %+v: %v", bad, err)
			}
		}
	})
	cfg, err := loadNativeWorkloadSamplerConfig(writeConfig(t, config))
	if err != nil {
		t.Fatal(err)
	}
	sampler, client, closeSampler, err := cfg.open()
	if err != nil || sampler == nil || client == nil || closeSampler == nil {
		t.Fatalf("open native sampler: %v", err)
	}
	defer closeSampler()
	node := sampler.Nodes[runtime.NodeName]
	if len(sampler.Nodes) != 1 || node.Reader == nil || node.Reader.RuntimeScope() != scope || node.Applications[application] != hash ||
		sampler.Key.TargetID != "slot-a" || sampler.EvidenceTarget != "evidence-a" || sampler.ComponentID != slot.ComponentID ||
		!sampler.Pods.SameCollection(sampler.Kubernetes) || !sampler.Kubernetes.Matches(slot.AccountID, slot.SelectorLabels) {
		t.Fatal("native sampler is missing the exact node, slot, or evidence pins")
	}
	if sampler.ProvePodCollectionContinuity {
		t.Fatal("native sampler enabled Pod continuity without an explicit installation opt-in")
	}
	closeSampler()

	t.Run("managed route reconciler", func(t *testing.T) {
		handler, release, err := openNativeRouteObservationController(writeConfig(t, config))
		if release != nil {
			defer release()
		}
		if err != nil || handler == nil || release == nil {
			t.Fatalf("open native observation controller: %v", err)
		}
	})

	t.Run("reserves either binding identity against upstreams", func(t *testing.T) {
		for _, identity := range []string{"callerUri", "listenerUri"} {
			for _, upstream := range []struct {
				role string
				peer string
			}{
				{"target", controller.Connection.PeerURI},
				{"approved-plan", approvedPlan.PeerURI},
				{"live-profile", profile["planOwner"].(ReadOwner).PeerURI},
				{"publish", publisher.PeerURI},
				{"manifest-exec", runtime.BirthOwner.PeerURI},
				{"projection-read", projection.Owner.PeerURI},
			} {
				for _, reserved := range []string{upstream.peer, "spiffe://installed.test/client/" + upstream.role} {
					changed := maps.Clone(config)
					changed[identity] = reserved
					if handler, release, err := openNativeRouteObservationController(writeConfig(t, changed)); err == nil || handler != nil || release != nil {
						t.Errorf("accepted %s aliasing %s", identity, reserved)
					}
				}
			}
		}
	})

	t.Run("requires both identities and a managed route", func(t *testing.T) {
		for _, missing := range []string{"callerUri", "listenerUri", "managedRoute"} {
			changed := maps.Clone(config)
			delete(changed, missing)
			if handler, release, err := openNativeRouteObservationController(writeConfig(t, changed)); err == nil || handler != nil || release != nil {
				t.Fatalf("native controller accepted a configuration without %s", missing)
			}
		}
	})

	t.Run("rejects the retired native listener profile", func(t *testing.T) {
		changed := maps.Clone(config)
		delete(changed, "callerUri")
		delete(changed, "listenerUri")
		cert, key := writeProfilePlanIdentity(t, listenerURI)
		changed["listener"] = workloadReadbackListener{CallerURI: callerURI,
			Listen: ControllerListener{Address: "127.0.0.1:14443", CertificateFile: cert, KeyFile: key, ClientCAFile: ca}}
		handler, release, err := openNativeRouteObservationController(writeConfig(t, changed))
		if err == nil || !strings.Contains(err.Error(), "unknown JSON property") || handler != nil || release != nil {
			t.Fatalf("obsolete native listener configuration was accepted: %v", err)
		}
	})

	t.Run("rejects a retired standalone ordinary profile", func(t *testing.T) {
		changed := maps.Clone(config)
		delete(changed, "managedRoute")
		delete(changed, "runtime")
		delete(changed, "audit")
		render := config["render"].(effectRendering)
		render.RuntimeClassName = ""
		changed["render"] = render
		changed["ordinaryCommandOwner"] = owner("ordinary", "standalone", "standalone")
		handler, release, err := openNativeRouteObservationController(writeConfig(t, changed))
		if release != nil {
			defer release()
		}
		if err == nil || !strings.Contains(err.Error(), "unknown JSON property") || handler != nil || release != nil {
			t.Fatalf("obsolete standalone configuration reached the native controller: %v", err)
		}
	})

	t.Run("direct Kaname profile uses separate peer credentials", func(t *testing.T) {
		changed := maps.Clone(config)
		direct := maps.Clone(profile)
		changed["profileAuthority"] = direct
		for _, role := range []ReadOwner{controller.Connection, approvedPlan, profile["planOwner"].(ReadOwner), publisher, runtime.BirthOwner} {
			shared := projection
			shared.Owner.TLS = role.TLS
			direct["directProjection"] = shared
			_, release, err := openNativeRouteObservationController(writeConfig(t, changed))
			if release != nil {
				release()
			}
			if err == nil {
				t.Fatalf("projection reused credentials for %s", role.PeerURI)
			}
		}
	})

	t.Run("legacy Vault Injector profile is retired", func(t *testing.T) {
		changed := maps.Clone(config)
		legacy := maps.Clone(profile)
		legacy["vault"] = map[string]any{"origin": "https://vault.test", "kubernetesMount": "kubernetes-cluster1",
			"kvMounts": []string{"iori"}, "ioriKvMount": "iori", "caFile": ca, "maxTokenTtl": "5m",
			"readTokenFile": writeFile(t, dir, "vault", []byte("synthetic.vault.token"), 0600)}
		changed["profileAuthority"] = legacy
		for _, withDirect := range []bool{true, false} {
			if !withDirect {
				delete(legacy, "directProjection")
			}
			if _, release, err := openNativeRouteObservationController(writeConfig(t, changed)); err == nil || release != nil {
				t.Fatal("accepted a legacy Vault Injector profile")
			}
		}
	})

	t.Run("native etcd continuity opt-in", func(t *testing.T) {
		changed := maps.Clone(config)
		changed["podResourceVersions"] = "native-etcd-monotonic"
		cfg, err := loadNativeWorkloadSamplerConfig(writeConfig(t, changed))
		if err != nil {
			t.Fatal(err)
		}
		sampler, _, release, err := cfg.open()
		if release != nil {
			defer release()
		}
		if err != nil || sampler == nil || !sampler.ProvePodCollectionContinuity {
			t.Fatalf("open native sampler with installed etcd Pod continuity: %v", err)
		}
	})

	withoutPeer := runtime
	withoutPeer.PeerUID = nil
	unprotectedScope := runtime
	unprotectedScope.ScopeFile = writeFile(t, dir, "unprotected-scope.json", scopeJSON, 0640)
	profileWithProjection := func(candidate workloadProjectionReader) map[string]any {
		changed := maps.Clone(profile)
		changed["directProjection"] = candidate
		return changed
	}
	insecureProjection := projection
	insecureProjection.Origin = "http://vault.test"
	invalidProjectionNamespace := projection
	invalidProjectionNamespace.Namespace = "../other"
	profileWithoutProjection := maps.Clone(profile)
	delete(profileWithoutProjection, "directProjection")
	sharedControlPeer := controller
	sharedControlPeer.ControlPeerURI = listenerURI
	for _, tc := range []struct {
		name  string
		field string
		value any
	}{
		{"reject unknown field", "nodeReport", "not installed"},
		{"reject invalid caller SPIFFE URI", "callerUri", "https://installed.test/trigger-native"},
		{"reject invalid listener SPIFFE URI", "listenerUri", listenerURI + "?other=true"},
		{"reject equal caller and listener SPIFFE URIs", "callerUri", listenerURI},
		{"reject shared controller control peer", "controller", sharedControlPeer},
		{"reject version", "version", 2},
		{"reject timeout", "timeout", "4s"},
		{"reject unknown Pod resourceVersion mode", "podResourceVersions", "native-etcd"},
		{"reject null runtime peer UID", "runtime", withoutPeer},
		{"reject group-readable runtime scope", "runtime", unprotectedScope},
		{"reject incomplete managed route", "managedRoute", nativeWorkloadRoute{RouteID: "route-a"}},
		{"reject missing projection", "profileAuthority", profileWithoutProjection},
		{"reject insecure projection origin", "profileAuthority", profileWithProjection(insecureProjection)},
		{"reject invalid projection namespace", "profileAuthority", profileWithProjection(invalidProjectionNamespace)},
		{"reject shared publication identity", "publisher", ReadOwner{Origin: publisher.Origin, PeerURI: publisher.PeerURI, TLS: approvedPlan.TLS}},
		{"reject shared publication listener", "publisher", ReadOwner{Origin: approvedPlan.Origin + ":443/", PeerURI: publisher.PeerURI, TLS: publisher.TLS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := maps.Clone(config)
			changed[tc.field] = tc.value
			handler, release, err := openNativeRouteObservationController(writeConfig(t, changed))
			if release != nil {
				defer release()
			}
			if err == nil || handler != nil || release != nil {
				t.Fatalf("invalid native sampler configuration accepted: %v", err)
			}
		})
	}
}
