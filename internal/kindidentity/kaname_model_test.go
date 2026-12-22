// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type kanameModelFixture struct {
	api                   *kubernetesAPI
	cms                   map[string]*publishedConfigMap
	clusterStatus         map[string]any
	clusterMeta           *configMetadata
	deploymentMeta        *configMetadata
	containers            []kanameModelContainer
	initContainers        []kanameModelContainer
	volumes               []map[string]any
	projection            map[string]any
	discovery             *discovery
	view                  kanameDatabaseView
	receipt               kanameModelReceipt
	writes                []string
	lost, denied, replace string
}

func newKanameModelFixture(t *testing.T) *kanameModelFixture {
	t.Helper()
	cfg := fixtureConfig()
	identity := fixtureAPI(t, cfg)
	key := identity.keys.Keys[0]
	pub, err := key.publicPEM()
	if err != nil {
		t.Fatal(err)
	}
	intent, err := (publicIdentity{kubernetesIssuer, key.KeyID, pub}).initialData(cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"iori.iam.yaml": "a\n", "iori-installation.iam.yaml": "b\n", "iori-controller.iam.yaml": "c\n", "iori-acl-controller.iam.yaml": "d\n",
	}
	manifest := digest([]byte(kanameModelJSON(files)))
	plan := kanameOwnerDelivery{kanameModelProfile, "example.test/kaname@sha256:" + digest([]byte("app")), "example.test/pg@sha256:" + digest([]byte("pg")), manifest, kanameModelHead}
	raw := kanameModelJSON(plan)
	fingerprint := "sha256:" + digest([]byte(raw))
	meta := func(name string) configMetadata {
		return configMetadata{Namespace: Namespace, Name: name, UID: "uid-" + name, ResourceVersion: "1",
			Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			Annotations: map[string]string{releaseOwner: kanameRelease, "meta.helm.sh/release-namespace": Namespace,
				kanameProfileAnnotation: kanameModelProfile, kanameFingerprintAnnotation: fingerprint}}
	}
	f := &kanameModelFixture{cms: map[string]*publishedConfigMap{}, discovery: &identity.discovery}
	add := func(name string, data map[string]string) {
		f.cms[name] = &publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Metadata: meta(name), Immutable: data != nil, Data: data}
	}
	add(kanameModelOwner, map[string]string{"migration-version": "20261220130000\n", "delivery.json": raw})
	add(kanameModelFiles, files)
	add(kanamePublicMap, map[string]string{kanamePublicDigest: digest([]byte("public"))})
	add(ConfigMapName, intent)
	add(ConfigMapName+"-config", map[string]string{"config.json": kanameModelJSON(cfg)})
	add(kanameModelDB, nil)
	add(kanameModelRecord, nil)
	cm, dm := meta("kaname-postgres"), meta(kanameRelease)
	cm.UID = "8a738dda-90ed-47c7-a3c8-8225ce1ab7c9"
	f.clusterMeta, f.deploymentMeta = &cm, &dm
	f.view = kanameDatabaseView{"7721373464326615076", "16389", nil}
	f.clusterStatus = map[string]any{"currentPrimary": "kaname-postgres-1", "readyInstances": 1, "systemID": f.view.SystemIdentifier, "conditions": []map[string]string{{"type": "Ready", "status": "True"}}}
	cluster := map[string]any{"kind": "Cluster", "apiVersion": "postgresql.cnpg.io/v1", "metadata": &cm, "status": f.clusterStatus,
		"spec": map[string]any{"imageName": plan.DatabaseImage, "enableSuperuserAccess": false, "bootstrap": map[string]any{"initdb": map[string]string{"database": "kaname", "owner": "kaname_migrator"}}}}
	f.containers = []kanameModelContainer{{Name: "kaname", Image: plan.KanameImage, Env: []kanameModelEnv{
		fixtureKanameModelConfigEnv("IORI_MODEL_PUBLICATION_RECEIPT", kanameModelRecord, "receipt.json", false),
		{Name: "KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__USER", Value: "kaname_role_writer"},
	}}}
	f.initContainers = []kanameModelContainer{
		{Name: "openbao-private-agent", Image: "example.test/bao@sha256:" + digest(nil), RestartPolicy: "Always"},
		{Name: "migrate", Image: plan.KanameImage, Env: []kanameModelEnv{{Name: "MIGRATOR_DSN", Value: "postgres://kaname-postgres/kaname"}}},
		{
			Name: "publish-model", Image: plan.KanameImage,
			Env: []kanameModelEnv{
				{Name: "MIGRATOR_DSN", Value: "postgres://kaname-postgres/kaname"},
				fixtureKanameModelConfigEnv("BOOTSTRAP_PUBLIC_KEY_SHA256", kanamePublicMap, kanamePublicDigest, false),
				fixtureKanameModelConfigEnv("INITIAL_FEDERATION_SHA256", ConfigMapName, intentDigest, false),
				fixtureKanameModelConfigEnv("ACL_INITIAL_FEDERATION_SHA256", ConfigMapName, aclIntentDigest, false),
			},
			VolumeMounts: []platformKeyVolumeMount{
				{Name: "publication-state", MountPath: "/etc/kaname/publication", ReadOnly: true},
				{Name: "publication-input", MountPath: "/etc/kaname/publication-input", ReadOnly: true},
			},
		},
	}
	f.projection = map[string]any{"defaultMode": 288, "sources": []map[string]any{
		{"configMap": map[string]any{"name": kanameModelRecord, "optional": false, "items": []map[string]any{{"key": "state.json", "path": "state.json"}}}},
		{"configMap": map[string]any{"name": kanameModelRecord, "optional": true, "items": []map[string]any{{"key": "receipt.json", "path": "receipt.json"}}}},
	}}
	f.volumes = []map[string]any{
		{"name": "publication-state", "projected": f.projection},
		{"name": "publication-input", "configMap": map[string]any{"name": ConfigMapName}},
	}
	pod := map[string]any{"serviceAccountName": "kaname", "containers": f.containers, "initContainers": f.initContainers, "volumes": &f.volumes}
	deploy := map[string]any{"kind": "Deployment", "apiVersion": "apps/v1", "metadata": &dm, "spec": map[string]any{"template": map[string]any{"metadata": meta("template"), "spec": pod}}}
	delivery := kanameModelDelivery{kanameModelProfile, manifest, f.cms[kanamePublicMap].Data[kanamePublicDigest],
		intent[intentDigest], intent[aclIntentDigest]}
	origin := kanameModelRevision{1, "sha256:" + digest([]byte("model")), digest([]byte("catalog")), ""}
	f.receipt = kanameModelReceipt{kanameModelProfile, kanameDatabasePin{cm.UID, f.view.SystemIdentifier, f.view.DatabaseOID}, kanameModelHead, delivery,
		"sha256:" + digest([]byte(kanameModelJSON(delivery))), origin, origin}
	f.receipt.Active.ProjectorVersion = "granteffect/v2"
	f.api = &kubernetesAPI{origin: url.URL{Scheme: "https", Host: cfg.apiAuthority()}, token: "fixture"}
	f.api.client = &http.Client{Transport: platformEnrollmentAuditTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Host != cfg.apiAuthority() || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Fatal("unpinned API request")
		}
		name := strings.TrimPrefix(r.URL.Path, kanameConfigPath)
		cm := f.cms[name]
		switch r.Method {
		case http.MethodGet:
			var obj any
			switch r.URL.Path {
			case kanameClusterPath:
				obj = cluster
			case kanameDeploymentPath:
				obj = deploy
			case discoveryPath:
				obj = f.discovery
			case jwksPath:
				obj = identity.keys
			default:
				if cm == nil {
					t.Fatalf("unexpected GET %s", r.URL.Path)
				}
				obj = cm
			}
			if err := json.NewEncoder(w).Encode(obj); err != nil {
				t.Fatal(err)
			}
		case http.MethodPatch:
			if name != kanameModelDB && name != kanameModelRecord || cm.Immutable || r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Fatalf("unexpected patch %s", name)
			}
			var patch publishedConfigMap
			if json.NewDecoder(r.Body).Decode(&patch) != nil || patch.Metadata.UID != cm.Metadata.UID || patch.Metadata.ResourceVersion != cm.Metadata.ResourceVersion {
				t.Fatal("missing UID or resourceVersion")
			}
			if name == f.denied {
				w.WriteHeader(http.StatusConflict)
				break
			}
			f.writes = append(f.writes, name)
			cm.Data, cm.Immutable, cm.Metadata.ResourceVersion = patch.Data, patch.Immutable, strconv.Itoa(1+len(f.writes))
			if name == f.replace {
				cm.Metadata.UID = "replacement"
			}
			if name == f.lost {
				w.WriteHeader(http.StatusGatewayTimeout)
			}
		default:
			t.Fatalf("unexpected %s", r.Method)
		}
		response := w.Result()
		response.Request = r
		return response, nil
	})}
	return f
}

func fixtureKanameModelConfigEnv(env, configMap, key string, optional bool) kanameModelEnv {
	ref := kanameModelConfigMapKeyRef{Name: configMap, Key: key, Optional: optional}
	return kanameModelEnv{Name: env, ValueFrom: map[string]json.RawMessage{"configMapKeyRef": json.RawMessage(kanameModelJSON(ref))}}
}

func (f *kanameModelFixture) publicationSource(index int) map[string]any {
	return f.projection["sources"].([]map[string]any)[index]["configMap"].(map[string]any)
}

func (f *kanameModelFixture) run(t *testing.T) error {
	t.Helper()
	return f.api.reconcileKanameModel(t.Context(), func(context.Context) (kanameDatabaseView, error) { return f.view, nil })
}

func TestKanameModelBootstrapResumesWithoutWritingToTheDatabase(t *testing.T) {
	f := newKanameModelFixture(t)
	f.lost, f.denied = kanameModelDB, kanameModelRecord
	if err := f.run(t); err == nil || !f.cms[kanameModelDB].Immutable || len(f.cms[kanameModelRecord].Data) != 0 {
		t.Fatalf("partial write: %v", err)
	}
	f.lost, f.denied = kanameModelRecord, ""
	for range 2 {
		if err := f.run(t); !errors.Is(err, errKanameModelPending) {
			t.Fatal(err)
		}
	}
	if f.cms[kanameModelRecord].Immutable || len(f.cms[kanameModelRecord].Data) != 1 || !slices.Equal(f.writes, []string{kanameModelDB, kanameModelRecord}) {
		t.Fatal("initial admission changed")
	}
	f.view.Receipt = []byte(kanameModelJSON(f.receipt))
	if err := f.run(t); err != nil {
		t.Fatal(err)
	}
	saved := maps.Clone(f.cms[kanameModelRecord].Data)
	if !f.cms[kanameModelRecord].Immutable || saved["receipt.json"] != string(f.view.Receipt) || !strings.Contains(saved["state.json"], `"phase":"sealed"`) {
		t.Fatal("seal was not atomic")
	}
	if err := f.run(t); err != nil {
		t.Fatal(err)
	}
	f.receipt.Active.Revision++
	f.receipt.Active.Digest = "sha256:" + digest([]byte("new model"))
	f.view.Receipt = []byte(kanameModelJSON(f.receipt))
	if err := f.run(t); err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 3 || !maps.Equal(saved, f.cms[kanameModelRecord].Data) {
		t.Fatal("replay or newer active model rewrote sealed history")
	}
	f.view.Receipt = nil
	if err := f.run(t); err == nil || len(f.writes) != 3 {
		t.Fatal("database restored before sealing reopened installation")
	}
}

func (f *kanameModelFixture) assertRejectedBeforeDatabase(t *testing.T, expectedError string) {
	t.Helper()
	err := f.api.reconcileKanameModel(t.Context(), func(context.Context) (kanameDatabaseView, error) {
		t.Fatal("read PostgreSQL with an invalid publication configuration")
		return kanameDatabaseView{}, nil
	})
	if err == nil || !strings.Contains(err.Error(), expectedError) || len(f.writes) != 0 {
		t.Fatalf("invalid publication configuration: writes %v, err %v", f.writes, err)
	}
}

func TestKanameModelRejectsInvalidPublicationGates(t *testing.T) {
	name, key := kanameModelReceiptEnv, kanameModelReceiptKey
	valueAndRef := fixtureKanameModelConfigEnv(name, kanameModelRecord, key, false)
	valueAndRef.Value = "{}"
	multipleSources := fixtureKanameModelConfigEnv(name, kanameModelRecord, key, false)
	multipleSources.ValueFrom["fieldRef"] = json.RawMessage(`{"fieldPath":"metadata.name"}`)
	for scenario, bindings := range map[string][]kanameModelEnv{
		"missing":          nil,
		"literal":          {{Name: name, Value: "{}"}},
		"empty":            {{Name: name}},
		"optional":         {fixtureKanameModelConfigEnv(name, kanameModelRecord, key, true)},
		"wrong map":        {fixtureKanameModelConfigEnv(name, kanameModelDB, key, false)},
		"empty map":        {fixtureKanameModelConfigEnv(name, "", key, false)},
		"wrong key":        {fixtureKanameModelConfigEnv(name, kanameModelRecord, "database.json", false)},
		"empty key":        {fixtureKanameModelConfigEnv(name, kanameModelRecord, "", false)},
		"wrong name":       {fixtureKanameModelConfigEnv("ALIAS", kanameModelRecord, key, false)},
		"literal and ref":  {valueAndRef},
		"multiple sources": {multipleSources},
		"duplicate": {
			fixtureKanameModelConfigEnv(name, kanameModelRecord, key, false),
			fixtureKanameModelConfigEnv(name, kanameModelRecord, key, false),
		},
		"shadowing literal": {
			fixtureKanameModelConfigEnv(name, kanameModelRecord, key, false),
			{Name: name, Value: "{}"},
		},
	} {
		t.Run(scenario, func(t *testing.T) {
			f := newKanameModelFixture(t)
			c := &f.containers[0]
			c.Env = append(c.Env[1:], bindings...)
			f.assertRejectedBeforeDatabase(t, "publication environment")
		})
	}
	for _, name := range []string{"openbao-private-agent", "migrate", "publish-model", "kaname"} {
		for scenario, change := range map[string]func(*kanameModelContainer){
			"receipt gate": func(c *kanameModelContainer) {
				c.Env = append(c.Env, fixtureKanameModelConfigEnv(kanameModelReceiptEnv, kanameModelRecord, kanameModelReceiptKey, false))
			},
			"old state gate": func(c *kanameModelContainer) {
				c.Env = append(c.Env, fixtureKanameModelConfigEnv("IORI_MODEL_INSTALLATION_STATE", kanameModelRecord, kanameModelStateKey, false))
			},
			"old state env with literal": func(c *kanameModelContainer) {
				c.Env = append(c.Env, kanameModelEnv{Name: "IORI_MODEL_INSTALLATION_STATE", Value: "{}"})
			},
			"state alias": func(c *kanameModelContainer) {
				c.Env = append(c.Env, fixtureKanameModelConfigEnv("ALIAS", kanameModelRecord, kanameModelStateKey, false))
			},
			"receipt alias": func(c *kanameModelContainer) {
				c.Env = append(c.Env, fixtureKanameModelConfigEnv("ALIAS", kanameModelRecord, kanameModelReceiptKey, false))
			},
			"record envFrom": func(c *kanameModelContainer) {
				var source kanameModelEnvFrom
				source.ConfigMapRef.Name = kanameModelRecord
				c.EnvFrom = []kanameModelEnvFrom{source}
			},
		} {
			t.Run(name+"/"+scenario, func(t *testing.T) {
				f := newKanameModelFixture(t)
				for _, containers := range [][]kanameModelContainer{f.containers, f.initContainers} {
					for i := range containers {
						if containers[i].Name == name {
							change(&containers[i])
						}
					}
				}
				f.assertRejectedBeforeDatabase(t, "publication environment")
			})
		}
	}
}

func TestKanameModelAcceptsRequiredPublicationReferencesWithOptionalOmitted(t *testing.T) {
	f := newKanameModelFixture(t)
	f.containers[0].Env[0].ValueFrom["configMapKeyRef"] = json.RawMessage(`{"name":"kaname-publication-receipt","key":"receipt.json"}`)
	delete(f.publicationSource(0), "optional")
	var source kanameModelEnvFrom
	source.ConfigMapRef.Name = "other-config"
	f.initContainers[0].EnvFrom = []kanameModelEnvFrom{source}
	if err := f.run(t); !errors.Is(err, errKanameModelPending) || len(f.writes) != 2 {
		t.Fatalf("required gate with default optional: writes %v, err %v", f.writes, err)
	}
}

func TestKanameModelRejectsInvalidPublicationProjection(t *testing.T) {
	for name, change := range map[string]func(*kanameModelFixture){
		"missing volume": func(f *kanameModelFixture) { f.volumes = f.volumes[1:] },
		"duplicate volume": func(f *kanameModelFixture) {
			f.volumes = append(f.volumes, f.volumes[0])
		},
		"plain ConfigMap": func(f *kanameModelFixture) {
			f.volumes[0] = map[string]any{"name": "publication-state", "configMap": map[string]any{"name": kanameModelRecord}}
		},
		"wrong mode": func(f *kanameModelFixture) { f.projection["defaultMode"] = 0o644 },
		"missing receipt source": func(f *kanameModelFixture) {
			f.projection["sources"] = f.projection["sources"].([]map[string]any)[:1]
		},
		"extra source": func(f *kanameModelFixture) {
			sources := f.projection["sources"].([]map[string]any)
			f.projection["sources"] = append(sources, sources[0])
		},
		"reversed sources": func(f *kanameModelFixture) {
			sources := f.projection["sources"].([]map[string]any)
			sources[0], sources[1] = sources[1], sources[0]
		},
		"required receipt": func(f *kanameModelFixture) { f.publicationSource(1)["optional"] = false },
		"optional state":   func(f *kanameModelFixture) { f.publicationSource(0)["optional"] = true },
		"wrong ConfigMap":  func(f *kanameModelFixture) { f.publicationSource(0)["name"] = kanameModelDB },
		"missing items":    func(f *kanameModelFixture) { delete(f.publicationSource(0), "items") },
		"substituted path": func(f *kanameModelFixture) {
			f.publicationSource(1)["items"].([]map[string]any)[0]["path"] = "state.json"
		},
		"substituted key": func(f *kanameModelFixture) {
			f.publicationSource(0)["items"].([]map[string]any)[0]["key"] = "receipt.json"
		},
		"missing mount": func(f *kanameModelFixture) { f.initContainers[2].VolumeMounts = nil },
		"mount wrong path": func(f *kanameModelFixture) {
			f.initContainers[2].VolumeMounts[0].MountPath = "/etc/kaname/other"
		},
		"read-write mount": func(f *kanameModelFixture) { f.initContainers[2].VolumeMounts[0].ReadOnly = false },
		"subPath mount":    func(f *kanameModelFixture) { f.initContainers[2].VolumeMounts[0].SubPath = "other" },
		"subPathExpr mount": func(f *kanameModelFixture) {
			f.initContainers[2].VolumeMounts[0].SubPathExpr = "$(OTHER)"
		},
		"shadowed mount file": func(f *kanameModelFixture) {
			f.initContainers[2].VolumeMounts = append(f.initContainers[2].VolumeMounts,
				platformKeyVolumeMount{Name: "publication-input", MountPath: "/etc/kaname/publication/state.json", ReadOnly: true})
		},
		"mount in migrate": func(f *kanameModelFixture) {
			f.initContainers[1].VolumeMounts = f.initContainers[2].VolumeMounts
			f.initContainers[2].VolumeMounts = nil
		},
		"extra mount in kaname": func(f *kanameModelFixture) {
			f.containers[0].VolumeMounts = f.initContainers[2].VolumeMounts
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newKanameModelFixture(t)
			change(f)
			f.assertRejectedBeforeDatabase(t, "publication projection")
		})
	}
}

func TestKanameModelRejectsProjectionChangeBeforeSealing(t *testing.T) {
	f := newKanameModelFixture(t)
	if err := f.run(t); !errors.Is(err, errKanameModelPending) {
		t.Fatal(err)
	}
	f.view.Receipt = []byte(kanameModelJSON(f.receipt))
	err := f.api.reconcileKanameModel(t.Context(), func(context.Context) (kanameDatabaseView, error) {
		f.publicationSource(1)["optional"] = false
		return f.view, nil
	})
	if err == nil || !strings.Contains(err.Error(), "inputs or primary changed") ||
		len(f.writes) != 2 || f.cms[kanameModelRecord].Immutable || f.cms[kanameModelRecord].Data["receipt.json"] != "" {
		t.Fatalf("accepted changed projection when sealing: writes %v, err %v", f.writes, err)
	}
}

func TestKanameModelRefusesForeignOrIncompleteInputs(t *testing.T) {
	for name, change := range map[string]func(*kanameModelFixture){
		"foreign issuer":           func(f *kanameModelFixture) { f.discovery.Issuer = "https://other.test" },
		"unready":                  func(f *kanameModelFixture) { f.clusterStatus["readyInstances"] = 0 },
		"foreign owner":            func(f *kanameModelFixture) { f.clusterMeta.Annotations[releaseOwner] = "other" },
		"invalid system ID":        func(f *kanameModelFixture) { f.view.SystemIdentifier = "9" },
		"noncanonical oid":         func(f *kanameModelFixture) { f.view.DatabaseOID = "01" },
		"deployment drift":         func(f *kanameModelFixture) { f.deploymentMeta.Annotations[kanameFingerprintAnnotation] = "changed" },
		"manifest drift":           func(f *kanameModelFixture) { f.cms[kanameModelFiles].Data["iori.iam.yaml"] = "changed" },
		"unsealed input":           func(f *kanameModelFixture) { f.cms[kanamePublicMap].Immutable = false },
		"replacement":              func(f *kanameModelFixture) { f.cms[kanameModelDB].Metadata.DeletionTimestamp = new(time.Time) },
		"unexpected mutable data":  func(f *kanameModelFixture) { f.cms[kanameModelRecord].Data = map[string]string{"unrelated": "value"} },
		"missing external history": func(f *kanameModelFixture) { f.view.Receipt = []byte(kanameModelJSON(f.receipt)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newKanameModelFixture(t)
			change(f)
			if err := f.run(t); err == nil || len(f.writes) != 0 {
				t.Fatalf("accepted unsafe input: writes %v, err %v", f.writes, err)
			}
		})
	}
}

func TestKanameModelConfirmsDestinationAndInputsBeforeAdvancing(t *testing.T) {
	for _, name := range []string{kanameModelDB, kanameModelRecord} {
		f := newKanameModelFixture(t)
		f.replace = name
		if err := f.run(t); err == nil || errors.Is(err, errKanameModelPending) {
			t.Fatalf("replacement of %s accepted", name)
		}
	}
	for name, change := range map[string]func(*kanameModelFixture){
		"CNPG UID":       func(f *kanameModelFixture) { f.clusterMeta.UID = "38f12afb-2e44-4ab3-b36f-1a8ca111161b" },
		"Deployment UID": func(f *kanameModelFixture) { f.deploymentMeta.UID = "replacement" },
		"deployment gate": func(f *kanameModelFixture) {
			f.containers[0].Env = f.containers[0].Env[1:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newKanameModelFixture(t)
			err := f.api.reconcileKanameModel(t.Context(), func(context.Context) (kanameDatabaseView, error) {
				change(f)
				return f.view, nil
			})
			if err == nil || len(f.writes) > 0 {
				t.Fatalf("accepted change during reconciliation: writes %v, err %v", f.writes, err)
			}
		})
	}
}

func TestKanameModelRejectsInvalidFullProof(t *testing.T) {
	f := newKanameModelFixture(t)
	if err := f.run(t); !errors.Is(err, errKanameModelPending) {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*kanameModelReceipt){
		"database":  func(r *kanameModelReceipt) { r.Database.DatabaseOID = "1337" },
		"migration": func(r *kanameModelReceipt) { r.MigrationHead-- },
		"projector": func(r *kanameModelReceipt) { r.Active.ProjectorVersion = "granteffect/v1" },
		"origin":    func(r *kanameModelReceipt) { r.Origin.Revision++ },
		"catalog":   func(r *kanameModelReceipt) { r.Active.CatalogID = digest(nil) },
		"manifest":  func(r *kanameModelReceipt) { r.Delivery.ManifestSHA256 = digest(nil) },
		"acl trust": func(r *kanameModelReceipt) { r.Delivery.ACLFederationSHA256 = r.Delivery.FederationSHA256 },
		"digest":    func(r *kanameModelReceipt) { r.DeliveryDigest = "sha256:" + digest(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			receipt := f.receipt
			change(&receipt)
			f.view.Receipt = []byte(kanameModelJSON(receipt))
			if err := f.run(t); err == nil || len(f.writes) != 2 {
				t.Fatalf("invalid proof confirmed: %v", err)
			}
		})
	}
	raw := kanameModelJSON(f.receipt)
	for _, head := range []string{`"profile":"kaname-model-installation/v1",`, `"extra":true,`, `"Profile":null,`} {
		f.view.Receipt = []byte("{" + head + raw[1:])
		if err := f.run(t); err == nil || len(f.writes) != 2 {
			t.Fatalf("invalid JSON proof confirmed: %v", err)
		}
	}
}
