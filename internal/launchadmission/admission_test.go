// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	testNamespace     = "acc0123456789abcdefg"
	testCarrier       = "registry.example.com/iori/launch-init@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testApp           = "registry.example.com/iori/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testAgent         = "docker.io/hashicorp/vault@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testVaultQuery    = "db/data/accounts/catalog?version=7"
	testVaultTemplate = `{{- with secret "db/data/accounts/catalog?version=7" -}}` +
		`{"kvVersion":{{ .Data.metadata.version | toJSON }},"value":{{ index .Data.data "url" | toJSON }}}{{- end -}}`
)

func TestOnlyAllowedRealFinalCreateEmitsStructuralPodShape(t *testing.T) {
	const uid = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b"
	h := newHandler(t)
	final := podFixture(true, false)
	normalized(&final)
	missingUID := testRequest(final)
	final.Metadata.UID = uid
	req := testRequest(final)
	req.Object = bytes.Replace(req.Object, []byte(`"metadata":{`),
		[]byte(`"metadata":{"name":"worker",`), 1)
	digest, err := podshape.FinalCreate(req.Object)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, route   string
		request       request
		allowed, emit bool
	}{
		{name: "validating create", route: "/validate", request: req, allowed: true, emit: true},
		{name: "mutating create", route: "/mutate", request: req, allowed: true},
		{name: "missing object identity", route: "/validate", request: missingUID, allowed: true},
		{name: "prebound create", route: "/validate", request: func() request {
			copy := req
			copy.Object = bytes.Replace(req.Object, []byte(`"spec":{`), []byte(`"spec":{"nodeName":"node-1",`), 1)
			return copy
		}(), allowed: true},
		{name: "dry run", route: "/validate", request: func() request {
			copy := req
			copy.DryRun = true
			return copy
		}(), allowed: true},
		{name: "update", route: "/validate", request: func() request {
			copy := req
			copy.Operation, copy.OldObject = "UPDATE", req.Object
			return copy
		}(), allowed: true},
		{name: "denied create", route: "/validate", request: testRequest(podFixture(true, false))},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := call(t, h, test.route, test.request)
			if out.Allowed != test.allowed ||
				(test.emit && (len(out.AuditAnnotations) != 2 || out.AuditAnnotations[podshape.AuditAnnotationKey] != digest ||
					out.AuditAnnotations[podshape.AuditAnnotationKeyForPod(uid)] != digest)) ||
				(!test.emit && len(out.AuditAnnotations) != 0) {
				t.Fatalf("wrong structural audit outcome: %+v", out)
			}
		})
	}

	// kube-apiserver may retry a generated name under the same audit context.
	// It keeps the first value for a repeated key, so both attempts need distinct keys.
	const retryUID = "5dc1ac30-2f3e-49fc-bf3d-88d17aac568b"
	req.Object = bytes.Replace(req.Object, []byte(uid), []byte(retryUID), 1)
	retry := call(t, h, "/validate", req)
	retryDigest, err := podshape.FinalCreate(req.Object)
	if err != nil || !retry.Allowed || retryDigest == digest ||
		retry.AuditAnnotations[podshape.AuditAnnotationKeyForPod(retryUID)] != retryDigest ||
		retry.AuditAnnotations[podshape.AuditAnnotationKeyForPod(uid)] != "" {
		t.Fatalf("retry did not use its own audit key: %+v, error %v", retry, err)
	}
}

func TestNormalizeAdmission(t *testing.T) {
	h := newHandler(t)
	before := podFixture(false, false)
	pre := call(t, h, "/mutate?timeout=5s", testRequest(before))
	if !pre.Allowed || len(pre.Patch) != 0 {
		t.Fatalf("before injection: %+v", pre)
	}
	if out := call(t, h, "/validate", testRequest(before)); out.Allowed {
		t.Fatal("validator accepted a Pod without injection")
	}

	injected := podFixture(true, false)
	req := testRequest(injected)
	if out := call(t, h, "/validate", req); out.Allowed {
		t.Fatal("validator accepted a Pod before normalization")
	}
	got := call(t, h, "/mutate?timeout=5s", req)
	want := `[{"op":"remove","path":"/spec/initContainers/1/volumeMounts/1"},{"op":"add","path":"/spec/containers/0/volumeMounts/2/readOnly","value":true}]`
	if !got.Allowed || got.PatchType != "JSONPatch" || string(got.Patch) != want {
		t.Fatalf("mutation = %+v, patch %s", got, got.Patch)
	}

	app := &injected.Spec.Containers[0]
	app.Mounts[2].ReadOnly = boolValue(false)
	req = testRequest(injected)
	got = call(t, h, "/mutate", req)
	want = strings.Replace(want, `"op":"add"`, `"op":"replace"`, 1)
	if !got.Allowed || string(got.Patch) != want {
		t.Fatalf("explicit readOnly=false patch = %s, status = %+v", got.Patch, got.Status)
	}
	for _, tls := range []bool{false, true} {
		final := podFixture(true, tls)
		normalized(&final)
		final.Spec.Containers[0].EnvironmentFrom = []map[string]json.RawMessage{
			{"configMapRef": json.RawMessage(`{"name":"settings"}`)},
		}
		final.Spec.Containers[0].Environment = []envVar{{
			Name: "MODE",
			ValueFrom: map[string]json.RawMessage{
				"configMapKeyRef": json.RawMessage(`{"name":"settings","key":"mode"}`),
			},
		}}
		for _, route := range []string{"/mutate", "/validate?timeout=5s"} {
			if out := call(t, h, route, testRequest(final)); !out.Allowed || len(out.Patch) != 0 {
				t.Fatalf("%s tls=%t: %+v", route, tls, out.Status)
			}
		}
	}
}

func TestRequiresTrustedVaultAgentImage(t *testing.T) {
	for _, image := range []string{"", "docker.io/hashicorp/vault:latest", "hashicorp/vault" + testAgent[strings.Index(testAgent, "@"):]} {
		if _, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier, VaultAgentImage: image}); err == nil {
			t.Fatal("configured Vault Agent image must be canonical and digest pinned")
		}
	}
}

func TestAdmissionBindsVaultVersionToInjectedTemplate(t *testing.T) {
	h := newHandler(t)
	good := podFixture(true, false)
	normalized(&good)
	if out := call(t, h, "/validate", testRequest(good)); !out.Allowed {
		t.Fatalf("stock versioned config = %+v", out)
	}
	for _, bad := range []string{"", "0", "-1", "+7", "07", "7e0", "9223372036854775808"} {
		t.Run("malformed version "+bad, func(t *testing.T) {
			p := podFixture(true, false)
			normalized(&p)
			p.Spec.Containers[0].Args[1] = "DATABASE_URL=" + bad + ":/vault/secrets/db-url.json"
			assertRejectedVaultBinding(t, h, p)
		})
	}
	for name, edit := range map[string]func(*pod){
		"old launcher layout":        func(p *pod) { p.Spec.Containers[0].Args[1] = "DATABASE_URL=/vault/secrets/db-url.json" },
		"different launcher version": func(p *pod) { p.Spec.Containers[0].Args[1] = "DATABASE_URL=8:/vault/secrets/db-url.json" },
		"different annotation path": func(p *pod) {
			p.Metadata.Annotations[vaultPrefix+"agent-inject-secret-bind-00"] = "db/data/accounts/other?version=7"
		},
		"different annotation key": func(p *pod) {
			p.Metadata.Annotations[vaultPrefix+"agent-inject-template-bind-00"] = strings.Replace(testVaultTemplate, `"url"`, `"other"`, 1)
		},
		"different annotation destination": func(p *pod) {
			p.Metadata.Annotations[vaultPrefix+"agent-inject-file-bind-00"] = "another.json"
		},
		"second annotation layout": func(p *pod) {
			p.Metadata.Annotations[vaultPrefix+"agent-inject-template-file-bind-00"] = "/home/vault/template"
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := podFixture(true, false)
			normalized(&p)
			edit(&p)
			assertRejectedVaultBinding(t, h, p)
		})
	}
	for _, test := range []struct{ name, old, replacement string }{
		{"actual version", "version=7", "version=8"},
		{"actual path", "db/data/accounts/catalog", "db/data/accounts/other"},
		{"actual key", `\"url\"`, `\"other\"`},
		{"actual destination", "db-url.json", "other.json"},
		{"actual Vault endpoint", "https://vault.example:8200", "https://other.example:8200"},
		{"actual Vault TLS override", `"address":"https://vault.example:8200"`, `"address":"https://vault.example:8200","tls_skip_verify":true`},
		{"actual Vault role", `"role":"catalog-role"`, `"role":"other-role"`},
		{"actual Vault auth mount", `"mount_path":"auth/kubernetes-cluster"`, `"mount_path":"auth/other"`},
		{"actual Vault auth token path", authPath + "/token", "/vault/secrets/foreign-token"},
		{"fabricated version", "{{ .Data.metadata.version | toJSON }}", "7"},
		{"other sink destination", "/home/vault/.vault-token", "/vault/secrets/db-url.json"},
		{"duplicate template key", `"template":`, `"template":[],"template":`},
		{"extra template alternative", `"perms":"0400"`, `"source":"/home/vault/template","perms":"0400"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := podFixture(true, false)
			normalized(&p)
			env := &p.Spec.InitContainers[0].Environment[3]
			raw, err := base64.StdEncoding.DecodeString(*env.Value)
			if err != nil || !bytes.Contains(raw, []byte(test.old)) {
				t.Fatalf("could not prepare forgery: %v", err)
			}
			forged := base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte(test.old), []byte(test.replacement), 1))
			env.Value = &forged
			assertRejectedVaultBinding(t, h, p)
		})
	}
}

func assertRejectedVaultBinding(t *testing.T, h http.Handler, p pod) {
	t.Helper()
	for _, route := range []string{"/mutate", "/validate"} {
		out := call(t, h, route, testRequest(p))
		if out.Allowed || out.Status == nil || len(out.Patch) != 0 || len(out.AuditAnnotations) != 0 {
			t.Fatalf("%s approved mismatched Vault binding: %+v", route, out)
		}
	}
}

func TestRejectUnsafeAdmission(t *testing.T) {
	h := newHandler(t)
	for name, change := range map[string]func(*pod){
		"wrong carrier image": func(p *pod) { p.Spec.InitContainers[1].Image = testApp },
		"carrier command":     func(p *pod) { p.Spec.InitContainers[1].Command = []string{"/bin/sh"} },
		"carrier privileged":  func(p *pod) { p.Spec.InitContainers[1].SecurityContext.Privileged = true },
		"carrier env": func(p *pod) {
			p.Spec.InitContainers[1].Environment = []envVar{{Name: "PRIVATE_VALUE"}}
		},
		"carrier out read-only": func(p *pod) { p.Spec.InitContainers[1].Mounts[0].ReadOnly = boolValue(true) },
		"carrier out subpath":   func(p *pod) { p.Spec.InitContainers[1].Mounts[0].SubPath = "relative" },
		"carrier aliases output": func(p *pod) {
			p.Spec.InitContainers[1].Mounts = append(p.Spec.InitContainers[1].Mounts, volumeMount{Name: launcherVolume, Path: "/alternate"})
		},
		"carrier mounts unrelated": func(p *pod) {
			p.Spec.InitContainers[1].Mounts = append(p.Spec.InitContainers[1].Mounts, volumeMount{Name: "settings", Path: "/other"})
		},
		"app mounts token": func(p *pod) {
			p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, volumeMount{Name: authVolume, Path: "/alternate"})
		},
		"app mounts Vault token home": func(p *pod) {
			p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, volumeMount{Name: homeVolume, Path: "/alternate"})
		},
		"app takes Agent TLS secret directly": func(p *pod) {
			p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, volumeMount{Name: tlsVolume, Path: "/alternate"})
		},
		"app takes Secret volume": func(p *pod) {
			p.Spec.Volumes[2] = volume{
				"name": json.RawMessage(`"settings"`), "secret": json.RawMessage(`{"secretName":"vault-ca"}`),
			}
		},
		"app takes projected Secret volume": func(p *pod) {
			p.Spec.Volumes[2] = volume{
				"name":      json.RawMessage(`"settings"`),
				"projected": json.RawMessage(`{"sources":[{"secret":{"name":"vault-ca"}}]}`),
			}
		},
		"app takes Secret envFrom": func(p *pod) {
			p.Spec.Containers[0].EnvironmentFrom = []map[string]json.RawMessage{
				{"secretRef": json.RawMessage(`{"name":"vault-ca","optional":true}`)},
			}
		},
		"app takes Secret env valueFrom": func(p *pod) {
			p.Spec.Containers[0].Environment = []envVar{{
				Name: "PRIVATE_VALUE",
				ValueFrom: map[string]json.RawMessage{
					"secretKeyRef": json.RawMessage(`{"name":"vault-ca","key":"ca.key","optional":true}`),
				},
			}}
		},
		"app aliases Vault render": func(p *pod) {
			p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, volumeMount{Name: secretsVolume, Path: "/alternate"})
		},
		"app aliases protected parent": func(p *pod) {
			p.Spec.Containers[0].Mounts[1].Path = "/opt"
		},
		"app patches arbitrary mount": func(p *pod) {
			p.Spec.Containers[0].Mounts[2].Name = "settings"
		},
		"app substitutes arguments": func(p *pod) { p.Spec.Containers[0].Args = []string{"--install"} },
		"Agent writes application launcher": func(p *pod) {
			p.Spec.InitContainers[0].Mounts = append(p.Spec.InitContainers[0].Mounts, volumeMount{Name: launcherVolume, Path: carrierPath})
		},
		"Agent token missing":    func(p *pod) { p.Spec.InitContainers[0].Mounts = p.Spec.InitContainers[0].Mounts[1:] },
		"Agent output read-only": func(p *pod) { p.Spec.InitContainers[0].Mounts[1].ReadOnly = boolValue(true) },
		"Agent writes JWT":       func(p *pod) { p.Spec.InitContainers[0].Mounts[0].ReadOnly = boolValue(false) },
		"Agent command override": func(p *pod) { p.Spec.InitContainers[0].Args = []string{"PRIVATE_VALUE"} },
		"Agent image with foreign valid digest": func(p *pod) {
			p.Spec.InitContainers[0].Image = testAgent[:len(testAgent)-1] + "d"
		},
		"Agent image annotation override": func(p *pod) {
			p.Metadata.Annotations[vaultPrefix+"agent-image"] = testApp
		},
		"Agent envFrom override": func(p *pod) {
			p.Spec.InitContainers[0].EnvironmentFrom = []map[string]json.RawMessage{
				{"configMapRef": json.RawMessage(`{"name":"foreign-environment"}`)},
			}
		},
		"Agent env unknown name": func(p *pod) {
			p.Spec.InitContainers[0].Environment = append(p.Spec.InitContainers[0].Environment, envVar{Name: "PATH"})
		},
		"Agent runtime CA override": func(p *pod) {
			value := "PRIVATE_VALUE"
			agent := &p.Spec.InitContainers[0]
			agent.Environment = append(agent.Environment, envVar{Name: "VAULT_CACERT_BYTES", Value: &value})
		},
		"Agent env override through valueFrom": func(p *pod) {
			env := &p.Spec.InitContainers[0].Environment[3]
			env.ValueFrom = map[string]json.RawMessage{"secretKeyRef": json.RawMessage(`{"name":"config","key":"value"}`)}
			env.Value = nil
		},
		"Agent env duplicate": func(p *pod) {
			c := &p.Spec.InitContainers[0]
			c.Environment = append(c.Environment, c.Environment[3])
		},
		"Agent env downward path override": func(p *pod) {
			p.Spec.InitContainers[0].Environment[0].ValueFrom["fieldRef"] = json.RawMessage(`{"fieldPath":"metadata.name"}`)
		},
		"Agent token injection": func(p *pod) { p.Metadata.Annotations[vaultPrefix+"agent-inject-token"] = "true" },
		"Agent render command":  func(p *pod) { p.Metadata.Annotations[vaultPrefix+"agent-inject-command-value"] = "PRIVATE_VALUE" },
		"Agent no status":       func(p *pod) { delete(p.Metadata.Annotations, agentStatus) },
		"shared process":        func(p *pod) { p.Spec.ShareProcess = true },
		"default token":         func(p *pod) { p.Spec.AutomountToken = nil },
		"alias JWT projection": func(p *pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, volume{
				"name":      json.RawMessage(`"another-token"`),
				"projected": p.Spec.Volumes[1]["projected"],
			})
		},
		"multisource JWT projection": func(p *pod) {
			p.Spec.Volumes[1]["projected"] = json.RawMessage(`{"sources":[{"serviceAccountToken":{"path":"token","audience":"profile"}},{"secret":{"name":"system"}}]}`)
		},
		"disk Vault render": func(p *pod) { p.Spec.Volumes[3]["emptyDir"] = json.RawMessage(`{}`) },
		"block alias": func(p *pod) {
			p.Spec.Containers[0].Devices = []json.RawMessage{json.RawMessage(`{"name":"vault-auth","devicePath":"/dev/elsewhere"}`)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := podFixture(true, true)
			normalized(&p)
			change(&p)
			for _, route := range []string{"/mutate", "/validate"} {
				out := call(t, h, route, testRequest(p))
				if out.Allowed || out.Status == nil || len(out.Patch) != 0 ||
					strings.Contains(out.Status.Message, "PRIVATE_VALUE") {
					t.Fatalf("%s = %+v", route, out)
				}
			}
		})
	}

	before := podFixture(false, false)
	before.Spec.InitContainers[0].Mounts = append(before.Spec.InitContainers[0].Mounts,
		volumeMount{Name: authVolume, Path: "/vault/secrets"})
	if out := call(t, h, "/mutate", testRequest(before)); out.Allowed {
		t.Fatal("initial mutation admitted a Pod with an unexpected carrier mount")
	}
}

func TestAdmissionEnvelope(t *testing.T) {
	h := newHandler(t)
	p := podFixture(true, false)
	normalized(&p)
	req := testRequest(p)
	bad := req
	bad.Namespace = "outside"
	if out := call(t, h, "/validate", bad); out.Allowed || out.Status.Code != http.StatusForbidden {
		t.Fatalf("wrong namespace = %+v", out)
	}
	bad = req
	bad.Object = json.RawMessage(`{"apiVersion":"v1","kind":"Secret","metadata":{"namespace":"` + testNamespace + `"}}`)
	if out := call(t, h, "/validate", bad); out.Allowed || out.Status.Code != http.StatusBadRequest {
		t.Fatalf("invalid object = %+v", out)
	}

	update := req
	update.Operation = "UPDATE"
	update.OldObject = req.Object
	if out := call(t, h, "/validate", update); !out.Allowed {
		t.Fatalf("validate UPDATE = %+v", out.Status)
	}
	if out := call(t, h, "/mutate", update); out.Allowed || out.Status.Code != http.StatusBadRequest {
		t.Fatalf("mutate UPDATE = %+v", out)
	}
	delete(p.Metadata.Annotations, agentStatus)
	update.Object = testRequest(p).Object
	if out := call(t, h, "/validate", update); out.Allowed {
		t.Fatalf("validate UPDATE dropping injection = %+v", out)
	}
	p.Metadata.Annotations[agentStatus] = "injected"
	p.Spec.Ephemeral = []json.RawMessage{json.RawMessage(`{"name":"debug"}`)}
	update.SubResource = "ephemeralcontainers"
	update.RequestSub = "ephemeralcontainers"
	update.Object = testRequest(p).Object
	if out := call(t, h, "/validate", update); out.Allowed {
		t.Fatalf("validate UPDATE ephemeralcontainers = %+v", out)
	}

	for _, c := range []struct {
		name   string
		method string
		route  string
		media  string
		body   string
		want   int
	}{
		{"malformed JSON", "POST", "/validate", "application/json", `{"PRIVATE_VALUE":`, http.StatusBadRequest},
		{"wrong version", "POST", "/validate", "application/json", `{"apiVersion":"admission.k8s.io/v1beta1","kind":"AdmissionReview","request":{"uid":"1"}}`, http.StatusBadRequest},
		{"missing UID", "POST", "/validate", "application/json", `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{}}`, http.StatusBadRequest},
		{"oversized body", "POST", "/mutate", "application/json", strings.Repeat("x", maxReviewSize+1), http.StatusRequestEntityTooLarge},
		{"wrong method", "GET", "/mutate", "", "", http.StatusMethodNotAllowed},
		{"wrong content type", "POST", "/mutate", "text/plain", "", http.StatusUnsupportedMediaType},
		{"unknown endpoint", "POST", "/else", "application/json", "", http.StatusNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.route, strings.NewReader(c.body))
			r.Header.Set("Content-Type", c.media)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.want || strings.Contains(w.Body.String(), "PRIVATE_VALUE") {
				t.Fatalf("response: %d %s", w.Code, w.Body)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequestWithContext(ctx, "POST", "/validate", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestTimeout {
		t.Fatalf("canceled request code = %d", w.Code)
	}
}

func newHandler(t *testing.T) http.Handler {
	t.Helper()
	h, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier, VaultAgentImage: testAgent})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func call(t *testing.T, h http.Handler, route string, req request) response {
	t.Helper()
	body, err := json.Marshal(review{Kind: "AdmissionReview", APIVersion: reviewVersion, Request: &req})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", route, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out review
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		out.Response == nil || out.Kind != "AdmissionReview" || out.APIVersion != reviewVersion ||
		out.Request != nil || out.Response.UID != req.UID {
		t.Fatalf("invalid response: %d %s", w.Code, w.Body)
	}
	return *out.Response
}

func testRequest(p pod) request {
	body, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return request{
		UID: "synthetic-request", Operation: "CREATE", Namespace: testNamespace,
		Resource: groupVersionResource{Version: "v1", Resource: "pods"},
		Kind:     groupVersionKind{Version: "v1", Kind: "Pod"},
		Object:   body,
	}
}

func podFixture(injected, tls bool) pod {
	var p pod
	if err := json.Unmarshal([]byte(`{
		"apiVersion":"v1","kind":"Pod",
		"metadata":{"namespace":"`+testNamespace+`","annotations":{
			"vault.hashicorp.com/agent-inject": "true",
			"vault.hashicorp.com/agent-pre-populate-only": "true",
			"vault.hashicorp.com/agent-inject-token":"false",
			"vault.hashicorp.com/agent-inject-containers":"app",
			"vault.hashicorp.com/agent-service-account-token-volume-name":"vault-auth"
		}},
		"spec":{
			"serviceAccountName":"iap-0123456789abcdefg",
			"automountServiceAccountToken":false,
			"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}},
			"volumes":[
				{"name":"launcher-bin","emptyDir":{}},
				{"name":"vault-auth","projected":{"defaultMode":420,"sources":[{"serviceAccountToken":{"path":"token","audience":"urn:iori:vault:profile:fixture","expirationSeconds":600}}]}},
				{"name":"settings","configMap":{"name":"settings"}}
			],
			"containers":[{
				"name":"app","image":"`+testApp+`",
				"command":["/opt/iori-launch-bin/iori-launch"],
				"args":["--value-file","DATABASE_URL=7:/vault/secrets/db-url.json","--","/app/catalog","--serve"],
				"volumeMounts":[{"name":"launcher-bin","mountPath":"/opt/iori-launch-bin","readOnly":true},{"name":"settings","mountPath":"/app/settings","readOnly":true}]
			}],
			"initContainers":[{
				"name":"iori-launch-init","image":"`+testCarrier+`",
				"securityContext":{"runAsUser":10001,"runAsGroup":10001,"runAsNonRoot":true,"readOnlyRootFilesystem":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
				"volumeMounts":[{"name":"launcher-bin","mountPath":"/out"}]
			}]
		}
	}`), &p); err != nil {
		panic(err)
	}
	p.Metadata.Annotations[vaultPrefix+"agent-inject-secret-bind-00"] = testVaultQuery
	p.Metadata.Annotations[vaultPrefix+"agent-inject-template-bind-00"] = testVaultTemplate
	p.Metadata.Annotations[vaultPrefix+"agent-inject-file-bind-00"] = "db-url.json"
	p.Metadata.Annotations[vaultPrefix+"agent-inject-perms-bind-00"] = "0400"
	p.Metadata.Annotations[vaultPrefix+"service"] = "https://vault.example:8200"
	p.Metadata.Annotations[vaultPrefix+"auth-path"] = "auth/kubernetes-cluster"
	p.Metadata.Annotations[vaultPrefix+"role"] = "catalog-role"
	if !injected {
		return p
	}

	p.Metadata.Annotations[agentStatus] = "injected"
	p.Spec.Volumes = append(p.Spec.Volumes,
		volume{"name": json.RawMessage(`"vault-secrets"`), "emptyDir": json.RawMessage(`{"medium":"Memory"}`)},
		volume{"name": json.RawMessage(`"home-init"`), "emptyDir": json.RawMessage(`{"medium":"Memory"}`)},
	)
	m := volumeMount{Name: secretsVolume, Path: secretsPath}
	carrier := p.Spec.InitContainers[0]
	carrier.Mounts = append(carrier.Mounts, m)
	p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, m)
	vault := map[string]string{"address": p.Metadata.Annotations[vaultPrefix+"service"]}
	if tls {
		p.Metadata.Annotations[vaultPrefix+"ca-cert"] = "/vault/tls/ca.pem"
		vault["ca_cert"] = p.Metadata.Annotations[vaultPrefix+"ca-cert"]
	}
	rawConfig, err := json.Marshal(map[string]any{
		"pid_file": "/home/vault/.pid", "exit_after_auth": true,
		"vault": vault,
		"auto_auth": map[string]any{
			"method": map[string]any{
				"type": "kubernetes", "mount_path": p.Metadata.Annotations[vaultPrefix+"auth-path"],
				"config": map[string]string{"role": p.Metadata.Annotations[vaultPrefix+"role"], "token_path": authPath + "/token"},
			},
			"sink": []any{map[string]any{"type": "file", "config": map[string]string{"path": "/home/vault/.vault-token"}}},
		},
		"template": []any{map[string]string{
			"destination": "/vault/secrets/db-url.json", "contents": testVaultTemplate, "perms": "0400",
			"left_delimiter": "{{", "right_delimiter": "}}",
		}},
	})
	if err != nil {
		panic(err)
	}
	vaultConfig := base64.StdEncoding.EncodeToString(rawConfig)
	agent := container{
		Name: agentName, Image: testAgent,
		Command: []string{"/bin/sh", "-ec"}, Args: []string{agentCommandArg}, SecurityContext: carrier.SecurityContext,
		Environment: []envVar{
			{Name: "NAMESPACE", ValueFrom: map[string]json.RawMessage{"fieldRef": json.RawMessage(`{"apiVersion":"v1","fieldPath":"metadata.namespace"}`)}},
			{Name: "HOST_IP", ValueFrom: map[string]json.RawMessage{"fieldRef": json.RawMessage(`{"apiVersion":"v1","fieldPath":"status.hostIP"}`)}},
			{Name: "POD_IP", ValueFrom: map[string]json.RawMessage{"fieldRef": json.RawMessage(`{"fieldPath":"status.podIP"}`)}},
			{Name: "VAULT_CONFIG", Value: &vaultConfig},
		},
		Mounts: []volumeMount{
			{Name: authVolume, Path: authPath, ReadOnly: boolValue(true)},
			m,
			{Name: homeVolume, Path: homePath},
		},
	}
	if tls {
		p.Metadata.Annotations[vaultPrefix+"tls-secret"] = "vault-ca"
		p.Spec.Volumes = append(p.Spec.Volumes, volume{
			"name":   json.RawMessage(`"vault-tls-secrets"`),
			"secret": json.RawMessage(`{"secretName":"vault-ca"}`),
		})
		agent.Mounts = append(agent.Mounts, volumeMount{Name: tlsVolume, Path: tlsPath, ReadOnly: boolValue(true)})
	}
	p.Spec.InitContainers = []container{agent, carrier}
	return p
}

func normalized(p *pod) {
	p.Spec.InitContainers[1].Mounts = p.Spec.InitContainers[1].Mounts[:1]
	p.Spec.Containers[0].Mounts[2].ReadOnly = boolValue(true)
}

func boolValue(v bool) *bool { return &v }
