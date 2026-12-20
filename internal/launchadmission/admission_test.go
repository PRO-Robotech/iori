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
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	agentName         = "vault-agent-init"
	secretsVolume     = "vault-secrets"
	secretsPath       = "/vault/secrets"
	authVolume        = "vault-auth"
	authPath          = "/var/run/secrets/vault.hashicorp.com/serviceaccount"
	homeVolume        = "home-init"
	homePath          = "/home/vault"
	tlsVolume         = "vault-tls-secrets"
	tlsPath           = "/vault/tls"
	agentStatus       = vaultPrefix + "agent-inject-status"
	agentCommandArg   = "echo ${VAULT_CONFIG?} | base64 -d > /home/vault/config.json && vault agent -config=/home/vault/config.json"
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
	approval := testDirectApproval()
	h := newDirectHandler(t, approval)
	final := injectDirectPod(t, h, directPodFixture(approval))
	final.Metadata.Name = "worker"
	final.Metadata.UID = ""
	missingUID := testRequest(final)
	final.Metadata.UID = uid
	req := testRequest(final)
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
		{name: "missing object identity", route: "/validate", request: missingUID},
		{name: "prebound create", route: "/validate", request: func() request {
			copy := req
			copy.Object = bytes.Replace(req.Object, []byte(`"spec":{`), []byte(`"spec":{"nodeName":"node-1",`), 1)
			return copy
		}()},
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
		{name: "denied create", route: "/validate", request: testRequest(directPodFixture(approval))},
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

func TestAdmissionRequiresPinnedCarrierAndApproval(t *testing.T) {
	approval := testDirectApproval()
	for _, image := range []string{"", "registry.example.com/iori/launch-init:latest", "iori/launch-init" + testCarrier[strings.Index(testCarrier, "@"):]} {
		_, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: image, DirectApprovals: []DirectApproval{approval}})
		if err == nil {
			t.Fatalf("accepted unpinned or noncanonical carrier reference %q", image)
		}
	}
	if _, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier}); err == nil {
		t.Fatal("configured admission without an approval source")
	}
}

func TestAdmissionRejectsFormerVaultInjectorProfile(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, approval)
	for _, injected := range []bool{false, true} {
		p := podFixture(injected, injected)
		if injected {
			normalized(&p)
		}
		p.Metadata.Name = "legacy-worker"
		p.Metadata.UID = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b"
		p.Spec.ServiceAccount = "iap-1123456789abcdefg"
		req := testRequest(p)
		for _, route := range []string{"/mutate?timeout=5s", "/validate"} {
			assertDeniedDirect(t, h, route, req)
		}
		if err := CheckFinalPod(req.Object, approval.Namespace, testCarrier, &approval); err == nil {
			t.Fatal("readback approved a Pod from the former Injector")
		}
	}
}

func TestAdmissionEnvelope(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, approval)
	p := injectDirectPod(t, h, directPodFixture(approval))
	p.Metadata.Name = "worker"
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
	delete(p.Metadata.Annotations, workloaddelivery.ModeAnnotation)
	update.Object = testRequest(p).Object
	if out := call(t, h, "/validate", update); out.Allowed {
		t.Fatalf("validate UPDATE dropping approved delivery = %+v", out)
	}
	p.Metadata.Annotations[workloaddelivery.ModeAnnotation] = workloaddelivery.ModeKanameJWT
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
