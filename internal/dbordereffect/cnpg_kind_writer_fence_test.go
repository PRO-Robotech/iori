// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestCNPGKindWriterFenceSignsFreshCheckedInterval(t *testing.T) {
	fence, query, key := cnpgKindWriterFenceFixture(t, "")
	first, sig, err := fence.ReadFence(t.Context(), query)
	body, bodyErr := CNPGWriterGuardFenceProofBody(first)
	if err != nil || bodyErr != nil || !ed25519.Verify(key, body, sig) || first.Query != query ||
		first.Interval.ValidUntil.Sub(first.Interval.ActiveSince) != 2*time.Minute {
		t.Fatalf("first authenticated fence = %#v, %v, %v", first, err, bodyErr)
	}
	query.Challenge = uid(701)
	second, sig, err := fence.ReadFence(t.Context(), query)
	body, bodyErr = CNPGWriterGuardFenceProofBody(second)
	if err != nil || bodyErr != nil || !ed25519.Verify(key, body, sig) || second.Query != query ||
		second.Interval != first.Interval || second.ObservedAt.Before(first.ObservedAt) {
		t.Fatalf("repeated authenticated fence = %#v, %v, %v", second, err, bodyErr)
	}
	change := query
	change.Writer.UID = uid(940)
	if _, signature, err := fence.ReadFence(t.Context(), change); err == nil || signature != nil {
		t.Fatal("fence signed for a foreign writer lifetime")
	}
	if until := fence.StopIssuing(); until != second.Interval.ValidUntil {
		t.Fatalf("shutdown did not return the last signed horizon: %v", until)
	}
	if _, signature, err := fence.ReadFence(t.Context(), query); err == nil || signature != nil {
		t.Fatal("fence signed after shutdown")
	}
}

func TestCNPGKindWriterFenceRefusesIncompleteProtection(t *testing.T) {
	for _, failure := range []string{"drifted policy", "stale typecheck", "warning", "binding scope", "generic denial", "lost interval acknowledgment",
		"wrong nonce", "successful patch", "canary change", "API restart", "delegated RBAC", "foreign API service", "foreign CRD", "foreign VWC",
		"wrong API key", "revoked writer"} {
		t.Run(failure, func(t *testing.T) {
			fence, query, _ := cnpgKindWriterFenceFixture(t, failure)
			if got, sig, err := fence.ReadFence(t.Context(), query); got != (CNPGWriterGuardFenceObservation{}) || sig != nil || err == nil {
				t.Fatalf("unchecked condition reached signing: %v, %x, %v", got, sig, err)
			}
		})
	}
}

func cnpgKindWriterFenceFixture(t *testing.T, fail string) (*CNPGKindWriterFence, CNPGWriterGuardFenceQuery, ed25519.PublicKey) {
	t.Helper()
	policy, err := os.ReadFile("../../deploy/iori/files/kind/cnpg-writer-fence-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ns := NamespaceTarget{Namespace: "prt-cnpg", NamespaceUID: uid(510), ClusterID: "iori-kind", Scope: dborderowner.Scope{InstallationID: "sample"}}
	writer := WriterIdentity{Username: cnpgInstallationWriter, UID: uid(511)}
	actor := WriterIdentity{Username: CNPGQualificationActorUsername, UID: uid(512)}
	start := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	created := time.Now().Add(-time.Minute).UTC()

	fixture := newCNPGWriterGuardFixture(t)
	obj := jsonObject(fixture.object)
	meta := obj["metadata"].(map[string]any)
	meta["name"] = cnpgKindWriterFenceVWC
	hook := obj["webhooks"].([]any)[0].(map[string]any)
	hook["name"] = CNPGKindWriterFenceWebhook
	hook["namespaceSelector"] = map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": ns.Namespace}}
	client := hook["clientConfig"].(map[string]any)
	encodedCA, _ := client["caBundle"].(string)
	ca, err := base64.StdEncoding.DecodeString(encodedCA)
	if err != nil {
		t.Fatal(err)
	}
	client["service"] = map[string]any{"name": cnpgKindWriterFenceService, "namespace": "prt-iori", "path": AdmissionPath, "port": 443}
	guard := CNPGQualificationGuardName(ns.NamespaceUID, actor.UID)
	hook["matchConditions"] = []any{map[string]any{"name": strings.TrimPrefix(guard, "iori-cnpg-"),
		"expression": cnpgWriterGuardQualificationCondition(ns.Namespace, actor)}}
	webhook, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := CNPGWriterGuardVWCRevision(webhook)
	if err != nil {
		t.Fatal(err)
	}

	objects := make(map[string]map[string]any)
	var index int
	put := func(path, name, version, kind, ns, id string, fields map[string]any, helm bool) {
		index++
		if id == "" {
			id = uid(520 + index)
		}
		meta := map[string]any{"name": name, "uid": id, "resourceVersion": "202", "generation": 1, "creationTimestamp": created}
		if ns != "" {
			meta["namespace"] = ns
		}
		if helm {
			meta["labels"] = map[string]any{"app.kubernetes.io/managed-by": "Helm"}
			meta["annotations"] = map[string]any{"meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": "prt-iori"}
		}
		fields["apiVersion"], fields["kind"], fields["metadata"] = version, kind, meta
		objects[path+"/"+name] = fields
	}
	status := map[string]any{"observedGeneration": 1, "typeChecking": map[string]any{}}
	if fail == "stale typecheck" {
		status["observedGeneration"] = 2
	}
	if fail == "warning" {
		status["typeChecking"] = map[string]any{"expressionWarnings": []string{"warning"}}
	}
	spec := jsonObject(policy)
	if fail == "drifted policy" {
		spec["failurePolicy"] = "Ignore"
	}
	put(cnpgKindFencePolicyPath, CNPGKindWriterFencePolicy, cnpgVWCVersion, "ValidatingAdmissionPolicy", "", "",
		map[string]any{"spec": spec, "status": status}, true)
	binding := map[string]any{"policyName": CNPGKindWriterFencePolicy, "validationActions": []string{"Deny", "Audit"}}
	if fail == "binding scope" {
		binding["matchResources"] = map[string]any{"resourceRules": []any{}}
	}
	put(cnpgKindFenceBindingPath, CNPGKindWriterFencePolicy, cnpgVWCVersion, "ValidatingAdmissionPolicyBinding", "", "",
		map[string]any{"spec": binding}, true)
	put(cnpgKindFenceCanaryPath, cnpgKindWriterFenceCanary, "v1", "ConfigMap", ns.Namespace, "",
		map[string]any{"data": map[string]string{"purpose": "writer-fence-canary"}, "immutable": true}, true)
	for _, namespace := range []string{"prt-iori", ns.Namespace} {
		id := ""
		if namespace == ns.Namespace {
			id = ns.NamespaceUID
		}
		put("/api/v1/namespaces", namespace, "v1", "Namespace", "", id, map[string]any{"status": map[string]string{"phase": "Active"}}, false)
		objects["/api/v1/namespaces/"+namespace]["metadata"].(map[string]any)["labels"] = map[string]string{"kubernetes.io/metadata.name": namespace}
	}
	put("/api/v1/namespaces/prt-iori/serviceaccounts", "iori-controller", "v1", "ServiceAccount", "prt-iori", writer.UID, map[string]any{}, false)
	put("/api/v1/namespaces/prt-cnpg/serviceaccounts", CNPGQualificationActorName, "v1", "ServiceAccount", ns.Namespace, actor.UID, map[string]any{}, false)
	put("/apis/"+cnpgKindFenceRBAC+"/namespaces/prt-cnpg/roles", cnpgKindFenceWriterRole, cnpgKindFenceRBAC, "Role", ns.Namespace, "", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []string{cnpgGroup}, "resources": []string{"clusters", "databases", "databaseroles"}, "verbs": []string{"create"}}},
	}, false)
	subject := []any{map[string]string{"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}}
	if fail == "revoked writer" {
		subject = nil
	}
	put("/apis/"+cnpgKindFenceRBAC+"/namespaces/prt-cnpg/rolebindings", cnpgKindFenceWriterRole, cnpgKindFenceRBAC, "RoleBinding", ns.Namespace, "", map[string]any{
		"roleRef": map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": cnpgKindFenceWriterRole}, "subjects": subject,
	}, false)
	put("/api/v1/namespaces/prt-iori/services", cnpgKindWriterFenceService, "v1", "Service", "prt-iori", "", map[string]any{"spec": map[string]any{
		"type": "ClusterIP", "clusterIP": "10.96.0.8", "publishNotReadyAddresses": true,
		"selector": map[string]string{"app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller"},
		"ports":    []any{map[string]any{"name": "https", "protocol": "TCP", "port": 443, "targetPort": "native-create"}},
	}}, false)
	for _, resource := range []string{"clusters", "databases", "databaseroles"} {
		version := map[string]any{"name": "v1", "served": true, "storage": true}
		if fail == "foreign CRD" {
			version["name"] = "v2"
		}
		put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", resource+"."+cnpgGroup,
			"apiextensions.k8s.io/v1", "CustomResourceDefinition", "", "",
			map[string]any{"spec": map[string]any{"group": cnpgGroup, "scope": "Namespaced", "names": map[string]string{"plural": resource},
				"versions": []any{version}}}, false)
	}
	for _, role := range []string{cnpgKindFenceKyvernoRole, cnpgKindFenceKyvernoRole + ":core", "view"} {
		verbs := []string{"get", "list", "watch"}
		if fail == "delegated RBAC" && role == cnpgKindFenceKyvernoRole {
			verbs = append(verbs, "*")
		}
		put("/apis/"+cnpgKindFenceRBAC+"/clusterroles", role, cnpgKindFenceRBAC, "ClusterRole", "", "", map[string]any{
			"rules": []any{map[string]any{"verbs": verbs, "apiGroups": []string{"admissionregistration.k8s.io"},
				"resources": []string{"validatingadmissionpolicybindings"}}},
		}, false)
	}
	for name, role := range map[string]string{cnpgKindFenceKyvernoRole: cnpgKindFenceKyvernoRole, cnpgKindFenceKyvernoRole + ":view": "view"} {
		put("/apis/"+cnpgKindFenceRBAC+"/clusterrolebindings", name, cnpgKindFenceRBAC, "ClusterRoleBinding", "", "", map[string]any{
			"roleRef":  map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
			"subjects": []any{map[string]string{"kind": "ServiceAccount", "name": "kyverno-admission-controller", "namespace": "prt-kyverno"}},
		}, false)
	}
	var probeSeen atomic.Bool
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fence-token" || len(r.Header.Values("Impersonate-User")) != 0 {
			t.Error("incorrect native requests from fence signer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			process := start.Unix()
			if fail == "API restart" && probeSeen.Load() {
				process++
			}
			fmt.Fprintf(w, "process_start_time_seconds %d\n", process)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == cnpgKindFenceCanaryPath+"/"+cnpgKindWriterFenceCanary:
			probeSeen.Store(true)
			var patch []map[string]string
			err := json.NewDecoder(r.Body).Decode(&patch)
			if r.URL.Query().Get("dryRun") != "All" || r.URL.Query().Get("fieldValidation") != "Strict" ||
				err != nil || len(patch) != 3 || patch[0]["path"] != "/metadata/uid" ||
				patch[1]["value"] != "202" || !jwsv1.ValidJTI(patch[2]["value"]) {
				t.Error("incorrect canary patch")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			nonce := patch[2]["value"]
			want := fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s%s",
				CNPGKindWriterFencePolicy, CNPGKindWriterFencePolicy, cnpgKindFenceProbeValue, nonce)
			switch fail {
			case "generic denial":
				want = "RBAC denied"
			case "wrong nonce":
				want = strings.ReplaceAll(want, nonce, uid(550))
			case "successful patch":
				fmt.Fprint(w, "{}")
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 403, "reason": "Forbidden",
				"details": map[string]any{"kind": "configmaps", "name": cnpgKindWriterFenceCanary, "causes": []any{map[string]string{"message": want}}}})
		case r.Method != http.MethodGet || r.URL.RawQuery != "":
			t.Errorf("unexpected native request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == cnpgWriterGuardVWCPath+"/"+cnpgKindWriterFenceVWC:
			if fail == "foreign VWC" {
				fmt.Fprint(w, strings.ReplaceAll(string(webhook), "502", "503"))
				return
			}
			_, _ = w.Write(webhook)
		case r.URL.Path == "/apis/apiregistration.k8s.io/v1/apiservices/v1."+cnpgGroup:
			if fail == "foreign API service" {
				fmt.Fprintf(w, "{\"apiVersion\":\"apiregistration.k8s.io/v1\",\"kind\":\"APIService\",\"metadata\":{\"name\":\"v1.%s\"},\"spec\":{\"group\":\"%s\",\"version\":\"v1\",\"service\":{\"name\":\"foreign\"}}}", cnpgGroup, cnpgGroup)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"NotFound\",\"code\":404,\"details\":{\"group\":\"apiregistration.k8s.io\",\"kind\":\"apiservices\",\"name\":\"v1.%s\"}}", cnpgGroup)
		default:
			object, exists := objects[r.URL.Path]
			if !exists {
				t.Errorf("unexpected native read %s", r.URL)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if fail == "canary change" && probeSeen.Load() && r.URL.Path == cnpgKindFenceCanaryPath+"/"+cnpgKindWriterFenceCanary {
				object["metadata"].(map[string]any)["resourceVersion"] = "203"
			}
			_ = json.NewEncoder(w).Encode(object)
		}
	}))
	t.Cleanup(cluster.Close)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cluster.Certificate().Raw}))
	server := CNPGWriterGuardAPIServer{Origin: cluster.URL, UID: uid(515), SPKISHA256: sha256.Sum256(cluster.Certificate().RawSubjectPublicKeyInfo)}
	if fail == "wrong API key" {
		server.SPKISHA256 = sha256.Sum256([]byte("wrong test key"))
	}
	fence, err := NewCNPGKindWriterFence(CNPGKindWriterFenceConfig{APIServer: server, ProcessStart: start, Namespace: ns, WebhookCA: bytes.TrimSpace(ca),
		KubernetesCAFile: "/test/roots", KubernetesRoots: roots, Timeout: 4 * time.Second, SigningKey: private,
		Credentials:      func(context.Context) (string, error) { return "fence-token", nil },
		EnrollmentSHA256: sha256.Sum256([]byte("active enrollment")),
		ConfirmInterval: func(_ context.Context, installation string, fingerprint [sha256.Size]byte) (string, time.Time, time.Time, error) {
			if failure := fail == "lost interval acknowledgment"; failure || installation != ns.Scope.InstallationID || fingerprint == ([sha256.Size]byte{}) {
				return "", time.Time{}, time.Time{}, dborderowner.ErrUnavailable
			}
			return uid(699), created, created.Add(2 * time.Minute), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	query := CNPGWriterGuardFenceQuery{APIServer: server, Namespace: ns, Writer: writer, Revision: revision,
		WebhookName: CNPGKindWriterFenceWebhook, Challenge: uid(700)}
	return fence, query, public
}
