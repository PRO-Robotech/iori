//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGKindPasswordProtectionReadback(t *testing.T) {
	const namespaceUID = "f7a31b45-6327-41e7-bba9-3d78362e1379"
	const operatorUID = "d6350823-2e73-49cc-a82b-f2dc2bac5026"
	const name = dbordereffect.CNPGKindPasswordPolicy
	const group = "admissionregistration.k8s.io/v1"
	raw, err := os.ReadFile("../../deploy/iori/files/kind/cnpg-runtime-password-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	rendered := strings.NewReplacer("__OPERATOR_UID__", operatorUID, "__NAMESPACE_UID__", namespaceUID).Replace(string(raw))
	record := func(apiVersion, kind, name, ns, uid, release, releaseNamespace string) map[string]any {
		return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{
			"name": name, "namespace": ns, "uid": uid, "resourceVersion": "812", "generation": 1,
			"labels":      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			"annotations": map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": releaseNamespace},
		}}
	}
	for _, scenario := range []string{"installed", "policy unobserved", "policy warnings", "missing protection", "broadened binding", "operator replaced", "policy changed", "placeholder policy"} {
		t.Run(scenario, func(t *testing.T) {
			operator := record("v1", "ServiceAccount", "cnpg", "prt-cnpg", operatorUID, "cnpg", "prt-cnpg")
			policy := record(group, "ValidatingAdmissionPolicy", name, "", "5527f9e5-66eb-45fd-926e-17679e9eb95b", "iori", "prt-iori")
			policy["spec"] = json.RawMessage(rendered)
			policy["status"] = map[string]any{"observedGeneration": 1, "typeChecking": map[string]any{}}
			binding := record(group, "ValidatingAdmissionPolicyBinding", name, "", "f0255dcd-23a9-4f72-bfc0-d03df5f94b80", "iori", "prt-iori")
			bindingSpec := map[string]any{"policyName": name, "validationActions": []string{"Audit", "Deny"}}
			binding["spec"] = bindingSpec
			switch scenario {
			case "policy unobserved":
				policy["status"].(map[string]any)["observedGeneration"] = 0
			case "policy warnings":
				policy["status"].(map[string]any)["typeChecking"] = map[string]any{"expressionWarnings": []map[string]string{{"warning": "undefined field"}}}
			case "missing protection":
				bindingSpec["validationActions"] = []string{"Warn", "Audit"}
			case "broadened binding":
				bindingSpec["matchResources"] = map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"unexpected": "true"}}}
			case "operator replaced":
				operator["metadata"].(map[string]any)["uid"] = "7c1cb71c-b835-4016-b940-ccb3d0c5d3a9"
			case "policy changed":
				policy["spec"] = json.RawMessage(strings.Replace(rendered, "\"Fail\"", "\"Ignore\"", 1))
			case "placeholder policy":
				policy["spec"] = json.RawMessage(raw)
			}
			documents := map[string]any{cnpgKindPasswordOperatorPath: operator, cnpgKindPasswordPolicyPath: policy, cnpgKindPasswordBindingPath: binding}
			client := &http.Client{Transport: kindControlPlaneRoundTrip(func(req *http.Request) (*http.Response, error) {
				doc, ok := documents[req.URL.Path]
				if !ok || req.Method != http.MethodGet || req.Header.Get("Accept") != "application/json" || req.URL.RawQuery != "" {
					t.Fatalf("unexpected readback: %s %s", req.Method, req.URL.Path)
				}
				body, err := json.Marshal(doc)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(bytes.NewReader(body))}, err
			})}
			peer := &cnpgKindAuditPeer{client: client, readToken: func(context.Context) (string, error) { return "header.payload.signature", nil },
				epoch: dbordereffect.CNPGNativeAuditCoverageEpoch{APIServer: dbordereffect.CNPGWriterGuardAPIServer{Origin: "https://127.0.0.1:6443"},
					Namespace: dbordereffect.NamespaceTarget{Namespace: "prt-cnpg", NamespaceUID: namespaceUID}}}
			snapshot, err := (&cnpgKindPasswordWriter{peer: peer}).readProtection(t.Context())
			if scenario == "installed" {
				if err != nil || snapshot.operator.uid != operatorUID {
					t.Fatalf("installed policy readback: %v", err)
				}
			} else if err == nil {
				t.Fatal("confirmed changed writer protection")
			}
		})
	}
}
