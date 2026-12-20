// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"strings"
	"testing"
)

func TestNativeJobWriterBindingIsExact(t *testing.T) {
	q := ProfileIdentityQuery{AccountID: "acc0123456789abcdefg", NamespaceUID: "b13a3f89-fcac-4a06-b1f8-99df1a639840"}
	role := nativeJobRoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: nativeJobWriterBinding}
	subject := nativeJobWriterSubject{Kind: "ServiceAccount", Name: "iori-controller", Namespace: "prt-iori"}
	const binding = `{"kind":"RoleBinding","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{
		"name":"iori-native-job-writer","namespace":"acc0123456789abcdefg","uid":"d8428481-0327-421e-8cf7-5dd828d90dd4",
		"resourceVersion":"34","annotations":{"iori.pro-robotech.io/job-namespace-uid":"b13a3f89-fcac-4a06-b1f8-99df1a639840"}},
		"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"iori-native-job-writer"},
		"subjects":[{"kind":"ServiceAccount","name":"iori-controller","namespace":"prt-iori"}]}`
	if !nativeJobWriterMatches([]byte(binding), q, role, subject) {
		t.Fatal("exact installed Job writer binding was rejected")
	}
	for _, drift := range []struct{ original, replacement string }{
		{"b13a3f89-fcac-4a06-b1f8-99df1a639840", "fe51e593-28bd-4f33-b775-718107c3735d"},
		{"acc0123456789abcdefg", "acc0123456789abcdefh"},
		{`"kind":"ClusterRole"`, `"kind":"Role"`},
		{`"name":"iori-controller"`, `"name":"iori-proxy"`},
		{`"namespace":"prt-iori"`, `"namespace":"prt-elsewhere"`},
		{`"resourceVersion":"34"`, `"resourceVersion":"34","finalizers":["another.example/owned"]`},
		{`"resourceVersion":"34"`, `"resourceVersion":"34","labels":{"holder":"another"}`},
	} {
		changed := strings.Replace(binding, drift.original, drift.replacement, 1)
		if changed == binding || nativeJobWriterMatches([]byte(changed), q, role, subject) {
			t.Fatalf("unexpectedly accepted a changed Job writer binding field %q", drift.original)
		}
	}
}
