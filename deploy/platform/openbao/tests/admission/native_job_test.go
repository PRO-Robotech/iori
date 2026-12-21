// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	admissionregistration "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/cel/environment"
)

func TestNativeJobInstalledWriterAndMigrationIngressCEL(t *testing.T) {
	dir := os.Getenv("IORI_TEST_NATIVE_JOB_POLICY_DIR")
	if dir == "" {
		t.Skip("requires policies from the rendered Iori chart")
	}
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	compiled := func(t *testing.T, name string) compiledPolicy {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var p admissionregistration.ValidatingAdmissionPolicy
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		return compilePolicy(t, env, p.Spec)
	}
	const uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
	const account = "acc0123456789abcdefg"
	check := func(t *testing.T, policy compiledPolicy, ns, actor, operation, object, old, want string) {
		t.Helper()
		var test scenario
		test.Input.Request = admissionv1.AdmissionRequest{Namespace: ns, Operation: admissionv1.Operation(operation),
			UserInfo: authenticationv1.UserInfo{Username: actor, UID: "93251b25-4f9a-4735-bfd2-c5bd0e12e569"}}
		test.Input.NamespaceObject.ObjectMeta = metav1.ObjectMeta{UID: types.UID(uid)}
		test.Input.NamespaceObject.Status.Phase = "Active"
		if old != "" {
			test.Input.OldObject = json.RawMessage(old)
		}
		if object != "" {
			test.Input.Object = json.RawMessage(object)
		}
		if got := policy.evaluate(t, test); got != want {
			t.Fatalf("admission returned %s, want %s", got, want)
		}
	}
	const writer = `{"metadata":{"name":"iori-native-job-writer","annotations":{"iori.pro-robotech.io/job-namespace-uid":"` + uid + `"}},` +
		`"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"iori-native-job-writer"},` +
		`"subjects":[{"kind":"ServiceAccount","namespace":"prt-iori","name":"iori-controller"}]}`
	const controller = "system:serviceaccount:prt-iori:iori-controller"
	t.Run("named Job writer", func(t *testing.T) {
		p := compiled(t, "job-writer")
		check(t, p, account, controller, "CREATE", writer, "", "allow")
		check(t, p, account, controller, "UPDATE", writer, writer, "deny")
		check(t, p, account, "other-user", "CREATE", writer, "", "deny")
		check(t, p, "other", controller, "CREATE", writer, "", "deny")
		for _, change := range []struct{ from, to string }{
			{uid, "13651b25-4f9a-4735-bfd2-c5bd0e12e563"},
			{`"name":"iori-native-job-writer"`, `"name":"different-binding"`},
			{`"kind":"ClusterRole","name":"iori-native-job-writer"`, `"kind":"ClusterRole","name":"cluster-admin"`},
			{`"namespace":"prt-iori","name":"iori-controller"`, `"namespace":"prt-iori","name":"iori-proxy"`},
		} {
			changed := strings.Replace(writer, change.from, change.to, 1)
			check(t, p, account, controller, "CREATE", changed, "", "deny")
		}
	})
	const migration = `{"metadata":{"name":"iori-cnpg-migration-1111111111111111111111111111111111111111",` +
		`"uid":"12345678-0000-4000-8000-000000000001",` +
		`"labels":{"iori.pro-robotech.io/cnpg-migration-ingress":"true"},` +
		`"annotations":{"iori.pro-robotech.io/database-network-intent":"fixture",` +
		`"iori.pro-robotech.io/database-network-account":"` + account + `",` +
		`"iori.pro-robotech.io/database-network-environment":"ien-0123456789abcdefg",` +
		`"iori.pro-robotech.io/database-network-label":"12345678-0000-4000-8000-000000000002"},` +
		`"ownerReferences":[{"apiVersion":"postgresql.cnpg.io/v1","kind":"Cluster","name":"iori-123456789000123456789000-pg","uid":"12345678-0000-4000-8000-000000000003"}]},` +
		`"spec":{"policyTypes":["Ingress"],"podSelector":{"matchLabels":{"cnpg.io/cluster":"iori-123456789000123456789000-pg","cnpg.io/podRole":"instance","cnpg.io/instanceRole":"primary"}},` +
		`"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"` + account + `"}},` +
		`"podSelector":{"matchLabels":{"iori.pro-robotech.io/environment-id":"ien-0123456789abcdefg","batch.kubernetes.io/controller-uid":"12345678-0000-4000-8000-000000000002"}}}],` +
		`"ports":[{"protocol":"TCP","port":5432}]}]}}`
	const proxy = "system:serviceaccount:prt-iori:iori-proxy"
	t.Run("exact migration ingress", func(t *testing.T) {
		p := compiled(t, "migration-ingress")
		check(t, p, "prt-cnpg", controller, "CREATE", migration, "", "allow")
		check(t, p, "prt-cnpg", controller, "DELETE", "", migration, "allow")
		check(t, p, "prt-cnpg", proxy, "CREATE", migration, "", "deny")
		check(t, p, "prt-cnpg", proxy, "DELETE", "", migration, "deny")
		closed := migration[:strings.Index(migration, `,"ingress"`)] + `}}`
		check(t, p, "prt-cnpg", controller, "UPDATE", closed, migration, "allow")
		check(t, p, "prt-cnpg", proxy, "UPDATE", closed, migration, "deny")
		updated := strings.Replace(migration, `"port":5432`, `"port":5433`, 1)
		check(t, p, "prt-cnpg", controller, "UPDATE", updated, migration, "deny")
		for _, change := range []struct{ from, to string }{
			{`"batch.kubernetes.io/controller-uid":"12345678-0000-4000-8000-000000000002"`, `"batch.kubernetes.io/controller-uid":"12345678-0000-4000-8000-000000000006"`},
			{`"kubernetes.io/metadata.name":"` + account + `"`, `"kubernetes.io/metadata.name":"other"`},
			{`"cnpg.io/instanceRole":"primary"`, `"cnpg.io/instanceRole":"replica"`},
			{`"port":5432`, `"port":5433`},
		} {
			malformed := strings.Replace(migration, change.from, change.to, 1)
			if malformed == migration {
				t.Fatalf("invalid fixture change %s", change.from)
			}
			check(t, p, "prt-cnpg", controller, "CREATE", malformed, "", "deny")
		}
	})
	t.Run("workload ingress and CNPG canary", func(t *testing.T) {
		p := compiled(t, "workload-ingress")
		workload := strings.NewReplacer(
			"iori-cnpg-migration-", "iori-cnpg-workload-",
			"cnpg-migration-ingress", "cnpg-workload-ingress",
			"batch.kubernetes.io/controller-uid", "iori.pro-robotech.io/database-network",
			"12345678-0000-4000-8000-000000000002", "0123456789abcdef0123456789abcdef0123456789abcdef",
		).Replace(migration)
		check(t, p, "prt-cnpg", controller, "CREATE", workload, "", "allow")
		check(t, p, "prt-cnpg", proxy, "CREATE", workload, "", "deny")
		check(t, p, "prt-cnpg", controller, "CREATE", migration, "", "deny")
		check(t, p, "prt-cnpg", controller, "CREATE",
			`{"metadata":{"name":"iori-cnpg-net-canary-12345678-0000-4000-8000-000000000001"}}`, "", "deny")
	})
}
