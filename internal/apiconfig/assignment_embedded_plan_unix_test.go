//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestAssignmentControllerStartsWithLocalPlanPostgres(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	embedded := cfg.AccountTemplate.Owners[0].EmbeddedWorkload
	database := effectTestDatabase(t, cfg.StateDirectory, "iori", "iori_workload_plan", "iori_workload_plan_runtime",
		"20261205075400_workload_plans.sql")
	tlsDir := os.Getenv("IORI_WORKLOAD_PLAN_PG_TLS_DIR")
	if !filepath.IsAbs(tlsDir) {
		t.Fatal("requires the isolated workload plan PostgreSQL client certificate")
	}
	login := store.ContractWorkloadPlan.Login()
	port := os.Getenv("IORI_EFFECT_OWNER_PG_PORT")
	dsn := url.URL{Scheme: "postgres", User: url.User(login), Host: "127.0.0.1:" + port, Path: "/iori",
		RawQuery: url.Values{
			"sslmode": {"verify-full"}, "sslrootcert": {database.CAFile},
			"sslcert": {filepath.Join(tlsDir, login+".crt")}, "sslkey": {filepath.Join(tlsDir, login+".key")},
		}.Encode(),
	}
	database.DSNFile = writeFile(t, cfg.StateDirectory, "postgres-mtls-dsn", []byte(dsn.String()), 0400)
	embedded.Database = Database{CAFile: database.CAFile, DSNFile: writeFile(t, cfg.StateDirectory, "workload-effect.dsn",
		[]byte(fmt.Sprintf("host=127.0.0.1 port=%s dbname=iori user=iori_workload_fence sslmode=verify-full", port)), 0400)}
	oldPlanOwner := embedded.PlanOwner
	embedded.PlanOwner = ReadOwner{}
	kube := cfg.Iori.FederatedCredential.Kubernetes
	embedded.LocalPlan = &assignmentEmbeddedLocalPlan{
		Database: database, ProfileID: "workload-profile", Material: workloadPlanMaterialAuthority{
			ClusterID: cfg.AccountTemplate.InstallationWorkload.ClusterID,
			Kubernetes: workloadKubernetesReader{Origin: kube.Origin, CAFile: kube.CAFile, ReadTokenFile: writeFile(t,
				cfg.StateDirectory, "material-reader-token", []byte("material-reader-fixture"), 0400)},
			IoriKVMount: "managed", KanameOrigin: cfg.Iori.FederatedCredential.Issuance.Origin, VaultOrigin: "https://vault.fixture.test",
			Issuer: cfg.Iori.FederatedCredential.Issuance.Origin, KeyID: "workload-client", ProtectedOwnerOrigin: "https://delivery.fixture.test",
			ProtectedOwnerCADigest: "sha256:" + strings.Repeat("a", 64),
			Subjects:               map[string]string{"personal-account/" + effectTestApplication: "service_account:workload-subject"},
		},
	}
	open := func(t *testing.T) (*AssignmentControllerRuntime, error) {
		t.Helper()
		if err := os.Remove(filepath.Join(cfg.StateDirectory, "installation-controller.json")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	}
	runtime, err := open(t)
	if err != nil || runtime == nil || runtime.Poll == nil {
		t.Fatalf("installed local SQL controller did not start: %v", err)
	}
	runtime.Close()

	planDB, err := database.Load()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := pgx.ConnectConfig(t.Context(), planDB.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	var certificateLogin bool
	err = writer.QueryRow(t.Context(), `SELECT session_user = $1 AND ssl AND COALESCE(client_dn, '') <> ''
		FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()`, login).Scan(&certificateLogin)
	_ = writer.Close(t.Context())
	if err != nil || !certificateLogin {
		t.Fatalf("workload plan fixture must use a PostgreSQL certificate login: %v", err)
	}

	t.Run("native preparation uses the Pod-bound identity credential", func(t *testing.T) {
		original := embedded.LocalPlan
		profile := cfg.AccountTemplate.InstallationWorkload
		cert, key := writeInstallationCertificate(t, cfg.StateDirectory)
		profile.NativeAdmission = &assignmentNativeCreateAdmission{
			Listen: HTTPSListener{Address: ":8443", CertificateFile: cert, KeyFile: key},
		}
		t.Cleanup(func() {
			profile.NativeAdmission = nil
			embedded.LocalPlan = original
		})
		ownerCA, err := os.ReadFile(kube.CAFile)
		if err != nil {
			t.Fatal(err)
		}
		plan := *original
		plan.Material.ProtectedOwnerCADigest = fmt.Sprintf("sha256:%x", sha256.Sum256(ownerCA))
		plan.Material.KeyID = ""
		plan.Material.Subjects = map[string]string{}
		plan.Preparation = &assignmentWorkloadPlanPreparation{
			ProfileDigest: "sha256:" + strings.Repeat("a", 64), SubjectTokenAudience: "urn:iori:workload",
			VaultAudience: "https://vault.fixture.test/workload", ProtectedOwnerCAFile: kube.CAFile, PolicyOwner: oldPlanOwner,
		}
		embedded.LocalPlan = &plan
		_, iori, err := loadControllerEndpoint(cfg.Iori.Connection, cfg.Timeout.Value())
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct{ name, tokenFile, want string }{
			{name: "projected identity"},
			{name: "dedicated reader", tokenFile: original.Material.Kubernetes.ReadTokenFile},
			{name: "explicit reuse", tokenFile: profile.IdentityTokenFile, want: "separate database and material reader credentials"},
		} {
			t.Run(test.name, func(t *testing.T) {
				plan.Material.Kubernetes.ReadTokenFile = test.tokenFile
				loaded, err := cfg.loadInstallationWorkload(t.Context(), iori)
				if loaded != nil {
					t.Cleanup(loaded.embedded.close)
				}
				if test.want != "" {
					if loaded != nil || err == nil || !strings.Contains(err.Error(), test.want) {
						t.Fatalf("expected credential separation failure, got %v", err)
					}
				} else if err != nil || loaded == nil || loaded.embedded.local.preparation.material.Reader == nil {
					t.Fatalf("native preparation did not configure its material reader: %v", err)
				}
			})
		}
	})

	for _, test := range []struct {
		name, want string
		edit       func()
		restore    func()
	}{
		{"mixed local and external authority", "exactly one of localPlan or planOwner",
			func() { embedded.PlanOwner = oldPlanOwner }, func() { embedded.PlanOwner = ReadOwner{} }},
		{"reused effect login", "separate database and material reader credentials",
			func() { embedded.LocalPlan.Database = embedded.Database }, func() { embedded.LocalPlan.Database = database }},
		{"missing PostgreSQL client certificate", "separate iori_workload_plan login",
			func() {
				embedded.LocalPlan.Database.DSNFile = writeFile(t, cfg.StateDirectory, "no-client-certificate.dsn",
					[]byte(fmt.Sprintf("host=127.0.0.1 port=%s dbname=iori user=%s sslmode=verify-full", port, login)), 0400)
			}, func() { embedded.LocalPlan.Database = database }},
		{"wrong SQL role", "separate iori_workload_plan login",
			func() {
				embedded.LocalPlan.Database.DSNFile = writeFile(t, cfg.StateDirectory, "other-role.dsn",
					[]byte(fmt.Sprintf("host=127.0.0.1 port=%s dbname=iori user=iori_api sslmode=verify-full", port)), 0400)
			}, func() { embedded.LocalPlan.Database = database }},
		{"central API material authority", "installed Kubernetes API and trust",
			func() { embedded.LocalPlan.Material.MaterialAuthority = &oldPlanOwner },
			func() { embedded.LocalPlan.Material.MaterialAuthority = nil }},
		{"foreign material Kubernetes authority", "installed Kubernetes API and trust",
			func() { embedded.LocalPlan.Material.Kubernetes.Origin = "https://other-kube.fixture.test" },
			func() { embedded.LocalPlan.Material.Kubernetes.Origin = kube.Origin }},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.edit()
			t.Cleanup(test.restore)
			runtime, err := open(t)
			if runtime != nil {
				runtime.Close()
			}
			if runtime != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("incorrect local SQL profile opened or returned unexpected error: %v", err)
			}
		})
	}

	adminDSN := fmt.Sprintf("host=%s port=%s user=iori_dl01_admin dbname=iori sslmode=disable", os.Getenv("IORI_DL01_SOCKET"), port)
	admin, err := pgx.Connect(t.Context(), adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(t.Context())
	if _, err := admin.Exec(t.Context(), "REVOKE SELECT ON iori_workload_plan.approved_plans FROM iori_workload_plan_runtime"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ObserveWorkloadPlanGrants(t.Context(), admin); err == nil {
		t.Fatal("controller published an incomplete workload plan grant")
	}
	runtime, err = open(t)
	if err != nil || runtime == nil || runtime.Poll == nil {
		t.Fatalf("the controller must start independently of plan grant publication: %v", err)
	}
	runtime.Close()
}
