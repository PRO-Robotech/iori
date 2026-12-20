//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

type databaseStartupTargets struct {
	workloadfederation.ActiveTargetReader // No application exists at installation time.
	controller, home                      string
}

func (t databaseStartupTargets) BoundController() (string, string) { return t.controller, t.home }

func assignmentPlanPreparationFixture(t *testing.T, cfg assignmentControllerConfig) (assignmentWorkloadPlanPreparation, workloadPlanMaterialAuthority) {
	t.Helper()
	kube := cfg.Iori.FederatedCredential.Kubernetes
	ca, err := os.ReadFile(kube.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	issuer := cfg.Iori.FederatedCredential.Issuance.Origin
	authority := workloadPlanMaterialAuthority{
		ClusterID: cfg.AccountTemplate.InstallationWorkload.ClusterID, Kubernetes: workloadKubernetesReader{Origin: kube.Origin, CAFile: kube.CAFile},
		KanameOrigin: issuer, Issuer: issuer, VaultOrigin: "https://vault.fixture.test", IoriKVMount: "managed",
		ProtectedOwnerOrigin: "https://delivery.fixture.test", ProtectedOwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(ca)),
	}
	plan := assignmentWorkloadPlanPreparation{
		ProfileDigest: "sha256:" + strings.Repeat("a", 64), SubjectTokenAudience: "urn:iori:workload",
		VaultAudience: "https://vault.fixture.test/workload", ProtectedOwnerCAFile: kube.CAFile,
		PolicyOwner: cfg.AccountTemplate.Owners[0].EmbeddedWorkload.PlanOwner,
	}
	return plan, authority
}

func TestDatabaseRegistryBeforeFirstWorkload(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	profile := *cfg.AccountTemplate.InstallationWorkload
	profile.NativeAdmission = &assignmentNativeCreateAdmission{}
	profile.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{RequiredPlatforms: []string{"linux/amd64"}}
	owner := cfg.AccountTemplate.Owners[0]
	plan, authority := assignmentPlanPreparationFixture(t, cfg)
	claims := &controllerEndpointClaims{origins: map[string]bool{}, identities: map[string]bool{}}
	prepared, err := plan.load(cfg.InstallationID, authority, cfg.Timeout.Value(), claims, func(context.Context) (string, error) {
		t.Fatal("installation attempted a per-application credential read")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.material.Identity != (kubeobserve.ProfileIdentityQuery{}) {
		t.Fatal("an unenrolled application acquired an identity during startup")
	}
	w := loadedAssignmentInstallationWorkload{
		config: profile, owner: owner, embedded: &loadedAssignmentEmbeddedWorkload{
			local: &loadedAssignmentLocalPlan{preparation: prepared}, wal: &walauthority.Client{},
		},
	}
	w.embedded.pin.Target.TargetID = owner.TargetID
	transport := controllerclient.Config{ControllerID: cfg.Iori.ControllerID, AccountID: cfg.Iori.AccountID}
	targets := databaseStartupTargets{controller: transport.ControllerID, home: transport.AccountID}
	if registry, err := w.databaseOrderRegistry(cfg, transport, targets); err != nil || registry == nil {
		t.Fatalf("installed controller could not register before its first tenant: %v", err)
	}
	for _, tc := range []struct{ name, cluster, controller, home string }{
		{"foreign cluster", "another-cluster", targets.controller, targets.home},
		{"missing cluster", "", targets.controller, targets.home},
		{"foreign controller", profile.ClusterID, "other", targets.home},
		{"foreign home", profile.ClusterID, targets.controller, "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := w
			other.config.ClusterID = tc.cluster
			reader := databaseStartupTargets{controller: tc.controller, home: tc.home}
			if registry, err := other.databaseOrderRegistry(cfg, transport, reader); err == nil || registry != nil {
				t.Fatal("foreign or incomplete federation accepted at startup")
			}
		})
	}
}

func TestAssignmentRegistrarDatabaseUsesOnlyControllerCredential(t *testing.T) {
	issuer := newDatabaseReferenceTestAuthority(t)
	load := func(name string, serial int64) *pgxpool.Config {
		t.Helper()
		leaf := issuer.credential(t, name, serial, "")
		dsn := fmt.Sprintf("postgresql://iori_workload_fence@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s&sslkey=%s", leaf.CertificateFile, leaf.KeyFile)
		source := Database{CAFile: issuer.ca, DSNFile: writeFile(t, issuer.dir, name+".dsn", []byte(dsn), 0600)}
		db, err := source.Load()
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	source := load("iori_controller", 10)
	registrar, err := assignmentRegistrarDatabase(source)
	if err != nil {
		t.Fatal(err)
	}
	if registrar.ConnConfig.User != "iori_db_order_scope_registrar" || source.ConnConfig.User != "iori_workload_fence" ||
		registrar.MaxConns != 1 || registrar.ConnConfig.Host != source.ConnConfig.Host || registrar.ConnConfig.TLSConfig.InsecureSkipVerify {
		t.Fatal("unexpected registry login or mutation of the existing fence connection")
	}
	if _, err := assignmentRegistrarDatabase(load("iori_proxy", 11)); err == nil {
		t.Fatal("proxy credential accepted for registration")
	}
	for name, change := range map[string]func(*pgxpool.Config){
		"password":   func(c *pgxpool.Config) { c.ConnConfig.Password = "unexpected" },
		"wrong db":   func(c *pgxpool.Config) { c.ConnConfig.Database = "postgres" },
		"wrong user": func(c *pgxpool.Config) { c.ConnConfig.User = "iori_api" },
		"insecure":   func(c *pgxpool.Config) { c.ConnConfig.TLSConfig.InsecureSkipVerify = true },
		"no keypair": func(c *pgxpool.Config) { c.ConnConfig.TLSConfig.Certificates = nil },
		"wrong host": func(c *pgxpool.Config) { c.ConnConfig.Host = "unrelated" },
	} {
		t.Run(name, func(t *testing.T) {
			c := source.Copy()
			change(c)
			if _, err := assignmentRegistrarDatabase(c); err == nil {
				t.Fatal("accepted invalid registrar connection")
			}
		})
	}
}
