//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
)

func TestCNPGTenantMetricsOpenWithProjectedKubernetesCA(t *testing.T) {
	mount := protectedFixtureDir(t)
	generation := filepath.Join(mount, testGeneration)
	if err := os.Mkdir(generation, 0755); err != nil {
		t.Fatal(err)
	}
	caFile, _ := writeTLSFiles(t, generation)
	link(t, testGeneration, filepath.Join(mount, "..data"))
	projected := filepath.Join(mount, filepath.Base(caFile))
	link(t, "..data/"+filepath.Base(caFile), projected)
	unsafe := filepath.Join(mount, "untrusted.crt")
	link(t, caFile, unsafe)

	token := installationAPITokenFixture(t, func(claims map[string]any) {
		claims["jti"] = "00000000-0000-4000-8000-000000000004"
		claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = "00000000-0000-4000-8000-000000000001"
	})
	cnpg := &AssignmentDatabaseCNPG{
		file: assignmentDatabaseCNPGFile{TenantMetrics: true, Kubernetes: qualificationKube{
			Origin: "https://kubernetes.fixture.test", CAFile: projected, Timeout: Duration(time.Second),
			NamespaceUID: "00000000-0000-4000-8000-000000000002",
		}},
		serverPin: sha256.Sum256([]byte("fixture Kubernetes serving key")),
	}
	workload := &loadedAssignmentInstallationWorkload{
		databaseNative: &loadedAssignmentDatabaseNative{cnpg: cnpg},
		databaseOrderAudit: &assignmentDatabaseOrderAuditReader{itemReader: assignmentDatabaseOrderItemReader{
			Username: cnpgItemReaderUsername, UID: "00000000-0000-4000-8000-000000000003",
			TokenFile: filepath.Join(mount, "item-request.token"),
			KindNode:  cnpgKindNode{Name: "iori-kind-control-plane", UID: "00000000-0000-4000-8000-000000000005"},
		}},
		tokenScope: installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller",
			podName: "iori-controller-fixture", podUID: installationFixturePodUID},
		effectCredential: func(context.Context) (string, error) { return token, nil },
	}
	registry := &dborderbridge.InstallationRegistry{InstallationID: "iori-mvp", ClusterID: "iori-kind"}
	if scrapes, sweep, err := workload.openCNPGTenantMetrics(t.Context(), registry); err != nil || scrapes == nil || sweep == nil {
		t.Fatalf("open tenant metrics with the Kubernetes CA projection: %v", err)
	}
	cnpg.file.Kubernetes.CAFile = unsafe
	if scrapes, sweep, err := workload.openCNPGTenantMetrics(t.Context(), registry); err == nil || scrapes != nil || sweep != nil {
		t.Fatal("open tenant metrics accepted a CA symlink outside the Kubernetes projection layout")
	}
}
