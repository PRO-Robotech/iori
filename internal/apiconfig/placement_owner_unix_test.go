//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenPlacementOwner(t *testing.T) {
	const installation, serverURI, readerURI = "installed-placement", "spiffe://installed.test/placement", "spiffe://installed.test/iori/placement"
	address := store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001"}
	targets := []store.FenceTarget{{Kind: "workloads", TargetID: "workload-a"}}
	directory := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, directory)
	serverID := effectTestCertificate(t, directory, ca, key, "placement-server", serverURI, x509.ExtKeyUsageServerAuth, 2)
	clientID := effectTestCertificate(t, directory, ca, key, "placement-reader", readerURI, x509.ExtKeyUsageClientAuth, 3)
	trusted, err := clientID.Load()
	if err != nil {
		t.Fatal(err)
	}
	policy := placementOwnerPolicy{Version: 1, InstallationID: installation, Profiles: []effectreadback.FixedPlacementProfile{{
		Address: effectreadback.FixedPlacementAddress(address), Readers: []string{readerURI}, Controllers: []string{"controller-a"},
		Targets: targets, WorkloadTargetID: targets[0].TargetID,
	}}}
	listener := effectTestListener(t)
	config := func(name string, policy placementOwnerPolicy, wrongDigest bool) string {
		t.Helper()
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		file := writeFile(t, directory, name+"-policy.json", raw, 0400)
		digest := sha256.Sum256(raw)
		if wrongDigest {
			digest[0] ^= 0xff
		}
		document, err := json.Marshal(map[string]any{
			"version": 1, "installationId": installation, "timeout": "1s",
			"listen": ControllerListener{Address: listener.Addr().String(), CertificateFile: serverID.CertificateFile,
				KeyFile: serverID.KeyFile, ClientCAFile: ca},
			"policyFile": file, "policySha256": hex.EncodeToString(digest[:]),
		})
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, directory, name+".json", document, 0400)
	}
	wrongInstallation := policy
	wrongInstallation.InstallationID = "neighbor"
	for _, probe := range []struct {
		name, path, want string
		kubernetes       bool
	}{
		{"wrong policy pin", config("wrong-pin", policy, true), "SHA-256 differs", false},
		{"foreign policy", config("foreign-policy", wrongInstallation, false), "does not match the installed authority", false},
		{"wrong installed port", config("wrong-port", policy, false), "must listen on all Pod addresses on port 8443", true},
	} {
		t.Run(probe.name, func(t *testing.T) {
			if server, err := OpenPlacementOwner(probe.path, probe.kubernetes); server != nil || err == nil || !strings.Contains(err.Error(), probe.want) {
				t.Fatalf("invalid installation opened an owner: %v", err)
			}
		})
	}
	path := config("valid", policy, false)
	endpoint := "https://" + listener.Addr().String()
	client, err := effectreadback.NewAssignmentPlanner(installation, ownerhttp.Config{Origin: endpoint,
		PeerURI: serverURI, RootCAs: trusted.RootCAs, ClientCertificate: trusted.Certificates[0], Timeout: time.Second}, targets)
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{Address: address, ControllerSubjectID: "controller-a", Generation: 1}
	if binary := os.Getenv("IORI_PLACEMENT_OWNER_BIN"); binary != "" {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		observeInstalledPlacementOwner(t, binary, path, client, query)
		return
	}
	server, err := OpenPlacementOwner(path, false)
	if err != nil {
		t.Fatal(err)
	}
	effectTestServe(t, server, listener)
	plan, err := client.PlanAssignment(t.Context(), query)
	if err != nil || len(plan.Targets) != 1 || plan.Targets[0] != targets[0] || plan.Outdated {
		t.Fatalf("installed topology did not produce the initial plan: %v, %v", plan, err)
	}
}

func observeInstalledPlacementOwner(t *testing.T, binary, path string, client *effectreadback.AssignmentPlanner, query service.AssignmentPlanQuery) {
	t.Helper()
	var logs bytes.Buffer
	process := exec.CommandContext(t.Context(), binary, "--config", path)
	process.Stderr = &logs
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = process.Process.Kill()
		<-done
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		plan, err := client.PlanAssignment(ctx, query)
		if err == nil {
			if len(plan.Targets) != 1 || plan.Targets[0] != (store.FenceTarget{Kind: "workloads", TargetID: "workload-a"}) || plan.Outdated {
				t.Fatalf("installed owner returned an unexpected plan: %v", plan)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("installed owner exited during startup: %v, %s", err, &logs)
		case <-ctx.Done():
			t.Fatal("the installed owner's mTLS endpoint did not return a plan")
		case <-ticker.C:
		}
	}
	if err := process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("installed owner shutdown failed: %v, %s", err, &logs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("installed owner did not exit after SIGTERM")
	}
}
