//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
	var database Database
	var wal ReadOwner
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
			"policyFile": file, "policySha256": hex.EncodeToString(digest[:]), "database": database,
			"wal": map[string]any{"owner": wal, "timeout": "2s"},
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
			if server, err := OpenPlacementOwner(t.Context(), probe.path, probe.kubernetes); server != nil || err == nil || !strings.Contains(err.Error(), probe.want) {
				t.Fatalf("invalid installation opened an owner: %v", err)
			}
		})
	}
	if server, err := OpenPlacementOwner(t.Context(), config("no-ledger", policy, false), false); server != nil || err == nil {
		t.Fatal("placement owner opened without its independent ledger and WAL trust")
	}
	if os.Getenv("IORI_PLACEMENT_PRIMARY_ADMIN") == "" {
		return
	}
	database, wal = placementTestPair(t, directory, ca, key, installation)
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
	server, err := OpenPlacementOwner(t.Context(), path, false)
	if err != nil {
		t.Fatal(err)
	}
	effectTestServe(t, server, listener)
	plan, err := client.PlanAssignment(t.Context(), query)
	if err != nil || len(plan.Targets) != 1 || plan.Targets[0] != targets[0] || plan.Outdated {
		t.Fatalf("installed topology did not produce the initial plan: %v, %v", plan, err)
	}
}

func placementTestPair(t *testing.T, directory, ca, caKey, installation string) (Database, ReadOwner) {
	t.Helper()
	primary, err := pgx.Connect(t.Context(), os.Getenv("IORI_PLACEMENT_PRIMARY_ADMIN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close(context.Background()) })
	var isolated bool
	if err := primary.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'fixture_primary'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'fixture_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL WAL pair required: %v", err)
	}
	raw, err := os.ReadFile("../../deploy/postgresql/20261205160000_placement_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"CREATE ROLE iori_placement_runtime NOLOGIN",
		"CREATE ROLE iori_placement_startup LOGIN IN ROLE iori_placement_runtime",
		"GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_placement_runtime", string(raw),
	} {
		if _, err := primary.Exec(t.Context(), statement, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	standby, err := pgx.Connect(t.Context(), os.Getenv("IORI_PLACEMENT_STANDBY_ADMIN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = standby.Close(context.Background()) })
	dsn := os.Getenv("IORI_PLACEMENT_RUNTIME_DSN")
	pgCA := os.Getenv("IORI_PLACEMENT_PG_CA")
	if dsn == "" || pgCA == "" {
		t.Fatal("sealed placement probe requires the TLS runtime endpoint")
	}
	const walURI, callerURI = "spiffe://installed.test/wal", "spiffe://installed.test/placement/wal"
	serverID := effectTestCertificate(t, directory, ca, caKey, "placement-wal-owner", walURI, x509.ExtKeyUsageServerAuth, 4)
	callerID := effectTestCertificate(t, directory, ca, caKey, "placement-wal-caller", callerURI, x509.ExtKeyUsageClientAuth, 5)
	trust, err := serverID.Load()
	if err != nil {
		t.Fatal(err)
	}
	trust.ClientAuth, trust.ClientCAs = tls.RequireAndVerifyClientCert, trust.RootCAs
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], callerURI) {
			http.Error(w, "fixture refused the peer", http.StatusForbidden)
			return
		}
		var request struct {
			Version        int             `json:"version"`
			RequestID      string          `json:"requestId"`
			InstallationID string          `json:"installationId"`
			Phase          string          `json:"phase"`
			Primary        json.RawMessage `json:"primary"`
			InsertLSN      string          `json:"insertLsn"`
		}
		var primary struct {
			SystemIdentifier string `json:"systemIdentifier"`
			Timeline         string `json:"timeline"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil ||
			request.Version != 1 || request.InstallationID != installation || json.Unmarshal(request.Primary, &primary) != nil {
			http.Error(w, "invalid fixture request", http.StatusBadRequest)
			return
		}
		const application, channel = "iori_fixture_standby", "iori_fixture_slot"
		reply := map[string]any{"version": 1, "requestId": request.RequestID, "installationId": installation,
			"phase": request.Phase, "approval": map[string]any{"generation": "1", "primary": request.Primary,
				"standby": map[string]any{"applicationName": application, "channel": channel, "remote": true}}}
		if request.Phase == "confirm" {
			var flush string
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			err := standby.QueryRow(ctx, `SELECT pg_catalog.pg_last_wal_receive_lsn()::text
				FROM pg_catalog.pg_control_system()
				WHERE pg_catalog.pg_is_in_recovery() AND system_identifier::text=$1
				AND pg_catalog.pg_last_wal_receive_lsn() >= $2::text::pg_lsn`, primary.SystemIdentifier, request.InsertLSN).Scan(&flush)
			if err != nil {
				http.Error(w, "standby flush is unavailable", http.StatusServiceUnavailable)
				return
			}
			reply["flush"] = map[string]any{"channel": channel, "systemIdentifier": primary.SystemIdentifier,
				"timeline": primary.Timeline, "flushLsn": flush, "authenticated": true}
		}
		reply["observedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}))
	fixture.TLS = trust
	fixture.StartTLS()
	t.Cleanup(fixture.Close)
	return Database{DSNFile: writeFile(t, directory, "placement-dsn", []byte(dsn), 0400), CAFile: pgCA},
		ReadOwner{Origin: fixture.URL, PeerURI: walURI, TLS: callerID}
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
