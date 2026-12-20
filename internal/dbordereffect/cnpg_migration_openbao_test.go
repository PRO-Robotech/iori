// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func testCNPGMigrationLeaseRecord(t *testing.T) CNPGMigrationLeaseRecord {
	t.Helper()
	f := newCNPGMigrationFixture(t)
	plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
	if err != nil {
		t.Fatal(err)
	}
	return CNPGMigrationLeaseRecord{Phase: CNPGMigrationReserved, Version: 1, Request: CNPGMigrationLeaseRequest{
		Key: CNPGMigrationLeaseKey{Database: f.approval.Target.Database, DecisionID: f.approval.DecisionID, ApprovalDigest: plan.Digest(),
			LeaseDigest: domainDigest(cnpgMigrationLeaseDomain, []byte("fixture job")), JobUID: uid(71), PodUID: uid(72), Login: plan.Login()},
		Job: f.approval.Target.Job.Key, ExpiresAt: f.approval.ExpiresAt,
	}}
}

func TestCNPGMigrationOpenBaoRecoversCASAndRetainsClosedPath(t *testing.T) {
	for _, closeFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("closed before staging %t", closeFirst), func(t *testing.T) {
			reserved := testCNPGMigrationLeaseRecord(t)
			closing := reserved
			closing.Phase, closing.Version = CNPGMigrationClosing, 2
			var lock sync.Mutex
			data := cnpgMigrationStageData{}
			created, destroyed, writes := false, false, 0
			grants := make(map[string]CNPGMigrationStageClaim)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lock.Lock()
				defer lock.Unlock()
				token := r.Header.Get("X-Vault-Token")
				grant, found := grants[token]
				delete(grants, token)
				if !found || r.URL.Path != "/v1/"+grant.Path || grant.Namespace != r.Header.Get("X-Vault-Namespace") {
					t.Error("request escaped the exact one-use grant")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch grant.Action {
				case CNPGMigrationStageCreate:
					var body struct {
						Options struct {
							CAS *int `json:"cas"`
						} `json:"options"`
						Data cnpgMigrationStageData `json:"data"`
					}
					if r.Method != http.MethodPost || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&body) != nil ||
						body.Options.CAS == nil || *body.Options.CAS != 0 {
						t.Error("write was not an exact CAS=0")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if created {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					created, data, writes = true, body.Data, writes+1
					w.WriteHeader(http.StatusServiceUnavailable)
				case CNPGMigrationStageRead:
					if r.Method != http.MethodGet || r.URL.RawQuery != "version=1" {
						t.Error("read escaped version one")
					}
					if !created || destroyed {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": data,
						"metadata": map[string]any{"version": 1, "destroyed": false, "deletion_time": ""}}})
				case CNPGMigrationStageInspect:
					if r.Method != http.MethodGet || r.URL.RawQuery != "" {
						t.Error("invalid retirement read")
					}
					if !created {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					fmt.Fprintf(w, `{"data":{"current_version":1,"versions":{"1":{"destroyed":%t}}}}`, destroyed)
				case CNPGMigrationStageDestroy:
					var body struct {
						Versions []int `json:"versions"`
					}
					if r.Method != http.MethodPut || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&body) != nil ||
						len(body.Versions) != 1 || body.Versions[0] != 1 {
						t.Error("destroy escaped version one")
					}
					destroyed, data = true, cnpgMigrationStageData{}
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			next := 0
			config := CNPGMigrationOpenBaoStageConfig{Vault: vaultkv.Endpoint{Origin: server.URL, KVMount: CNPGMigrationStagingMount,
				Namespace: "tenant", AuthMode: vaultkv.AuthProtectedOAuth}, RootCAs: roots,
				ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: time.Second,
				Issue: func(_ context.Context, claim CNPGMigrationStageClaim) (CNPGMigrationStageGrant, error) {
					lock.Lock()
					defer lock.Unlock()
					next++
					token := fmt.Sprintf("fixture.%d", next)
					grants[token] = claim
					return CNPGMigrationStageGrant{Claim: claim, Token: token, ExpiresAt: time.Now().Add(time.Second)}, nil
				}}
			stage, err := NewCNPGMigrationOpenBaoStage(config)
			if err != nil {
				t.Fatal(err)
			}
			defer stage.Close()
			if !closeFirst {
				password, err := stage.Stage(t.Context(), reserved)
				defer clear(password)
				if err != nil || !validMigrationPassword(password) {
					t.Fatalf("lost CAS response failed recovery: %v", err)
				}
				retry, err := stage.Stage(t.Context(), reserved)
				defer clear(retry)
				if err != nil || !bytes.Equal(retry, password) {
					t.Fatalf("exact retry lost the staged password: %v", err)
				}
				changed := reserved
				changed.Request.Key.PodUID = uid(73)
				if _, err := stage.Stage(t.Context(), changed); !errors.Is(err, dborderowner.ErrDenied) {
					t.Fatalf("another Pod read the staged password: %v", err)
				}
			}
			for range 2 {
				if err := stage.Destroy(t.Context(), closing); err != nil {
					t.Fatalf("retirement never confirmed irreversible version destruction: %v", err)
				}
			}
			if _, err := stage.Stage(t.Context(), reserved); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("late stage recreated a closed password: %v", err)
			}
			lock.Lock()
			ok := created && destroyed && writes == 1
			lock.Unlock()
			if !ok {
				t.Fatal("the KV path was empty or writable after retirement")
			}
			path, err := CNPGMigrationStagePath(closing, CNPGMigrationStageDestroy)
			if err != nil || !strings.HasPrefix(path, "db-migration/destroy/") || !strings.HasSuffix(path, "/"+reserved.Request.Key.DecisionID) {
				t.Fatalf("unexpected literal stage path: %q, %v", path, err)
			}
		})
	}
}
