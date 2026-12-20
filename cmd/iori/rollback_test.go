// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func TestRollbackResumeKeepsOriginalBaseAndJobs(t *testing.T) {
	for _, phase := range []string{"lost response", "environment quota", "history quota", "write quota"} {
		t.Run(phase, func(t *testing.T) { testRollbackResume(t, phase) })
	}
}

func testRollbackResume(t *testing.T, phase string) {
	t.Helper()
	const rateLimited = `{"code":8,"message":"request rate limit exceeded","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"RATE_LIMITED","metadata":{"nextAction":"retry_same_request","retryable":"true"}}]}`
	deny := func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, rateLimited)
	}
	directory := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("IORI_PROFILE", "fixture")
	profileDir := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	token := signedFixture(t, private)
	tokenPath := filepath.Join(directory, "token")
	writeFixture(t, tokenPath, []byte(token))
	t.Setenv("IORI_TOKEN_FILE", tokenPath)

	const envID = "ien-0123456789abcdefg"
	const envPath = "/iori/v1/environments/" + envID
	const baseCAS = "pinned-rollback-base"
	const accountID, projectID, applicationID = "account", "project", "iap-0123456789abcdefg"
	const historicalWeb = `{"componentId":"site","kind":"web","containerPort":8080}`
	const historicalWorker = `{"componentId":"agent","kind":"worker","replicas":2}`
	const historicJob = `{"componentId":"legacy","kind":"job","runKey":"old-run"}`
	const baseJob = `{"componentId":"release","kind":"job","runKey":"pinned-run","args":{"values":["pinned-job-command"]}}`
	const changedJob = `{"componentId":"release","kind":"job","runKey":"newer-run"}`
	const beforeWeb = `{"componentId":"site","kind":"web","containerPort":9090}`
	historical := rollbackSnapshot("2", historicalWeb, historicJob, historicalWorker)
	base := rollbackSnapshot("5", beforeWeb, baseJob)
	changed := rollbackSnapshot("8", beforeWeb, changedJob)
	operationID := ids.NewID("ior")
	opPath := "/operations/" + operationID
	op := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
		`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","committedAt":"2026-11-28T00:00:00Z",`+
		`"address":{"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q},"revision":"6","result":"saved"}}`,
		operationID, accountID, projectID, applicationID, envID)

	intentPath := filepath.Join(directory, "rollback-intent.json")
	var mu sync.Mutex
	var requests []string
	var firstBody []byte
	var firstKey string
	var denied time.Time
	quotaPath := map[string]string{"environment quota": envPath, "history quota": envPath + "/specRevisions/2"}[phase]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.RawQuery != "" {
			t.Error("rollback request carried an unexpected credential or query")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == quotaPath {
			if denied.IsZero() {
				denied = time.Now()
				deny(w)
				return
			}
			if time.Since(denied) < time.Second {
				t.Error("rollback retried before the server delay")
			}
		}
		switch r.URL.Path {
		case envPath:
			cas, current := baseCAS, base
			if firstKey != "" {
				cas, current = "later-rollback-base", changed
			}
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"registration":"confirmed"},`+
				`"specState":"present","writePrecondition":%q,"current":%s}`, envID, accountID, projectID, applicationID, cas, current)
		case envPath + "/specRevisions/2":
			fmt.Fprint(w, historical)
		case envPath + "/specRevisions/5":
			fmt.Fprint(w, base)
		case envPath + ":replaceSpec":
			key := r.Header.Get("Idempotency-Key")
			body, err := io.ReadAll(r.Body)
			if err != nil || key == "" {
				t.Error("rollback mutation lacked the stable body or key")
			}
			if firstKey == "" {
				verifyRollbackIntent(t, intentPath, key, baseCAS, envID)
				verifyRollbackBody(t, body, baseCAS)
				firstKey, firstBody = key, body
				if phase == "write quota" {
					deny(w)
					return
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot simulate a missing rollback response")
					return
				}
				_ = conn.Close()
				return
			}
			if key != firstKey || !bytes.Equal(body, firstBody) {
				t.Error("rollback recovery changed its original key, precondition or spec")
			}
			fmt.Fprint(w, op)
		case opPath:
			fmt.Fprint(w, op)
		default:
			t.Errorf("unexpected rollback request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profileDir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	profileJSON, err := json.Marshal(profile{
		APIURL: server.URL, CAFile: "ca.pem", Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "fixture.json"), profileJSON)

	var out, diagnostics bytes.Buffer
	if code := run(t.Context(), []string{"rollback", "--env", "env/" + envID, "--to", "revision/02", "--intent-file", intentPath}, &out, &diagnostics); code != 2 || out.Len() != 0 {
		t.Fatalf("noncanonical revision returned code %d, diagnostics %s", code, diagnostics.String())
	}
	if _, err := os.Stat(intentPath); !os.IsNotExist(err) {
		t.Fatalf("invalid rollback created an intent: %v", err)
	}
	diagnostics.Reset()
	if code := run(t.Context(), []string{"rollback", "--env", "env/" + envID, "--to", "revision/2", "--intent-file", intentPath}, &out, &diagnostics); code != 10 ||
		out.Len() != 0 || !strings.Contains(diagnostics.String(), intentPath) {
		t.Fatalf("rollback did not leave a recoverable intent on response loss, code %d, diagnostics %s", code, diagnostics.String())
	}
	mu.Lock()
	beforeResume := slices.Clone(requests)
	mu.Unlock()
	first := []string{"GET " + envPath, "GET " + envPath + "/specRevisions/2", "POST " + envPath + ":replaceSpec"}
	if quotaPath != "" {
		idx := slices.Index(first, "GET "+quotaPath)
		first = slices.Insert(first, idx, "GET "+quotaPath)
	}
	if !slices.Equal(first, beforeResume) {
		t.Fatalf("requests before explicit resume = %v, want %v", beforeResume, first)
	}
	for range 2 {
		out.Reset()
		diagnostics.Reset()
		if code := run(t.Context(), []string{"resume", "--intent-file", intentPath}, &out, &diagnostics); code != 0 ||
			!strings.Contains(out.String(), operationID) || !strings.Contains(out.String(), `"revision":"6"`) {
			t.Fatalf("rollback recovery did not return the saved receipt, code %d, diagnostics %s", code, diagnostics.String())
		}
	}
	mu.Lock()
	defer mu.Unlock()
	want := append(first, "GET "+envPath+"/specRevisions/2", "GET "+envPath+"/specRevisions/5",
		"POST "+envPath+":replaceSpec", "GET "+opPath)
	if !slices.Equal(requests, want) {
		t.Fatalf("rollback request sequence = %v, want %v", requests, want)
	}
}

func rollbackSnapshot(revision string, components ...string) string {
	return fmt.Sprintf(`{"revision":%q,"createdAt":"2026-11-28T00:00:00Z","specDigest":"sha256:%s",`+
		`"normalizationVersion":"1","spec":{"schemaVersion":"1","components":[%s]}}`, revision, strings.Repeat("a", 64), strings.Join(components, ","))
}

func verifyRollbackIntent(t *testing.T, path, key, cas, environment string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var record cliintent.Record
	if err != nil || json.Unmarshal(raw, &record) != nil || record.Kind != cliintent.Rollback ||
		record.IdempotencyKey != key || record.WritePrecondition != cas || record.Target.EnvironmentID != environment ||
		record.Target.ApplicationID == "" || record.Source.Rollback == nil ||
		*record.Source.Rollback != (cliintent.RollbackSource{SelectedRevision: 2, BaseRevision: 5, RuleVersion: 1}) ||
		bytes.Contains(raw, []byte("pinned-job-command")) {
		t.Error("rollback was sent before the exact data-only replay intent was recorded")
	}
}

func verifyRollbackBody(t *testing.T, raw []byte, cas string) {
	t.Helper()
	var body struct {
		WritePrecondition string `json:"writePrecondition"`
		Spec              struct {
			Components []struct {
				ID            string `json:"componentId"`
				Kind          string `json:"kind"`
				RunKey        string `json:"runKey"`
				ContainerPort int    `json:"containerPort"`
				Replicas      int    `json:"replicas"`
				Args          struct {
					Values []string `json:"values"`
				} `json:"args"`
			} `json:"components"`
		} `json:"spec"`
	}
	if json.Unmarshal(raw, &body) != nil || body.WritePrecondition != cas || len(body.Spec.Components) != 3 {
		t.Error("invalid initial rollback body")
		return
	}
	agent, job, site := body.Spec.Components[0], body.Spec.Components[1], body.Spec.Components[2]
	if agent.ID != "agent" || agent.Kind != "worker" || agent.Replicas != 2 ||
		job.ID != "release" || job.Kind != "job" || job.RunKey != "pinned-run" || !slices.Equal(job.Args.Values, []string{"pinned-job-command"}) ||
		site.ID != "site" || site.Kind != "web" || site.ContainerPort != 8080 {
		t.Error("rollback changed the historical web/worker or the exact base Job")
	}
}
