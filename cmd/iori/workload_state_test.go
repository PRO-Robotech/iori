// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadStopReplayAndStartUseTheExactCurrentDeclaration(t *testing.T) {
	dir := protectedFixtureDir(t)
	const environment = "ien-0123456789abcdefg"
	const application = "iap-0123456789abcdefg"
	const path = "/iori/v1/environments/" + environment
	const baseToken, stoppedToken = "frozen-base-token", "suspended-new-base"
	stopIntent, startIntent := filepath.Join(dir, "stop.json"), filepath.Join(dir, "start.json")
	digest := "sha256:" + strings.Repeat("a", 64)
	declared := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "web", Kind: "web", Replicas: proto.Int32(3), Image: "registry.example/app@" + digest,
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Path: "/health", Port: 8080},
		Args: &ioriv1.StringValues{Values: []string{"keep this argument"}},
	}}}
	base, err := spec.NormalizeV1(declared, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	stoppedInput := proto.CloneOf(base.Spec)
	stoppedInput.Components[0].Suspended = true
	stopped, err := spec.NormalizeV1(stoppedInput, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	stopID, startID := ids.NewID("ior"), ids.NewID("ior")
	address := fmt.Sprintf(`{"accountId":"account","projectId":"project","applicationId":%q,"environmentId":%q}`, application, environment)
	snapshot := func(revision int, current spec.Normalized) string {
		return fmt.Sprintf(`{"revision":%q,"createdAt":"2026-11-28T00:00:00Z","normalizationVersion":"3","specDigest":%q,"spec":%s}`,
			strconv.Itoa(revision), current.Digest, current.JSON)
	}
	receipt := func(id string, revision int) string {
		return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
			`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","address":%s,`+
			`"committedAt":"2026-11-28T00:00:00Z","revision":%q,"result":"saved"}}`, id, address, strconv.Itoa(revision))
	}
	var mu sync.Mutex
	var stopBody []byte
	var stopKey string
	var submits, baseReads, stopReads, startReads int
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET " + path:
			cas, saved := baseToken, snapshot(5, base)
			if submits > 0 {
				cas, saved = stoppedToken, snapshot(6, stopped)
			}
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":"account","projectId":"project","applicationId":%q,"registration":"confirmed"},`+
				`"specState":"present","writePrecondition":%q,"current":%s}`, environment, application, cas, saved)
		case "GET " + path + "/specRevisions/5":
			baseReads++
			fmt.Fprint(w, snapshot(5, base))
		case "POST " + path + ":replaceSpec":
			submits++
			raw, err := io.ReadAll(r.Body)
			input := new(ioriv1.ReplaceSpecInput)
			key := r.Header.Get("Idempotency-Key")
			if err != nil || key == "" || protojson.Unmarshal(raw, input) != nil {
				t.Error("CLI did not send an authenticated, exact mutation")
			}
			intentPath, kind, revision, wantToken, wantSpec := stopIntent, cliintent.Stop, int64(5), baseToken, stopped.Spec
			if submits == 3 {
				intentPath, kind, revision, wantToken, wantSpec = startIntent, cliintent.Start, 6, stoppedToken, base.Spec
			}
			if input.GetWritePrecondition() != wantToken || !proto.Equal(input.GetSpec(), wantSpec) {
				t.Error("CLI changed fields other than the suspension state or sent the wrong CAS precondition")
			}
			intent, err := os.ReadFile(intentPath)
			var saved cliintent.Record
			if err != nil || json.Unmarshal(intent, &saved) != nil || saved.Kind != kind || saved.IdempotencyKey != key ||
				saved.Source.WorkloadState == nil || saved.Source.WorkloadState.BaseRevision != revision ||
				bytes.Contains(intent, []byte("keep this argument")) {
				t.Error("request preceded its private data-only intent")
			}
			switch submits {
			case 1:
				stopBody, stopKey = raw, key
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot simulate a lost accepted response")
					return
				}
				_ = conn.Close()
			case 2:
				if key != stopKey || !bytes.Equal(raw, stopBody) {
					t.Error("stop replay changed the original request bytes or key")
				}
				fmt.Fprint(w, receipt(stopID, 6))
			case 3:
				if key == stopKey {
					t.Error("start reused the stop idempotency key")
				}
				fmt.Fprint(w, receipt(startID, 7))
			default:
				t.Error("an already accepted command was submitted again")
			}
		case "GET /operations/" + stopID:
			fmt.Fprint(w, receipt(stopID, 6))
		case "GET " + path + "/status":
			var revision int
			var state string
			switch r.URL.RawQuery {
			case "revision=6":
				revision, state = 6, "suspended"
				stopReads++
			case "revision=7":
				revision, state = 7, "ready"
				startReads++
			default:
				t.Errorf("status read did not pin the receipt revision: %q", r.URL.RawQuery)
			}
			fmt.Fprint(w, workloadStateStatusFixture(address, revision, state, digest))
		default:
			t.Errorf("unexpected workload lifecycle request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	execute := func(want int, args ...string) (string, string) {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if code := run(t.Context(), args, &out, &diagnostics); code != want {
			t.Fatalf("%v exit %d want %d, stdout %s stderr %s", args, code, want, &out, &diagnostics)
		}
		return out.String(), diagnostics.String()
	}
	execute(6, "stop", "env/"+environment, "--revision", "4", "--intent-file", stopIntent)
	execute(10, "stop", "env/"+environment, "--revision", "5", "--intent-file", stopIntent)
	for range 2 {
		out, diagnostic := execute(0, "resume", "--intent-file", stopIntent, "--wait")
		if !strings.Contains(out, stopID) || !strings.Contains(out, `"result":"suspended"`) || !strings.Contains(diagnostic, "backend will be unavailable") {
			t.Fatalf("resume did not confirm the original suspension: %s %s", out, diagnostic)
		}
	}
	started, _ := execute(0, "start", "env", environment, "--revision", "6", "--intent-file", startIntent)
	if !strings.Contains(started, startID) || !strings.Contains(started, `"result":"ready"`) {
		t.Fatalf("start returned unverified status: %s", started)
	}
	mu.Lock()
	defer mu.Unlock()
	if submits != 3 || baseReads != 1 || stopReads != 2 || startReads != 1 {
		t.Fatalf("submits=%d base reads=%d stop reads=%d start reads=%d", submits, baseReads, stopReads, startReads)
	}
}

func workloadStateStatusFixture(address string, revision int, state, digest string) string {
	now := time.Now().UTC().Truncate(time.Millisecond)
	want, images, ready := 0, `[]`, `[]`
	if state == "ready" {
		want, images, ready = 3, fmt.Sprintf(`[{"imageDigest":%q,"runtimeImageDigest":%q}]`, digest, digest), `["web"]`
	}
	observation := fmt.Sprintf(`{"specRevision":"%d","assignmentGeneration":"1","reportOperationId":%q,"reportRequestId":%q,`+
		`"observedAt":%q,"receivedAt":%q,"readyComponents":%s,"components":[{"componentId":"web","kind":"web","state":%q,"requestedReplicas":%d,`+
		`"matchingReadyReplicas":%d,"expectedImageDigest":%q,"observedImages":%s}]}`,
		revision, ids.NewID("ior"), uuid.NewString(), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), ready, state, want, want, digest, images)
	verified := ""
	if state == "ready" {
		verified = `,"lastVerified":` + observation
	}
	return fmt.Sprintf(`{"address":%s,"revision":"%d","desiredRevision":"%d","currentAssignmentGeneration":"1",`+
		`"evaluatedAt":%q,"state":%q,"result":%q,"nextAction":"none","diagnostics":[],"pendingRouteRetirements":0,"freshUntil":%q,`+
		`"lastObservation":%s%s}`, address, revision, revision, now.Format(time.RFC3339Nano), state, state,
		now.Add(120*time.Second).Format(time.RFC3339Nano), observation, verified)
}
