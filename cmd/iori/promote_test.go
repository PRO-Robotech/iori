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
	"errors"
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

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPromoteFreezesConfirmedSourceAndReplaysWithoutSourceReads(t *testing.T) {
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

	const sourceID, targetID = "ien-0123456789abcdefg", "ien-0123456789abcdefh"
	const sourcePath = "/iori/v1/environments/" + sourceID
	const targetPath = "/iori/v1/environments/" + targetID
	const targetCAS = "pinned-promotion-cas"
	const correlation = "fd88fefa-73bd-4759-a97f-e64a3b42a76c"
	const observedAt, evaluatedAt, freshUntil = "2026-11-28T00:00:00Z", "2026-11-28T00:00:01Z", "2026-11-28T00:01:30Z"
	digest := "sha256:" + strings.Repeat("a", 64)
	wrongDigest := "sha256:" + strings.Repeat("b", 64)
	history := rollbackSnapshot("3", fmt.Sprintf(`{"componentId":"api","kind":"worker","replicas":3,"image":"registry.example/team/source@%s"}`, digest))
	sourceAddress := promotionTestAddress(sourceID)
	targetAddress := promotionTestAddress(targetID)
	reportID, operationID := ids.NewID("ior"), ids.NewID("ior")
	op := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt",`+
		`"committedAt":%q,"address":%s,"revision":"8","result":"saved"}}`, operationID, evaluatedAt, evaluatedAt, evaluatedAt, targetAddress)

	intentPath := filepath.Join(directory, "promote-intent.json")
	var mu sync.Mutex
	var requests []string
	var statusReads int
	var firstBody []byte
	var firstKey string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("promotion request lacked the bound credential")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", correlation)
		switch r.URL.Path {
		case sourcePath + "/specRevisions/3":
			fmt.Fprint(w, history)
		case targetPath:
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":"account","projectId":"project","applicationId":"iap-0123456789abcdefg",`+
				`"registration":"confirmed"},"specState":"absent","writePrecondition":%q}`, targetID, targetCAS)
		case sourcePath + "/status":
			statusReads++
			if firstKey != "" {
				fmt.Fprintf(w, `{"address":%s,"revision":"3","desiredRevision":"9","evaluatedAt":%q,"state":"superseded",`+
					`"result":"superseded","nextAction":"inspect_desired_revision","pendingRouteRetirements":0,"diagnostics":[]}`, sourceAddress, evaluatedAt)
				return
			}
			if statusReads == 3 {
				fmt.Fprintf(w, `{"address":%s,"revision":"3","desiredRevision":"3","evaluatedAt":%q,"state":"partial",`+
					`"result":"wait","nextAction":"wait","pendingRouteRetirements":0,"diagnostics":[]}`, sourceAddress, evaluatedAt)
				return
			}
			until, observedDigest, replicas := freshUntil, digest, 3
			switch statusReads {
			case 1, 2, 6:
				until = evaluatedAt
			case 4:
				observedDigest = wrongDigest
			case 5:
				replicas = 1
			}
			observed := fmt.Sprintf(`{"specRevision":"3","assignmentGeneration":"7","reportOperationId":%q,"reportRequestId":%q,`+
				`"observedAt":%q,"receivedAt":%q,"readyComponents":["api"],"components":[{"componentId":"api","kind":"worker",`+
				`"state":"ready","requestedReplicas":%d,"matchingReadyReplicas":%d,"expectedImageDigest":%q,`+
				`"observedImages":[{"imageDigest":%q,"runtimeImageDigest":%q}]}]}`,
				reportID, correlation, observedAt, observedAt, replicas, replicas, observedDigest, observedDigest, observedDigest)
			fmt.Fprintf(w, `{"address":%s,"revision":"3","desiredRevision":"3","currentAssignmentGeneration":"7","evaluatedAt":%q,`+
				`"freshUntil":%q,"state":"ready","result":"ready","nextAction":"none","pendingRouteRetirements":0,"diagnostics":[],"lastObservation":%s,"lastVerified":%s}`,
				sourceAddress, evaluatedAt, until, observed, observed)
		case targetPath + ":replaceSpec":
			key := r.Header.Get("Idempotency-Key")
			body, err := io.ReadAll(r.Body)
			if err != nil || key == "" || !bytes.Contains(body, []byte(targetCAS)) || !bytes.Contains(body, []byte("team/target@"+digest)) {
				t.Error("promotion write lacked the target declaration, key or pinned precondition")
			}
			if firstKey == "" {
				verifyPromotionIntent(t, intentPath, token, key, sourceID, targetID, digest, reportID, observedAt, evaluatedAt)
				firstKey, firstBody = key, body
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot simulate a missing promotion response")
					return
				}
				_ = conn.Close()
				return
			}
			if key != firstKey || !bytes.Equal(body, firstBody) {
				t.Error("promotion recovery changed the original request")
			}
			fmt.Fprint(w, op)
		default:
			t.Errorf("unexpected promotion request %s %s", r.Method, r.URL.Path)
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
	specPath := filepath.Join(directory, "target.json")
	writeFixture(t, specPath, fmt.Appendf(nil, `{"schemaVersion":"1","components":[{"componentId":"api","kind":"worker",`+
		`"replicas":4,"image":"registry.example/team/target@%s"}]}`, digest))

	args := []string{"promote", "--from-env", "env/" + sourceID, "--revision", "revision/3", "--env", "env/" + targetID, "--spec", specPath, "--intent-file", intentPath}
	var out, diagnostics bytes.Buffer
	for _, failure := range []struct {
		name, message, timeout string
		exitCode               int
	}{
		{"expired through deadline", "deadline exceeded", "3500ms", 9},
		{"partial", "partial", "500ms", 1},
		{"different digest", "inconsistent", "500ms", 1},
		{"underreplicated", "inconsistent", "500ms", 1},
	} {
		if code := run(t.Context(), append(slices.Clone(args), "--timeout", failure.timeout), &out, &diagnostics); code != failure.exitCode ||
			out.Len() != 0 || !strings.Contains(diagnostics.String(), failure.message) || !strings.Contains(diagnostics.String(), correlation) {
			t.Fatalf("promotion accepted %s source readiness: code %d, diagnostics %s", failure.name, code, diagnostics.String())
		}
		if _, err := os.Stat(intentPath); !os.IsNotExist(err) {
			t.Fatalf("rejected promotion created an intent: %v", err)
		}
		diagnostics.Reset()
	}
	if code := run(t.Context(), append(slices.Clone(args), "--timeout", "10s"), &out, &diagnostics); code != 10 ||
		out.Len() != 0 || !strings.Contains(diagnostics.String(), intentPath) {
		t.Fatalf("promotion did not preserve intent after response loss, code %d, diagnostics %s", code, diagnostics.String())
	}
	diagnostics.Reset()
	if code := run(t.Context(), []string{"resume", "--intent-file", intentPath}, &out, &diagnostics); code != 0 ||
		!strings.Contains(out.String(), operationID) || !strings.Contains(out.String(), `"revision":"8"`) {
		t.Fatalf("promotion recovery did not return the original receipt, code %d, diagnostics %s", code, diagnostics.String())
	}
	mu.Lock()
	defer mu.Unlock()
	planning := []string{"GET " + sourcePath + "/specRevisions/3", "GET " + targetPath, "GET " + sourcePath + "/status?revision=3"}
	want := append(slices.Clone(planning), planning[2])
	want = append(want, slices.Repeat(planning, 4)...)
	want = append(want, planning[2], "POST "+targetPath+":replaceSpec", "POST "+targetPath+":replaceSpec")
	if !slices.Equal(requests, want) {
		t.Fatalf("promotion request sequence = %v, want %v", requests, want)
	}
}

func TestPromotionEvidenceRequiresRouteInBothObservations(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	source := &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{
		{ComponentId: "site", Kind: "web", Image: "registry.example/team/site@" + digest,
			Replicas: proto.Int32(3), Route: &ioriv1.ExternalRef{Id: "public"}},
	}}
	last := &ioriv1.UserObservation{ObservedAt: timestamppb.Now(), Components: []*ioriv1.ComponentStatus{
		{ComponentId: "site", Kind: "web", ExpectedImageDigest: digest, RequestedReplicas: proto.Int32(3),
			MatchingReadyReplicas: proto.Int32(3), Route: &ioriv1.RouteStatus{State: "current"}},
	}}
	status := &ioriv1.RevisionStatus{EvaluatedAt: timestamppb.Now(), LastObservation: last, LastVerified: proto.CloneOf(last)}
	if _, err := promotionEvidence(source, status); err != nil {
		t.Fatal(err)
	}
	status.LastVerified.Components[0].Route = nil
	if _, err := promotionEvidence(source, status); !errors.Is(err, cliwait.ErrInvalidStatus) {
		t.Fatalf("verification without the declared route returned %v", err)
	}
}

func TestPromotionEvidenceRequiresExactReplicaCountsInBothObservations(t *testing.T) {
	for _, kind := range []string{"web", "worker"} {
		t.Run(kind, func(t *testing.T) {
			digest := "sha256:" + strings.Repeat("a", 64)
			source := &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{
				{ComponentId: "app", Kind: kind, Image: "registry.example/team/app@" + digest, Replicas: proto.Int32(3)},
			}}
			last := &ioriv1.UserObservation{ObservedAt: timestamppb.Now(), Components: []*ioriv1.ComponentStatus{
				{ComponentId: "app", Kind: kind, ExpectedImageDigest: digest, RequestedReplicas: proto.Int32(3), MatchingReadyReplicas: proto.Int32(4)},
			}}
			status := &ioriv1.RevisionStatus{EvaluatedAt: timestamppb.Now(), LastObservation: last, LastVerified: proto.CloneOf(last)}
			if proof, err := promotionEvidence(source, status); err != nil || proof == nil || len(proof.Components) != 1 {
				t.Fatalf("expected a verified promotion component, got %v", err)
			}
			for _, test := range []struct {
				name      string
				latest    bool
				requested *int32
				ready     *int32
			}{
				{"latest changed target count", true, proto.Int32(1), proto.Int32(1)},
				{"verified changed target count", false, proto.Int32(1), proto.Int32(4)},
				{"latest omitted target count", true, nil, proto.Int32(4)},
				{"verified omitted ready count", false, proto.Int32(3), nil},
				{"verified has too few ready replicas", false, proto.Int32(3), proto.Int32(2)},
			} {
				t.Run(test.name, func(t *testing.T) {
					candidate := proto.CloneOf(status)
					observation := candidate.LastVerified
					if test.latest {
						observation = candidate.LastObservation
					}
					component := observation.Components[0]
					component.RequestedReplicas, component.MatchingReadyReplicas = test.requested, test.ready
					if _, err := promotionEvidence(source, candidate); !errors.Is(err, cliwait.ErrInvalidStatus) {
						t.Fatalf("invalid replica counts returned %v", err)
					}
				})
			}
		})
	}
}

func promotionTestAddress(envID string) string {
	return fmt.Sprintf(`{"accountId":"account","projectId":"project","applicationId":"iap-0123456789abcdefg","environmentId":%q}`, envID)
}

func verifyPromotionIntent(t *testing.T, path, token, key, sourceID, targetID, digest, reportID, observedAt, evaluatedAt string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var record cliintent.Record
	if err != nil || json.Unmarshal(raw, &record) != nil || record.Kind != cliintent.Promote || record.IdempotencyKey != key ||
		record.Target.EnvironmentID != targetID || record.Actor.SubjectID != "user:fixture-user" || bytes.Contains(raw, []byte(token)) {
		t.Error("promotion was sent before the expected intent was safely recorded")
		return
	}
	source := record.Source.Promotion
	if source == nil || source.Address.EnvironmentID != sourceID || source.Revision != 3 || source.AssignmentGeneration != 7 ||
		source.ReportOperationID != reportID || !strings.Contains(string(raw), observedAt) || !strings.Contains(string(raw), evaluatedAt) ||
		!slices.Equal(source.Components, []cliintent.PromotionComponent{{ID: "api", Kind: "worker", Digest: digest}}) {
		t.Error("promotion journal did not freeze exact source evidence")
	}
}
