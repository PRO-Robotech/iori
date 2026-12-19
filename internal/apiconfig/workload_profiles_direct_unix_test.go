//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestLoadDirectWorkloadProfileReadsLiveAuthorities(t *testing.T) {
	const peerBase = "spiffe://fixture.test/"
	const namespacePath = "/api/v1/namespaces/" + effectTestAccount
	const serviceAccountPath = namespacePath + "/serviceaccounts/" + effectTestApplication
	target := store.FenceTarget{Kind: "workloads", TargetID: "target-a"}
	_, inventory, _ := store.CanonicalFenceTargets([]store.FenceTarget{target})
	digest := "sha256:" + strings.Repeat("a", 64)
	query := effectreadback.WorkloadProfileQuery{InstallationID: "installation", Target: target, ComponentID: "worker", ProfileID: "profile-a",
		Scope: statusevidence.Scope{Address: store.Address{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication, EnvironmentID: effectTestEnvironment},
			AssignmentGeneration: 3, SpecRevision: 5, ProtectedTargetsDigest: inventory}}
	plan, err := effectreadback.CanonicalApprovedWorkloadPlan(effectreadback.ApprovedWorkloadPlan{Selection: query, Data: json.RawMessage(fmt.Sprintf(`{
		"profileId":"profile-a","clusterId":"cluster-a","namespaceUid":"namespace-a","serviceAccountUid":"sa-a","vaultAudience":"urn:vault:workload",
		"aclDigest":%q,"launchPlanDigest":%q,"profileDigest":%q,"bindings":[{"kind":"database","id":"provider","version":"v1","slot":"DATABASE_URL"}],
		"render":[{"slot":"DATABASE_URL","envName":"DATABASE_URL","vaultDataPath":"db/data/workload","vaultKvVersion":"17","key":"url","fileName":"db.json","databaseBindingDigest":%q}],
		"directDelivery":{"configMap":"delivery-a","materialDigest":%q,"subjectTokenAudience":"urn:kaname:exchange"}}`, digest, digest, digest, digest, digest))})
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	token := writeFile(t, dir, "kube-token", []byte("fixture-kubernetes-token"), 0600)
	for _, tc := range []struct {
		name, wantCalls string
	}{
		{"confirmed", "fence workload_plan ns sa ns projection ns sa ns fence"},
		{"revoked", "fence workload_plan ns sa ns projection fence"},
		{"projection unavailable", "fence workload_plan ns sa ns projection"},
		{"fence closed", "fence workload_plan ns sa ns projection ns sa ns fence"},
		{"service account replaced", "fence workload_plan ns sa ns projection ns sa fence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 32)
			start := func(name string, serial int64, handle http.HandlerFunc) string {
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if name != "kube" && (r.Method != http.MethodPost || r.Header.Get("Authorization") != "" ||
						!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peerBase+name+"-client")) {
						t.Error("unexpected read owner credential or method")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					handle(w, r)
				}))
				identity := effectTestCertificate(t, dir, ca, caKey, name+"-owner", peerBase+name+"-owner", x509.ExtKeyUsageServerAuth, serial)
				config, err := identity.Load()
				if err != nil {
					t.Fatal(err)
				}
				if name != "kube" {
					config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, config.RootCAs
				}
				server.TLS = config
				server.StartTLS()
				t.Cleanup(server.Close)
				return server.URL
			}
			now := func() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z") }
			planURL := start("plan", 2, func(w http.ResponseWriter, r *http.Request) {
				var packet struct {
					RequestID string
					Scope     json.RawMessage
					Items     []struct{ ItemID, Kind string }
				}
				if r.URL.RequestURI() != "/v1/readback" || json.NewDecoder(r.Body).Decode(&packet) != nil || len(packet.Items) != 1 {
					t.Error("invalid plan owner request")
					return
				}
				item, state, data := packet.Items[0], "open", plan
				if item.Kind == "fence" {
					if len(calls) != 0 && tc.name == "fence closed" {
						state = "closed"
					}
					data = json.RawMessage(fmt.Sprintf(`{"installedFence":{"generation":"3","revision":"5"},"state":%q,"inventoryDigest":%q,"unresolvedCount":0}`, state, inventory))
				}
				calls <- item.Kind
				stamp := now()
				fmt.Fprintf(w, `{"version":1,"requestId":%q,"scope":%s,"results":[{"itemId":%q,"kind":%q,"target":{"kind":"workloads","targetId":"target-a"},"result":"confirmed","value":{"snapshotId":"snapshot-a","measuredAt":%q,"readAt":%q,"data":%s}}]}`, packet.RequestID, packet.Scope, item.ItemID, item.Kind, stamp, stamp, data)
			})
			projectionURL := start("projection", 4, func(w http.ResponseWriter, r *http.Request) {
				calls <- "projection"
				var request struct {
					RequestID string
					Plan      json.RawMessage
				}
				body, readErr := io.ReadAll(r.Body)
				if r.URL.RequestURI() != "/v1/read-back-workload-projection" || readErr != nil || json.Unmarshal(body, &request) != nil || !bytes.Equal(request.Plan, plan) {
					t.Error("projection did not receive the exact approved plan")
					return
				}
				result := statusevidence.Confirmed
				switch tc.name {
				case "revoked":
					result = statusevidence.MissingOrMismatch
				case "projection unavailable":
					result = statusevidence.Unavailable
				}
				stamp := now()
				fmt.Fprintf(w, `{"version":1,"requestId":%q,"requestDigest":"sha256:%x","result":%q,"measuredAt":%q,"readAt":%q}`, request.RequestID, sha256.Sum256(body), result, stamp, stamp)
			})
			kubeURL := start("kube", 6, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-kubernetes-token" {
					t.Error("invalid Kubernetes read")
				}
				switch r.URL.RequestURI() {
				case namespacePath:
					calls <- "ns"
					fmt.Fprintf(w, `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":%q,"uid":"namespace-a","resourceVersion":"17"},"status":{"phase":"Active"}}`, effectTestAccount)
				case serviceAccountPath:
					calls <- "sa"
					uid := "sa-a"
					if len(calls) > 6 && tc.name == "service account replaced" {
						uid = "sa-b"
					}
					fmt.Fprintf(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"29"}}`, effectTestApplication, effectTestAccount, uid)
				default:
					t.Errorf("unexpected Kubernetes path %s", r.URL.RequestURI())
					http.NotFound(w, r)
				}
			})
			owner := func(url, name string, serial int64) ReadOwner {
				return ReadOwner{Origin: url, PeerURI: peerBase + name + "-owner",
					TLS: effectTestCertificate(t, dir, ca, caKey, name+"-client", peerBase+name+"-client", x509.ExtKeyUsageClientAuth, serial)}
			}
			entry := workloadProfileAuthority{TargetID: target.TargetID, ClusterID: "cluster-a", PlanOwner: owner(planURL, "plan", 3),
				Kubernetes:       workloadKubernetesReader{Origin: kubeURL, CAFile: ca, ReadTokenFile: token},
				DirectProjection: &workloadProjectionReader{Owner: owner(projectionURL, "projection", 5), Origin: "https://vault.test", Namespace: "tenant-a", IoriMount: "iori"}}
			reader, closeReader, err := entry.load(query.InstallationID, peerBase+"status", peerBase+"publisher", 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(closeReader)
			got, err := reader.ReadWorkloadProfile(t.Context(), query)
			if (got != nil) != (tc.name == "confirmed") || (err != nil) != (tc.name == "fence closed" || tc.name == "projection unavailable") {
				t.Errorf("profile present=%t, error=%v", got != nil, err)
			}
			for _, want := range strings.Fields(tc.wantCalls) {
				if len(calls) == 0 || <-calls != want {
					t.Fatalf("call sequence differs from %q at %s", tc.wantCalls, want)
				}
			}
			if len(calls) != 0 {
				t.Errorf("unexpected extra call %s", <-calls)
			}
		})
	}
}
