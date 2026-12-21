// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

func TestRetainedPlanChecksSavedApprovalBeforeControllerObservations(t *testing.T) {
	const controller, home = "sva00000000000000001", "acc00000000000000002"
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := jobledger.Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: address}
	_, targetsDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: scope.TargetID}})
	gate := jobledger.Gate{Scope: scope, Pair: jobledger.Pair{Generation: 1, Revision: 1, TargetsDigest: targetsDigest}, ControllerID: controller, Open: true}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: address, ComponentID: "task", RunKey: "original"}
	slot := jobledger.Slot{ClusterID: "iori-kind", Namespace: address.AccountID, NamespaceUID: "10000000-0000-4000-8000-000000000001", Name: jobledger.JobName(key)}
	now := time.Now().UTC()
	approved := workloadplans.ApprovedJobPlan{Selection: workloadplans.JobPlanSelection{Gate: gate, Key: key},
		Plan: jobledger.Plan{Slot: slot, ImageDigest: jobDigest}, DefinitionDigest: jobDigest, ChangeDigest: jobDigest,
		SnapshotDigest: jobDigest, ApprovedAt: now, ReadAt: now}
	var versions, identities int
	cfg := InstalledJobPlanOwnerConfig{ControllerID: controller, ControllerHomeAccountID: home,
		ReaderURI: installedJobPlanControllerURI, PublisherURI: installedJobPlanControllerURI,
		DeliveryReaderURIs: []string{"spiffe://test.example/job-delivery"}, Plans: planOwnerTestStore{record: &approved},
		KubernetesVersion: ProtectedKindJobTemplateKubernetesVersion, Timeout: time.Second,
		Resolve: func(context.Context, InstalledJobPlanSelection) (InstalledJobPlanScope, error) {
			t.Fatal("retained plan used current plan resolution")
			return InstalledJobPlanScope{}, jobledger.ErrUnavailable
		},
		VerifyKubernetesVersion: func(context.Context) error { versions++; return nil },
		ReadRetainedIdentity: func(context.Context, string, string) (kubeobserve.ProfileIdentityQuery, error) {
			identities++
			return kubeobserve.ProfileIdentityQuery{}, jobledger.ErrUnavailable
		},
	}
	reader, _, err := NewInstalledJobPlanOwner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(installedJobPlanControllerURI)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, _ := issue(t, &x509.Certificate{SerialNumber: big.NewInt(1), URIs: []*url.URL{uri},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}, nil, nil)
	post := func(input retainedJobPlanInput, outcome string) {
		t.Helper()
		body := mustJSON(t, map[string]any{"version": wireVersion, "operation": readRetainedJobPlan, "nonce": strings.Repeat("A", 26), "input": input})
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, ProtectedPlanPath, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains: [][]*x509.Certificate{{cert}}}
		out := httptest.NewRecorder()
		reader.ServeHTTP(out, r)
		var reply receipt
		if err := json.Unmarshal(out.Body.Bytes(), &reply); err != nil || out.Code != http.StatusOK || reply.Outcome != outcome || len(reply.Data) != 0 {
			t.Fatalf("retained plan reply = %d %s, want %s without data", out.Code, out.Body.String(), outcome)
		}
	}
	input := retainedJobPlanInput{Gate: wireGate(gate), Key: wireKey(key), DefinitionDigest: jobDigest, ChangeDigest: jobDigest, ImageDigest: jobDigest, Slot: slotWire(slot)}
	foreign := input
	foreign.Gate.ControllerID = "sva00000000000000002"
	post(foreign, "denied")
	missing := input
	missing.Gate.Pair.Revision++
	post(missing, "denied")
	mismatched := input
	mismatched.DefinitionDigest = testManifest
	post(mismatched, "denied")
	if versions != 0 || identities != 0 {
		t.Fatalf("unapproved selections reached the controller: version=%d identity=%d", versions, identities)
	}
	post(input, "unavailable")
	if versions != 1 || identities != 1 {
		t.Fatalf("the saved approval did not require current controller observations: version=%d identity=%d", versions, identities)
	}
}
