// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestInstallationWorkloadReadbackUsesBothReadersAndOnlyTheInstalledTarget(t *testing.T) {
	const controllerReader = "spiffe://fixture.iori/controller/runtime-readback"
	const foreignReader = "spiffe://fixture.iori/controller/sampler"
	const installation = "fixture-installation"
	const target = "cluster-east"
	ca := newTransportTestCA(t)
	point := time.Now().UTC().Add(-time.Minute)
	var calls int
	reader := workloadReaderFunc(func(_ context.Context, q WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
		calls++
		if q.InstallationID != installation || q.TargetID != target || !q.ObservedAt.Equal(point) {
			t.Fatalf("unexpected storage selection %+v", q)
		}
		return workloadTestSnapshot(t, q), true, nil
	})
	owner, err := NewInstallationWorkloadOwner(installation, target, []string{workloadTestCaller, controllerReader},
		time.Second, func(a store.Address) bool { return a.AccountID == "account-a" || a.AccountID == "account-b" }, reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, peer, account, installation, target string
		status                                    int
	}{
		{"API reader first tenant", workloadTestCaller, "account-a", installation, target, http.StatusOK},
		{"controller reader second tenant", controllerReader, "account-b", installation, target, http.StatusOK},
		{"sampler identity", foreignReader, "account-a", installation, target, http.StatusForbidden},
		{"foreign account", workloadTestCaller, "account-c", installation, target, http.StatusForbidden},
		{"foreign installation", workloadTestCaller, "account-a", "foreign", target, http.StatusForbidden},
		{"foreign target", workloadTestCaller, "account-a", installation, "foreign", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := workloadTestRequest(point)
			query.Scope.InstallationID = tc.installation
			query.Scope.Address.AccountID = tc.account
			query.Items[0].Target.TargetID = tc.target
			request := httptest.NewRequest(http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, query)))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = workloadTestVerifiedPeer(t, ca, tc.peer)
			response := httptest.NewRecorder()
			before := calls
			owner.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status %d: %s", response.Code, response.Body)
			}
			if tc.status != http.StatusOK {
				if calls != before {
					t.Fatal("unauthorized request accessed snapshot storage")
				}
				return
			}
			var reply wireResponse
			if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || len(reply.Results) != 1 ||
				reply.Results[0].Result != statusevidence.Confirmed || reply.Scope != query.Scope || calls != before+1 {
				t.Fatalf("invalid snapshot response %+v, %v", reply, err)
			}
		})
	}
}
