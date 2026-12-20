// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestInstalledWorkloadSuspensionReadbackKeepsPeerAndScope(t *testing.T) {
	address := store.Address{AccountID: "account-1", ProjectID: "project-1",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	query := WorkloadSuspensionQuery{InstallationID: "fixture-installation", ComponentID: "web",
		Target: store.FenceTarget{Kind: "workloads", TargetID: "cluster-east"},
		Scope:  statusevidence.Scope{Address: address, AssignmentGeneration: 1, SpecRevision: 4, ProtectedTargetsDigest: payloadTestPlan}}
	selector := func(a store.Address) bool { return a == address }
	lookups := make(chan WorkloadSuspensionQuery, 4)
	handler, err := NewInstallationWorkloadOwner(query.InstallationID, query.Target.TargetID, []string{workloadTestCaller}, time.Second,
		selector, workloadBatchReaderFunc(func(context.Context, []WorkloadSnapshotQuery, int) ([]WorkloadSnapshotResult, error) {
			t.Error("the drain query accessed the instance snapshot store")
			return nil, nil
		}), nil, func(_ context.Context, input WorkloadSuspensionQuery) (time.Time, error) {
			lookups <- input
			if input.Scope.SpecRevision != query.Scope.SpecRevision {
				return time.Time{}, errors.New("fixture drain unavailable for this revision")
			}
			return time.Now().UTC(), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	endpoint := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", workloadTestOwner)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, handler.ServeHTTP)
	clientFor := func(peer string) *WorkloadSnapshotClient {
		t.Helper()
		client, err := NewWorkloadSnapshotClient(query.InstallationID, query.Target.TargetID, ownerhttp.Config{
			Origin: endpoint, PeerURI: workloadTestOwner, RootCAs: ca.pool, Timeout: time.Second,
			ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", peer),
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := clientFor(workloadTestCaller)
	if at, err := client.ReadWorkloadSuspension(t.Context(), query); err != nil || at.IsZero() || <-lookups != query {
		t.Fatalf("exact verified scope failed: at=%v err=%v", at, err)
	}
	foreign := query
	foreign.Scope.Address.ProjectID = "elsewhere"
	if at, err := client.ReadWorkloadSuspension(t.Context(), foreign); err == nil || !at.IsZero() || len(lookups) != 0 {
		t.Fatal("foreign project reached the drain readback")
	}
	if at, err := clientFor(workloadTestCaller+"-foreign").ReadWorkloadSuspension(t.Context(), query); err == nil || !at.IsZero() || len(lookups) != 0 {
		t.Fatal("foreign peer reached the drain readback")
	}
	newRevision := query
	newRevision.Scope.SpecRevision++
	if at, err := client.ReadWorkloadSuspension(t.Context(), newRevision); !errors.Is(err, ErrWorkloadSnapshotPending) || !at.IsZero() || <-lookups != newRevision {
		t.Fatalf("unavailable drain became evidence: at=%v err=%v", at, err)
	}
}
