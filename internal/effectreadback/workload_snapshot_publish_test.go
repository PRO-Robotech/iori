// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestWorkloadSnapshotPublisherAuthorizesCollectorBeforePersistence(t *testing.T) {
	snapshot, payload := workloadPublishFixture(t)
	const observerURI = "spiffe://fixture.iori/owners/native-observer"
	const readerURI = "spiffe://fixture.iori/services/readback"
	var writes atomic.Int32
	var accepted atomic.Pointer[WorkloadSnapshot]
	var fail atomic.Bool
	publisher, err := NewWorkloadSnapshotPublisher(WorkloadOwnerConfig{
		InstallationID: snapshot.InstallationID, CallerURI: observerURI, Timeout: time.Second,
		Scopes: []WorkloadOwnerScope{{AccountID: snapshot.Scope.Address.AccountID, ProjectID: snapshot.Scope.Address.ProjectID, TargetIDs: []string{snapshot.TargetID}}},
	}, writeWorkloadSnapshotFunc(func(_ context.Context, next WorkloadSnapshot) error {
		writes.Add(1)
		if fail.Load() {
			return errors.New("private storage diagnostic")
		}
		accepted.Store(&next)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	endpoint := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", transportTestPeer)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, publisher.ServeHTTP)
	call := func(identity string, body []byte, want int) {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: ca.pool, Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageClientAuth, "", identity)},
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint+workloadSnapshotPublishPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("expected status %d and no caching, received %d", want, response.StatusCode)
		}
	}
	encode := func(packet publishedWorkloadSnapshot) []byte {
		t.Helper()
		encoded, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	call(readerURI, encode(payload), http.StatusForbidden)
	foreign := payload
	foreign.Scope.Address.ProjectID = "other-project"
	call(observerURI, encode(foreign), http.StatusForbidden)
	foreign = payload
	foreign.Target.TargetID = "other-target"
	call(observerURI, encode(foreign), http.StatusForbidden)
	badTime := payload
	badTime.ValidThrough = timestamp{payload.MeasuredAt.Add(time.Nanosecond)}
	call(observerURI, encode(badTime), http.StatusBadRequest)
	badBody := bytes.Replace(encode(payload), []byte(`"resourceVersion":"410"`), []byte(`"envValue":"credential","resourceVersion":"410"`), 1)
	call(observerURI, badBody, http.StatusBadRequest)
	if writes.Load() != 0 {
		t.Fatal("a rejected observation reached the writer")
	}

	call(observerURI, encode(payload), http.StatusNoContent)
	stored := accepted.Load()
	if stored == nil || stored.SnapshotID != snapshot.SnapshotID || !slices.Equal(stored.InstanceIDs, []string{"pod-a", "pod-z"}) ||
		!stored.ValidThrough.Equal(snapshot.ValidThrough) {
		t.Fatal("the stored snapshot did not preserve its canonical selection and interval")
	}
	canonical, err := CanonicalWorkloadSnapshot(*stored)
	if err != nil || !bytes.Equal(canonical.Data, stored.Data) {
		t.Fatalf("stored snapshot is not canonical: %v", err)
	}
	var data instancesData
	if json.Unmarshal(stored.Data, &data) != nil || data.Instances[0].InstanceID != "pod-a" || data.Instances[0].Revision != 1 ||
		data.ResourceVersion != "410" || bytes.Contains(stored.Data, []byte(`"profileId":null`)) {
		t.Fatal("canonical storage lost a genuine older revision or changed the wire shape")
	}
	fail.Store(true)
	call(observerURI, encode(payload), http.StatusServiceUnavailable)
	if writes.Load() != 2 {
		t.Fatalf("unexpected storage calls: %d", writes.Load())
	}
}

type writeWorkloadSnapshotFunc func(context.Context, WorkloadSnapshot) error

func (write writeWorkloadSnapshotFunc) PutWorkloadSnapshot(ctx context.Context, snapshot WorkloadSnapshot) error {
	return write(ctx, snapshot)
}

func workloadPublishFixture(t *testing.T) (WorkloadSnapshot, publishedWorkloadSnapshot) {
	t.Helper()
	selection := WorkloadSelection{InstallationID: "installation", TargetID: "cluster~one", ComponentID: "web", InstanceIDs: []string{"pod-z", "pod-a"},
		Scope: statusevidence.Scope{Address: store.Address{AccountID: "test-account", ProjectID: "test-project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
			AssignmentGeneration: 2, SpecRevision: 2, ProtectedTargetsDigest: payloadTestPlan}}
	var shape instancesData
	shape.ClusterID, shape.NamespaceUID, shape.ResourceVersion = "cluster-one", "namespace-1", "410"
	ready, variant := true, ""
	for _, id := range selection.InstanceIDs {
		shape.Instances = append(shape.Instances, instanceData{InstanceID: id, PodUID: id, PodResourceVersion: "390",
			WorkloadUID: "deployment-1", NodeUID: "node-1", ContainerID: "containerd://" + id, RuntimeStateVersion: "runtime-48",
			Generation: 1, Revision: 1, Ready: &ready, ImageDigest: payloadTestImage, RuntimeImageDigest: payloadTestImage,
			Platform:           platformData{OS: "linux", Architecture: "amd64", Variant: &variant},
			AppliedFingerprint: payloadTestApply, LaunchPlanDigest: payloadTestPlan, Bindings: []bindingData{}})
	}
	raw, err := json.Marshal(shape)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	snapshot := WorkloadSnapshot{WorkloadSelection: selection, SnapshotID: "snapshot-0", MeasuredAt: now, ValidFrom: now.Add(-time.Second), ValidThrough: now, Data: raw}
	scope, err := newWireScope(selection.InstallationID, selection.Scope)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, publishedWorkloadSnapshot{Version: 1, Scope: scope, Target: store.FenceTarget{Kind: "workloads", TargetID: selection.TargetID},
		ComponentID: selection.ComponentID, InstanceIDs: selection.InstanceIDs, SnapshotID: snapshot.SnapshotID,
		MeasuredAt: timestamp{snapshot.MeasuredAt}, ValidFrom: timestamp{snapshot.ValidFrom}, ValidThrough: timestamp{snapshot.ValidThrough}, Data: raw}
}
