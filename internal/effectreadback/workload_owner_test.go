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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	workloadTestCaller = "spiffe://fixture.iori/iori/readback"
	workloadTestOwner  = "spiffe://fixture.iori/owners/workloads"
	workloadTestPath   = "/v1/readback"
)

type workloadReaderFunc func(context.Context, WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error)

type workloadBatchReaderFunc func(context.Context, []WorkloadSnapshotQuery, int) ([]WorkloadSnapshotResult, error)

func (f workloadBatchReaderFunc) FindWorkloadSnapshots(ctx context.Context, queries []WorkloadSnapshotQuery, maxDataBytes int) ([]WorkloadSnapshotResult, error) {
	return f(ctx, queries, maxDataBytes)
}

func (f workloadReaderFunc) FindWorkloadSnapshots(ctx context.Context, queries []WorkloadSnapshotQuery, maxDataBytes int) ([]WorkloadSnapshotResult, error) {
	snapshots := make([]WorkloadSnapshotResult, len(queries))
	dataBytes := 0
	for i, query := range queries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if snapshot, found, err := f(ctx, query); err == nil && found {
			dataBytes += len(snapshot.Data)
			if dataBytes > maxDataBytes {
				return nil, ErrWorkloadSnapshotBatchTooLarge
			}
			snapshots[i].WorkloadSnapshot = snapshot
		}
	}
	return snapshots, nil
}

func workloadTestConfig() WorkloadOwnerConfig {
	return WorkloadOwnerConfig{
		InstallationID: "fixture-installation", CallerURI: workloadTestCaller, Timeout: time.Second,
		Scopes: []WorkloadOwnerScope{
			{AccountID: "account-1", ProjectID: "project-1", TargetIDs: []string{"cluster-east", "cluster-west"}},
			{AccountID: "account-2", ProjectID: "project-2", TargetIDs: []string{"cluster-other"}},
		},
	}
}

func workloadTestRequest(point time.Time) wireRequest {
	return wireRequest{
		Version: 1, RequestID: "request-1",
		Scope: wireScope{
			InstallationID: "fixture-installation",
			Address: wireAddress{AccountID: "account-1", ProjectID: "project-1",
				ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"},
			AssignmentGeneration: 3, SpecRevision: 4, ProtectedTargetsDigest: payloadTestPlan,
		},
		Items: []wireItem{{ItemID: "item-1", Target: store.FenceTarget{Kind: "workloads", TargetID: "cluster-east"},
			Kind:     statusevidence.KindInstances,
			Selector: instanceSelector{ComponentID: "web", InstanceIDs: []string{"pod-2", "pod-1"}, ObservedAt: timestamp{point}}}},
	}
}

func workloadTestBody(t *testing.T, packet wireRequest) []byte {
	t.Helper()
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func workloadTestVerifiedPeer(t *testing.T, ca transportTestCA, uris ...string) *tls.ConnectionState {
	t.Helper()
	leaf, err := x509.ParseCertificate(ca.issue(t, x509.ExtKeyUsageClientAuth, "", uris...).Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
}

func workloadTestSnapshot(t *testing.T, query WorkloadSnapshotQuery) WorkloadSnapshot {
	t.Helper()
	ready, variant := true, ""
	data := instancesData{ClusterID: query.TargetID, NamespaceUID: "namespace-uid", ResourceVersion: "collection-v2"}
	for _, id := range query.InstanceIDs {
		data.Instances = append(data.Instances, instanceData{
			InstanceID: id, PodUID: id, PodResourceVersion: "pod-v3", WorkloadUID: "workload-uid",
			NodeUID: "node-uid", ContainerID: "containerd://container-1", RuntimeStateVersion: "runtime-v5",
			Generation: 3, Revision: 4, Ready: &ready, ImageDigest: payloadTestImage, RuntimeImageDigest: payloadTestRuntime,
			Platform: platformData{OS: "linux", Architecture: "amd64", Variant: &variant}, AppliedFingerprint: payloadTestApply,
			LaunchPlanDigest: payloadTestPlan, Bindings: []bindingData{},
		})
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return WorkloadSnapshot{
		WorkloadSelection: query.WorkloadSelection, SnapshotID: "stored-snapshot-" + query.TargetID,
		ValidFrom: query.ObservedAt.Add(-time.Second), ValidThrough: query.ObservedAt, MeasuredAt: query.ObservedAt.Add(time.Second),
		Data: raw,
	}
}

func TestWorkloadOwnerServesExactHistoricalPointOverMTLS(t *testing.T) {
	point := time.Now().Add(-time.Minute).UTC()
	packet := workloadTestRequest(point)
	second := packet.Items[0]
	second.ItemID, second.Target.TargetID = "item-2", "cluster-west"
	packet.Items = append(packet.Items, second)
	batches := make(chan []WorkloadSnapshotQuery, len(packet.Items))
	owner, err := NewWorkloadOwner(workloadTestConfig(), workloadBatchReaderFunc(func(_ context.Context, queries []WorkloadSnapshotQuery, maxDataBytes int) ([]WorkloadSnapshotResult, error) {
		batches <- queries
		if maxDataBytes != maxOwnerBodyBytes {
			return nil, fmt.Errorf("unexpected data budget %d", maxDataBytes)
		}
		result := make([]WorkloadSnapshotResult, len(queries))
		for i, query := range queries {
			result[i].WorkloadSnapshot = workloadTestSnapshot(t, query)
		}
		return result, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	endpoint := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", workloadTestOwner)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, owner.ServeHTTP)
	connection, err := newOwnerConnection(OwnerConfig{
		ID: "workloads", Origin: endpoint, PeerURI: workloadTestOwner, RootCAs: ca.pool,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", workloadTestCaller),
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	raw, err := connection.read(t.Context(), workloadTestBody(t, packet))
	if err != nil {
		t.Fatal(err)
	}
	var response wireResponse
	if err := decodeObject(raw, &response); err != nil || response.Version != packet.Version || response.RequestID != packet.RequestID ||
		response.Scope != packet.Scope || len(response.Results) != len(packet.Items) {
		t.Fatalf("response = %s, error = %v", raw, err)
	}
	if len(batches) != 1 {
		t.Fatalf("received %d lookup calls for %d items", len(batches), len(packet.Items))
	}
	queries := <-batches
	for i, row := range response.Results {
		query := queries[i]
		if query.InstallationID != packet.Scope.InstallationID || query.Scope.Address != (store.Address{
			AccountID: "account-1", ProjectID: "project-1", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
		}) || query.Scope.AssignmentGeneration != 3 || query.Scope.SpecRevision != 4 || query.Scope.ProtectedTargetsDigest != payloadTestPlan ||
			query.TargetID != packet.Items[i].Target.TargetID || query.ComponentID != "web" || !query.ObservedAt.Equal(point) ||
			!slices.Equal(query.InstanceIDs, []string{"pod-1", "pod-2"}) {
			t.Fatalf("lookup %d = %+v", i, query)
		}
		if row.ItemID != packet.Items[i].ItemID || row.Target != packet.Items[i].Target || row.Kind != statusevidence.KindInstances ||
			row.Result != statusevidence.Confirmed || row.Value == nil || row.Value.SnapshotID != "stored-snapshot-"+query.TargetID ||
			row.Value.ValidFrom == nil || !row.Value.ValidFrom.Equal(point.Add(-time.Second)) ||
			row.Value.ValidThrough == nil || !row.Value.ValidThrough.Equal(point) ||
			!row.Value.MeasuredAt.Equal(point.Add(time.Second)) || row.Value.ReadAt.Before(started) || row.Value.ReadAt.After(time.Now()) ||
			!row.Value.ReadAt.Equal(response.Results[0].Value.ReadAt.Time) {
			t.Fatalf("result %d = %+v, value = %+v", i, row, row.Value)
		}
		var out statusevidence.ReadEvidence
		if err := decodeValue(row.Value, statusevidence.ReadItem{
			Kind: statusevidence.KindInstances, ComponentID: "web", InstanceIDs: []string{"pod-2", "pod-1"},
		}, &out); err != nil || len(out.Instances) != 2 || !out.Instances[0].RuntimeImageVerified {
			t.Fatalf("existing client cannot decode authoritative result %d: %+v, %v", i, out, err)
		}
	}
}

func TestWorkloadOwnerRejectsWholePacketBeforeLookup(t *testing.T) {
	point := time.Date(2026, 1, 2, 3, 4, 5, 123, time.UTC)
	packet := workloadTestRequest(point)
	second := packet.Items[0]
	second.ItemID = "item-2"
	packet.Items = append(packet.Items, second)
	valid := string(workloadTestBody(t, packet))
	ca := newTransportTestCA(t)
	verified := func(uris ...string) *tls.ConnectionState {
		return workloadTestVerifiedPeer(t, ca, uris...)
	}
	trusted := verified(workloadTestCaller)
	unverified := *trusted
	unverified.VerifiedChains = nil
	expired := *trusted
	expiredLeaf := *trusted.PeerCertificates[0]
	expiredLeaf.NotAfter = time.Now().Add(-time.Minute)
	expired.PeerCertificates = []*x509.Certificate{&expiredLeaf}
	expired.VerifiedChains = [][]*x509.Certificate{{&expiredLeaf, ca.cert}}
	owner, err := NewWorkloadOwner(workloadTestConfig(), workloadReaderFunc(func(context.Context, WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
		t.Error("rejected packet reached the snapshot reader")
		return WorkloadSnapshot{}, false, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, path, body string
		peer             *tls.ConnectionState
		status           int
	}{
		{"no TLS", workloadTestPath, valid, nil, http.StatusForbidden},
		{"unverified client", workloadTestPath, valid, &unverified, http.StatusForbidden},
		{"expired peer", workloadTestPath, valid, &expired, http.StatusForbidden},
		{"wrong URI", workloadTestPath, valid, verified(workloadTestCaller + "-other"), http.StatusForbidden},
		{"encoded noncanonical URI", workloadTestPath, valid, verified(workloadTestCaller + "#"), http.StatusForbidden},
		{"ambiguous URIs", workloadTestPath, valid, verified(workloadTestCaller, workloadTestOwner), http.StatusForbidden},
		{"wrong installation", workloadTestPath, strings.Replace(valid, "fixture-installation", "foreign-installation", 1), trusted, http.StatusForbidden},
		{"wrong project", workloadTestPath, strings.Replace(valid, "project-1", "project-2", 1), trusted, http.StatusForbidden},
		{"wrong account", workloadTestPath, strings.Replace(valid, "account-1", "account-2", 1), trusted, http.StatusForbidden},
		{"foreign second target", workloadTestPath, replaceLast(valid, "cluster-east", "cluster-other"), trusted, http.StatusForbidden},
		{"unsupported second kind", workloadTestPath, replaceLast(valid, `"kind":"instances"`, `"kind":"route"`), trusted, http.StatusBadRequest},
		{"duplicate item ID", workloadTestPath, strings.Replace(valid, "item-2", "item-1", 1), trusted, http.StatusBadRequest},
		{"duplicate UID", workloadTestPath, replaceLast(valid, `["pod-2","pod-1"]`, `["pod-2","pod-2"]`), trusted, http.StatusBadRequest},
		{"null second selector", workloadTestPath, replaceLast(valid, `{"componentId":"web","instanceIds":["pod-2","pod-1"],"observedAt":"2026-01-02T03:04:05.000000123Z"}`, `null`), trusted, http.StatusBadRequest},
		{"missing exact point", workloadTestPath, replaceLast(valid, `,"observedAt":"2026-01-02T03:04:05.000000123Z"`, ``), trusted, http.StatusBadRequest},
		{"noncanonical point", workloadTestPath, replaceLast(valid, `.000000123Z`, `.000000123+00:00`), trusted, http.StatusBadRequest},
		{"unknown selector field", workloadTestPath, replaceLast(valid, `"componentId":"web"`, `"componentId":"web","extra":1`), trusted, http.StatusBadRequest},
		{"duplicate scope key", workloadTestPath, strings.Replace(valid, `"projectId":"project-1"`, `"projectId":"project-2","projectId":"project-1"`, 1), trusted, http.StatusBadRequest},
		{"case variant envelope", workloadTestPath, strings.Replace(valid, `"requestId"`, `"RequestId"`, 1), trusted, http.StatusBadRequest},
		{"numeric generation", workloadTestPath, strings.Replace(valid, `"assignmentGeneration":"3"`, `"assignmentGeneration":3`, 1), trusted, http.StatusBadRequest},
		{"noncanonical decimal", workloadTestPath, strings.Replace(valid, `"assignmentGeneration":"3"`, `"assignmentGeneration":"03"`, 1), trusted, http.StatusBadRequest},
		{"zero revision", workloadTestPath, strings.Replace(valid, `"specRevision":"4"`, `"specRevision":"0"`, 1), trusted, http.StatusBadRequest},
		{"unknown version", workloadTestPath, strings.Replace(valid, `"version":1`, `"version":2`, 1), trusted, http.StatusBadRequest},
		{"invalid UTF-8", workloadTestPath, strings.Replace(valid, "pod-2", "pod-\xff", 1), trusted, http.StatusBadRequest},
		{"extra JSON", workloadTestPath, valid + "{}", trusted, http.StatusBadRequest},
		{"query string", workloadTestPath + "?override=true", valid, trusted, http.StatusNotFound},
		{"body exceeds limit", workloadTestPath, valid + strings.Repeat(" ", maxOwnerBodyBytes), trusted, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = tc.peer
			response := httptest.NewRecorder()
			owner.ServeHTTP(response, req)
			if response.Code != tc.status || strings.Contains(response.Body.String(), "fixture-installation") {
				t.Fatalf("status = %d, expected %d: %q", response.Code, tc.status, response.Body.String())
			}
		})
	}
}

func replaceLast(body, old, next string) string {
	index := strings.LastIndex(body, old)
	return body[:index] + next + body[index+len(old):]
}

func TestWorkloadOwnerUnavailableWithoutCoveringImmutableSnapshot(t *testing.T) {
	point := time.Now().Add(-time.Minute).UTC()
	packet := workloadTestRequest(point)
	for _, id := range []string{"missing", "backend-error", "future", "wrong-scope", "wrong-uid-set", "bad-data"} {
		item := packet.Items[0]
		item.ItemID = id
		selector := item.Selector.(instanceSelector)
		selector.ComponentID = id
		item.Selector = selector
		packet.Items = append(packet.Items, item)
	}
	owner, err := NewWorkloadOwner(workloadTestConfig(), workloadReaderFunc(func(_ context.Context, query WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
		snapshot := workloadTestSnapshot(t, query)
		switch query.ComponentID {
		case "missing":
			return WorkloadSnapshot{}, false, nil
		case "backend-error":
			return WorkloadSnapshot{}, false, errors.New("backend conflict or unavailable history")
		case "future":
			snapshot.ValidFrom = point.Add(time.Nanosecond)
			snapshot.ValidThrough = snapshot.ValidFrom
		case "wrong-scope":
			snapshot.Scope.SpecRevision++
		case "wrong-uid-set":
			snapshot.InstanceIDs = []string{"pod-1", "pod-3"}
		case "bad-data":
			snapshot.Data = bytes.Replace(snapshot.Data, []byte(`"podUid":"pod-2"`), []byte(`"podUid":"pod-3"`), 1)
		}
		return snapshot, true, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, packet)))
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.TLS = workloadTestVerifiedPeer(t, newTransportTestCA(t), workloadTestCaller)
	response := httptest.NewRecorder()
	owner.ServeHTTP(response, req)
	var reply wireResponse
	if err := decodeObject(response.Body.Bytes(), &reply); err != nil || response.Code != http.StatusOK || len(reply.Results) != len(packet.Items) {
		t.Fatalf("response = %d %q, err = %v", response.Code, response.Body.String(), err)
	}
	if reply.Results[0].Result != statusevidence.Confirmed || reply.Results[0].Value == nil {
		t.Fatalf("authoritative match = %+v", reply.Results[0])
	}
	for i, row := range reply.Results[1:] {
		if row.Result != statusevidence.Unavailable || row.Value != nil || row.ItemID != packet.Items[i+1].ItemID ||
			row.Kind != packet.Items[i+1].Kind || row.Target != packet.Items[i+1].Target {
			t.Fatalf("result %d = %+v", i+1, row)
		}
	}
	if bytes.Contains(response.Body.Bytes(), []byte(`"value":null`)) {
		t.Fatal("unavailable results must omit value")
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("cache policy = %q", got)
	}
}

func TestWorkloadOwnerRetiresOnlyPointsConfirmedOutsideRetention(t *testing.T) {
	point := time.Now().UTC().Add(-2 * MinWorkloadSnapshotRetention)
	packet := workloadTestRequest(point)
	peer := workloadTestVerifiedPeer(t, newTransportTestCA(t), workloadTestCaller)
	for _, tc := range []struct {
		name string
		row  WorkloadSnapshotResult
		err  error
		want string
	}{
		{"cutoff confirmed", WorkloadSnapshotResult{Expired: true}, nil, statusevidence.MissingOrMismatch},
		{"absent but retention unknown", WorkloadSnapshotResult{}, nil, statusevidence.Unavailable},
		{"failed WAL confirmation", WorkloadSnapshotResult{Expired: true}, errors.New("WAL unavailable"), statusevidence.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, err := NewWorkloadOwner(workloadTestConfig(), workloadBatchReaderFunc(func(_ context.Context, queries []WorkloadSnapshotQuery, _ int) ([]WorkloadSnapshotResult, error) {
				if len(queries) != 1 || !queries[0].ObservedAt.Equal(point) {
					t.Fatalf("wrong point: %v", queries)
				}
				return []WorkloadSnapshotResult{tc.row}, tc.err
			}))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, packet)))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = peer
			response := httptest.NewRecorder()
			owner.ServeHTTP(response, req)
			var reply wireResponse
			if err := decodeObject(response.Body.Bytes(), &reply); err != nil || response.Code != http.StatusOK ||
				len(reply.Results) != 1 || reply.Results[0].Result != tc.want || reply.Results[0].Value != nil {
				t.Fatalf("retention result = %d %q, err = %v", response.Code, response.Body.String(), err)
			}
		})
	}
}

func TestWorkloadOwnerDoesNotExposePartialResponse(t *testing.T) {
	point := time.Now().Add(-time.Minute).UTC()
	peer := workloadTestVerifiedPeer(t, newTransportTestCA(t), workloadTestCaller)
	t.Run("cancellation after reading", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		packet := workloadTestRequest(point)
		second := packet.Items[0]
		second.ItemID = "item-2"
		packet.Items = append(packet.Items, second)
		calls := 0
		owner, err := NewWorkloadOwner(workloadTestConfig(), workloadReaderFunc(func(_ context.Context, query WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
			calls++
			cancel()
			return workloadTestSnapshot(t, query), true, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, packet)))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = peer
		response := httptest.NewRecorder()
		owner.ServeHTTP(response, req)
		if response.Code != http.StatusServiceUnavailable || calls != 1 || strings.Contains(response.Body.String(), "stored-snapshot") {
			t.Fatalf("response = %d %q, calls = %d", response.Code, response.Body.String(), calls)
		}
	})
	t.Run("response size limit", func(t *testing.T) {
		packet := workloadTestRequest(point)
		item := packet.Items[0]
		selector := item.Selector.(instanceSelector)
		selector.InstanceIDs = make([]string, maxPayloadInstances)
		for i := range selector.InstanceIDs {
			selector.InstanceIDs[i] = fmt.Sprintf("pod-%02d", i)
		}
		item.Selector = selector
		packet.Items = make([]wireItem, 12)
		for i := range packet.Items {
			item.ItemID = fmt.Sprintf("item-%02d", i)
			packet.Items[i] = item
		}
		config := workloadTestConfig()
		config.Timeout = 3 * time.Second
		long := []byte(`"` + strings.Repeat(`\u003c`, 512) + `"`)
		calls := 0
		owner, err := NewWorkloadOwner(config, workloadReaderFunc(func(_ context.Context, query WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
			calls++
			snapshot := workloadTestSnapshot(t, query)
			for _, fieldValue := range []string{"pod-v3", "containerd://container-1", "runtime-v5"} {
				snapshot.Data = bytes.ReplaceAll(snapshot.Data, []byte(`"`+fieldValue+`"`), long)
			}
			return snapshot, true, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, packet)))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = peer
		response := httptest.NewRecorder()
		owner.ServeHTTP(response, req)
		if response.Code != http.StatusRequestEntityTooLarge || calls <= 1 || calls >= len(packet.Items) || strings.Contains(response.Body.String(), "stored-snapshot") {
			t.Fatalf("response = %d %q, calls = %d", response.Code, response.Body.String(), calls)
		}
	})
}

func TestWorkloadOwnerRejectsUnverifiedTransportEvenWithClientSAN(t *testing.T) {
	ca := newTransportTestCA(t)
	owner, err := NewWorkloadOwner(workloadTestConfig(), workloadReaderFunc(func(context.Context, WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
		t.Error("unverified TLS connection reached the snapshot reader")
		return WorkloadSnapshot{}, false, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", workloadTestOwner)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAnyClientCert,
	}, owner.ServeHTTP)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.pool, Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageClientAuth, "", workloadTestCaller)},
	}}}
	t.Cleanup(client.CloseIdleConnections)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint+workloadTestPath,
		bytes.NewReader(workloadTestBody(t, workloadTestRequest(time.Now().Add(-time.Minute).UTC()))))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("response = %d %q", response.StatusCode, body)
	}
}
