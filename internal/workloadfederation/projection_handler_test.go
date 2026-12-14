// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const workloadProjectionReaderPeer = "spiffe://test/projection/reader"

func TestWorkloadProjectionHandlerConfirmsExactFreshEvidenceOverMTLS(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query WorkloadProjectionQuery
	}{
		{name: "Deployment", query: projectionClientQuery()},
		{name: "Job", query: projectionHandlerJobQuery(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := tc.query
			cfg := projectionHandlerTestConfig(query)
			want := vaultgrant.AppliedProjection{Revision: "21", Digest: provenanceDigest("8")}
			var reads atomic.Int32
			var observed atomic.Int64
			handler, err := NewWorkloadProjectionHandler(cfg, workloadProjectionSourceFunc(func(_ context.Context, got WorkloadProjectionQuery) (*WorkloadProjection, error) {
				if got != query {
					t.Error("source received a different installed projection query")
					return nil, ErrApprovalUnavailable
				}
				count := reads.Add(1)
				observed.Store(time.Now().UnixNano())
				if count == 3 {
					return nil, nil
				}
				return &WorkloadProjection{Query: got, Expected: want, Applied: want}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			// The installed peer set belongs to the listener after construction.
			cfg.Callers[0] = "spiffe://test/projection/foreign"
			owner := projectionTestOwner(t, handler.ServeHTTP)
			client, err := NewWorkloadProjectionClient(WorkloadProjectionClientConfig{
				InstallationID: cfg.InstallationID, ClusterID: cfg.ClusterID, Vault: cfg.Vault, JobTargetID: cfg.JobTargetID, Owner: owner,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadWorkloadProjection(t.Context(), query)
			if err != nil || got == nil || *got != (WorkloadProjection{Query: query, Expected: want, Applied: want}) {
				t.Fatalf("projection = %+v, error = %v", got, err)
			}

			rawClient := rawProjectionHandlerClient(t, owner)
			for _, tc := range []struct{ requestID, result string }{{brokerUID("1"), "confirmed"}, {brokerUID("2"), "missing"}} {
				request := projectionHandlerRequest(query, tc.requestID)
				status, raw := sendProjectionHandlerRequest(t, rawClient, owner, projectionHandlerJSON(t, request), nil)
				var reply workloadProjectionResponse
				if status != http.StatusOK || !jwsv1.DecodeCanonical(raw, &reply) || reply.workloadProjectionRequest != request ||
					reply.Result != tc.result || reply.MeasuredAt.UnixNano() < observed.Load() || reply.ReadAt.Before(reply.MeasuredAt) {
					t.Fatalf("status = %d, unexpected projection response = %+v", status, reply)
				}
				if tc.result == "missing" && (reply.Expected != nil || reply.Applied != nil) {
					t.Fatal("missing projection included applied data")
				}
			}
			if reads.Load() != 3 {
				t.Fatalf("source was called %d times", reads.Load())
			}
		})
	}
}

func TestWorkloadProjectionHandlerRejectsUninstalledOrMalformedQueries(t *testing.T) {
	deployment := projectionClientQuery()
	job := projectionHandlerJobQuery(t)
	for _, tc := range []struct {
		name   string
		query  WorkloadProjectionQuery
		change func(*workloadProjectionHandlerRequest)
		status int
	}{
		{name: "wrong path", change: func(q *workloadProjectionHandlerRequest) { q.path = "/wrong" }, status: http.StatusNotFound},
		{name: "query parameter", change: func(q *workloadProjectionHandlerRequest) { q.path += "?x=1" }, status: http.StatusNotFound},
		{name: "encoded path", change: func(q *workloadProjectionHandlerRequest) { q.path = "/v1/%72ead-back-protected-workload-projection" }, status: http.StatusNotFound},
		{name: "wrong method", change: func(q *workloadProjectionHandlerRequest) { q.method = http.MethodGet }, status: http.StatusMethodNotAllowed},
		{name: "wrong media", change: func(q *workloadProjectionHandlerRequest) { q.headers.Set("Content-Type", "text/plain") }, status: http.StatusUnsupportedMediaType},
		{name: "body encoding", change: func(q *workloadProjectionHandlerRequest) { q.headers.Set("Content-Encoding", "gzip") }, status: http.StatusUnsupportedMediaType},
		{name: "credentials on proof channel", change: func(q *workloadProjectionHandlerRequest) { q.headers.Set("Authorization", "Bearer test") }, status: http.StatusForbidden},
		{name: "Vault credential on proof channel", change: func(q *workloadProjectionHandlerRequest) { q.headers.Set("X-Vault-Token", "test") }, status: http.StatusForbidden},
		{name: "invalid challenge", change: func(q *workloadProjectionHandlerRequest) { q.request.RequestID = "not-a-challenge" }, status: http.StatusBadRequest},
		{name: "wrong version", change: func(q *workloadProjectionHandlerRequest) { q.request.Version = 2 }, status: http.StatusBadRequest},
		{name: "noncanonical body", change: func(q *workloadProjectionHandlerRequest) {
			q.recode = func(raw []byte) []byte { return append(raw, ' ') }
		}, status: http.StatusBadRequest},
		{name: "unknown member", change: func(q *workloadProjectionHandlerRequest) {
			q.recode = func(raw []byte) []byte { return append([]byte(`{"extra":null,`), raw[1:]...) }
		}, status: http.StatusBadRequest},
		{name: "oversized body", change: func(q *workloadProjectionHandlerRequest) {
			q.recode = func([]byte) []byte { return bytes.Repeat([]byte{' '}, workloadProjectionLimit+1) }
		}, status: http.StatusRequestEntityTooLarge},
		{name: "foreign installation", change: func(q *workloadProjectionHandlerRequest) { q.request.Query.Scope.InstallationID = "foreign" }, status: http.StatusForbidden},
		{name: "foreign cluster", change: func(q *workloadProjectionHandlerRequest) { q.request.Query.Scope.ClusterID = "foreign" }, status: http.StatusForbidden},
		{name: "foreign Vault", change: func(q *workloadProjectionHandlerRequest) { q.request.Query.Vault.Origin = "https://foreign-vault.test" }, status: http.StatusForbidden},
		{name: "foreign Vault namespace", change: func(q *workloadProjectionHandlerRequest) { q.request.Query.Scope.VaultNamespace = "foreign" }, status: http.StatusForbidden},
		{name: "Job at Deployment endpoint", change: func(q *workloadProjectionHandlerRequest) { q.request.Query = wireWorkloadProjectionQuery(job) }, status: http.StatusForbidden},
		{name: "Deployment at Job endpoint", query: job, change: func(q *workloadProjectionHandlerRequest) { q.request.Query = wireWorkloadProjectionQuery(deployment) }, status: http.StatusForbidden},
		{name: "changed Job UID", query: job, change: func(q *workloadProjectionHandlerRequest) { q.request.Query.Job.UID = brokerUID("9") }, status: http.StatusForbidden},
		{name: "different valid Job target", query: job, change: func(q *workloadProjectionHandlerRequest) {
			foreign := job
			foreign.FenceTargetID, foreign.Job.TargetID = "foreign-jobs", "foreign-jobs"
			foreign.FenceInventoryDigest, _ = WorkloadJobFenceDigest(foreign)
			q.request.Query = wireWorkloadProjectionQuery(foreign)
		}, status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := tc.query
			if query == (WorkloadProjectionQuery{}) {
				query = deployment
			}
			handler, err := NewWorkloadProjectionHandler(projectionHandlerTestConfig(query), workloadProjectionSourceFunc(func(context.Context, WorkloadProjectionQuery) (*WorkloadProjection, error) {
				t.Error("invalid request reached the projection source")
				return nil, ErrApprovalUnavailable
			}))
			if err != nil {
				t.Fatal(err)
			}
			owner := projectionTestOwner(t, handler.ServeHTTP)
			client := rawProjectionHandlerClient(t, owner)
			input := workloadProjectionHandlerRequest{path: WorkloadProjectionPath, method: http.MethodPost,
				request: projectionHandlerRequest(query, brokerUID("1")), headers: http.Header{"Content-Type": {"application/json"}}}
			tc.change(&input)
			body := projectionHandlerJSON(t, input.request)
			if input.recode != nil {
				body = input.recode(body)
			}
			status, raw := sendProjectionHandlerRequest(t, client, owner, body, &input)
			if status != tc.status || len(raw) != 0 {
				t.Fatalf("invalid query returned status %d with %d bytes, wanted %d and no evidence", status, len(raw), tc.status)
			}
		})
	}
}

func TestWorkloadProjectionHandlerRejectsUnpinnedCaller(t *testing.T) {
	query := projectionClientQuery()
	cfg := projectionHandlerTestConfig(query)
	cfg.Callers = []string{"spiffe://test/projection/other-reader"}
	handler, err := NewWorkloadProjectionHandler(cfg, workloadProjectionSourceFunc(func(context.Context, WorkloadProjectionQuery) (*WorkloadProjection, error) {
		t.Error("unpinned credential reached the projection source")
		return nil, ErrApprovalUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	body := projectionHandlerJSON(t, projectionHandlerRequest(query, brokerUID("1")))
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, WorkloadProjectionPath, bytes.NewReader(body)))
	if unauthenticated.Code != http.StatusForbidden || unauthenticated.Body.Len() != 0 {
		t.Fatal("plaintext request received projection evidence")
	}
	owner := projectionTestOwner(t, handler.ServeHTTP)
	status, raw := sendProjectionHandlerRequest(t, rawProjectionHandlerClient(t, owner), owner, body, nil)
	if status != http.StatusForbidden || len(raw) != 0 {
		t.Fatalf("authenticated but unpinned caller returned status %d with %d bytes", status, len(raw))
	}
}

func TestWorkloadProjectionHandlerClosesOnUncertainSourceEvidence(t *testing.T) {
	query := projectionClientQuery()
	for _, tc := range []struct {
		name     string
		deadline bool
		change   func(*WorkloadProjection) error
	}{
		{name: "source failure", change: func(*WorkloadProjection) error { return errors.New("unavailable downstream detail") }},
		{name: "wrong query", change: func(p *WorkloadProjection) error { p.Query.FenceTargetID = "different"; return nil }},
		{name: "different revision", change: func(p *WorkloadProjection) error { p.Expected.Revision = "22"; return nil }},
		{name: "different digest", change: func(p *WorkloadProjection) error { p.Expected.Digest = provenanceDigest("9"); return nil }},
		{name: "equal invalid evidence", change: func(p *WorkloadProjection) error { p.Expected.Revision, p.Applied.Revision = "0", "0"; return nil }},
		{name: "source reports after deadline", deadline: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := projectionHandlerTestConfig(query)
			if tc.deadline {
				cfg.Timeout = 200 * time.Millisecond
			}
			var reads atomic.Int32
			handler, err := NewWorkloadProjectionHandler(cfg, workloadProjectionSourceFunc(func(ctx context.Context, got WorkloadProjectionQuery) (*WorkloadProjection, error) {
				reads.Add(1)
				want := vaultgrant.AppliedProjection{Revision: "21", Digest: provenanceDigest("8")}
				projection := &WorkloadProjection{Query: got, Expected: want, Applied: want}
				if tc.deadline {
					<-ctx.Done()
					return projection, nil
				}
				return projection, tc.change(projection)
			}))
			if err != nil {
				t.Fatal(err)
			}
			owner := projectionTestOwner(t, handler.ServeHTTP)
			status, raw := sendProjectionHandlerRequest(t, rawProjectionHandlerClient(t, owner), owner,
				projectionHandlerJSON(t, projectionHandlerRequest(query, brokerUID("1"))), nil)
			if reads.Load() != 1 || status != http.StatusServiceUnavailable || len(raw) != 0 {
				t.Fatalf("uncertain source result produced %d reads, HTTP %d, %d bytes", reads.Load(), status, len(raw))
			}
		})
	}
}

type workloadProjectionSourceFunc func(context.Context, WorkloadProjectionQuery) (*WorkloadProjection, error)

func (f workloadProjectionSourceFunc) ReadWorkloadProjection(ctx context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
	return f(ctx, query)
}

type workloadProjectionHandlerRequest struct {
	path, method string
	request      workloadProjectionRequest
	headers      http.Header
	recode       func([]byte) []byte
}

func projectionHandlerRequest(query WorkloadProjectionQuery, challenge string) workloadProjectionRequest {
	return workloadProjectionRequest{Version: workloadProjectionVersion, RequestID: challenge, Query: wireWorkloadProjectionQuery(query)}
}

func projectionHandlerTestConfig(query WorkloadProjectionQuery) WorkloadProjectionHandlerConfig {
	return WorkloadProjectionHandlerConfig{InstallationID: query.Scope.InstallationID, ClusterID: query.Scope.ClusterID,
		JobTargetID: query.Job.TargetID, Vault: query.Vault, Callers: []string{workloadProjectionReaderPeer}}
}

func projectionHandlerJobQuery(t *testing.T) WorkloadProjectionQuery {
	t.Helper()
	query := projectionClientQuery()
	scope := query.Scope
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: "run-a",
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	query.Job = workloadgrant.JobProvenance{OwnerID: "owner-a", TargetID: query.FenceTargetID, ControllerID: "controller-a",
		RunKey: key.RunKey, DefinitionDigest: provenanceDigest("b"), ChangeDigest: provenanceDigest("c"), Name: jobledger.JobName(key), UID: brokerUID("8")}
	digest, ok := WorkloadJobFenceDigest(query)
	if !ok {
		t.Fatal("invalid Job fixture")
	}
	query.FenceInventoryDigest = digest
	return query
}

func projectionHandlerJSON(t *testing.T, request workloadProjectionRequest) []byte {
	t.Helper()
	encoded, err := canonicalProjectionJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func rawProjectionHandlerClient(t *testing.T, owner ownerhttp.Config) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: owner.RootCAs, Certificates: []tls.Certificate{owner.ClientCertificate}, MinVersion: tls.VersionTLS13,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], owner.PeerURI) {
				return ErrApprovalUnavailable
			}
			return nil
		},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: workloadProjectionBudget}
}

func sendProjectionHandlerRequest(t *testing.T, client *http.Client, owner ownerhttp.Config, body []byte, input *workloadProjectionHandlerRequest) (int, []byte) {
	t.Helper()
	if input == nil {
		input = &workloadProjectionHandlerRequest{path: WorkloadProjectionPath, method: http.MethodPost, headers: http.Header{"Content-Type": {"application/json"}}}
	}
	req, err := http.NewRequestWithContext(t.Context(), input.method, owner.Origin+input.path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = input.headers.Clone()
	reply, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(reply.Body, workloadProjectionLimit+1))
	if err != nil {
		t.Fatal(err)
	}
	return reply.StatusCode, raw
}
