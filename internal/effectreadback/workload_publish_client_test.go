// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	workloadPublisherPeer = "spiffe://fixture.iori/owners/workload-publisher"
	workloadObserverPeer  = "spiffe://fixture.iori/workloads/native-observer"
)

func TestWorkloadPublishClientRetriesSamePublicationOnlyOnCallerRequest(t *testing.T) {
	snapshot, _ := workloadPublishFixture(t)
	zone := time.FixedZone("observer", 3600)
	snapshot.MeasuredAt = snapshot.MeasuredAt.In(zone)
	snapshot.ValidFrom = snapshot.ValidFrom.In(zone)
	snapshot.ValidThrough = snapshot.ValidThrough.In(zone)
	canonical, err := CanonicalWorkloadSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan WorkloadSnapshot, 2)
	publisher, err := NewWorkloadSnapshotPublisher(WorkloadOwnerConfig{
		InstallationID: snapshot.InstallationID, CallerURI: workloadObserverPeer, Timeout: time.Second,
		Scopes: []WorkloadOwnerScope{{AccountID: snapshot.Scope.Address.AccountID, ProjectID: snapshot.Scope.Address.ProjectID, TargetIDs: []string{snapshot.TargetID}}},
	}, writeWorkloadSnapshotFunc(func(_ context.Context, incoming WorkloadSnapshot) error {
		select {
		case accepted <- incoming:
			return nil
		default:
			return errors.New("unexpected additional write")
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	var requests atomic.Int32
	var firstBody atomic.Pointer[[]byte]
	endpoint := startTransportTestOwner(t, publishClientTestTLS(t, ca, workloadPublisherPeer), func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != workloadSnapshotPublishPath || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("unexpected publication request")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read publication request: %v", err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if requests.Add(1) == 1 {
			firstBody.Store(&body)
			response := httptest.NewRecorder()
			publisher.ServeHTTP(response, r)
			if response.Code != http.StatusNoContent {
				t.Errorf("publisher returned %d before disconnection", response.Code)
			}
			writeRawPublishResponse(t, w, "")
			return
		}
		if first := firstBody.Load(); first == nil || !bytes.Equal(body, *first) {
			t.Error("caller retry changed the publication envelope")
		}
		publisher.ServeHTTP(w, r)
	})
	client, err := NewWorkloadPublishClient(publishClientTestConfig(t, ca, endpoint, snapshot.InstallationID))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PublishWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, ErrWorkloadSnapshotUnconfirmed) || requests.Load() != 1 {
		t.Fatalf("publication after disconnection returned %v and made %d requests", err, requests.Load())
	}
	if err := client.PublishWorkloadSnapshot(t.Context(), snapshot); err != nil || requests.Load() != 2 {
		t.Fatalf("explicit retry returned %v and made %d requests", err, requests.Load())
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-accepted:
			if !reflect.DeepEqual(got, canonical) {
				t.Fatalf("stored publication %d differs from the canonical snapshot", i+1)
			}
		default:
			t.Fatalf("publication %d did not reach the writer", i+1)
		}
	}
	wrong := publishClientTestConfig(t, ca, endpoint, snapshot.InstallationID)
	wrong.ClientCertificate = ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://fixture.iori/services/readback")
	reader, err := NewWorkloadPublishClient(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.PublishWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, ErrWorkloadSnapshotUnconfirmed) || requests.Load() != 3 {
		t.Fatalf("reader credential returned %v and made %d requests", err, requests.Load())
	}
	select {
	case <-accepted:
		t.Fatal("reader credential reached the writer")
	default:
	}
}

func TestWorkloadPublishClientAuthenticatesPublisherBeforeSending(t *testing.T) {
	snapshot, _ := workloadPublishFixture(t)
	ca := newTransportTestCA(t)
	foreignCA := newTransportTestCA(t)
	for _, test := range []struct {
		name       string
		issuer     transportTestCA
		ip         string
		identities []string
		mutual     bool
	}{
		{name: "different identity", issuer: ca, ip: "127.0.0.1", identities: []string{workloadPublisherPeer + "-other"}, mutual: true},
		{name: "multiple identities", issuer: ca, ip: "127.0.0.1", identities: []string{workloadPublisherPeer, workloadObserverPeer}, mutual: true},
		{name: "noncanonical identity", issuer: ca, ip: "127.0.0.1", identities: []string{workloadPublisherPeer + "#"}, mutual: true},
		{name: "wrong hostname", issuer: ca, ip: "127.0.0.2", identities: []string{workloadPublisherPeer}, mutual: true},
		{name: "untrusted root", issuer: foreignCA, ip: "127.0.0.1", identities: []string{workloadPublisherPeer}, mutual: true},
		{name: "one-way TLS", issuer: ca, ip: "127.0.0.1", identities: []string{workloadPublisherPeer}},
	} {
		t.Run(test.name, func(t *testing.T) {
			serverTLS := &tls.Config{Certificates: []tls.Certificate{test.issuer.issue(t, x509.ExtKeyUsageServerAuth, test.ip, test.identities...)}}
			if test.mutual {
				serverTLS.ClientCAs, serverTLS.ClientAuth = ca.pool, tls.RequireAndVerifyClientCert
			}
			var requests atomic.Int32
			endpoint := startTransportTestOwner(t, serverTLS, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
			client, err := NewWorkloadPublishClient(publishClientTestConfig(t, ca, endpoint, snapshot.InstallationID))
			if err != nil {
				t.Fatal(err)
			}
			if err := client.PublishWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, ErrWorkloadSnapshotUnconfirmed) || requests.Load() != 0 {
				t.Fatalf("untrusted publisher received %d requests with error %v", requests.Load(), err)
			}
		})
	}
}

func TestWorkloadPublishClientRequiresUnframedNoContent(t *testing.T) {
	snapshot, _ := workloadPublishFixture(t)
	ca := newTransportTestCA(t)
	serverTLS := publishClientTestTLS(t, ca, workloadPublisherPeer)
	for _, test := range []struct {
		name     string
		response string
	}{
		{name: "unexpected OK", response: "200 OK\r\nContent-Length: 2\r\n\r\n{}"},
		{name: "redirect", response: "307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n"},
		{name: "service unavailable", response: "503 Service Unavailable\r\nContent-Length: 18\r\n\r\nprivate diagnostic"},
		{name: "content length", response: "204 No Content\r\nContent-Length: 2\r\n\r\n{}"},
		{name: "zero content length", response: "204 No Content\r\nContent-Length: 0\r\n\r\n"},
		{name: "transfer encoding", response: "204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{name: "content encoding", response: "204 No Content\r\nContent-Encoding: gzip\r\n\r\n"},
		{name: "oversized headers", response: "204 No Content\r\nX-Fill: " + strings.Repeat("x", 32<<10) + "\r\n\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			endpoint := startTransportTestOwner(t, serverTLS.Clone(), func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != workloadSnapshotPublishPath {
					t.Errorf("publication was redirected to %s", r.URL.Path)
				}
				writeRawPublishResponse(t, w, "HTTP/1.1 "+test.response)
			})
			client, err := NewWorkloadPublishClient(publishClientTestConfig(t, ca, endpoint, snapshot.InstallationID))
			if err != nil {
				t.Fatal(err)
			}
			if err := client.PublishWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, ErrWorkloadSnapshotUnconfirmed) || requests.Load() != 1 {
				t.Fatalf("noncanonical response returned %v and made %d requests", err, requests.Load())
			}
		})
	}
}

func TestWorkloadPublishClientRejectsInvalidInputBeforeSending(t *testing.T) {
	snapshot, _ := workloadPublishFixture(t)
	ca := newTransportTestCA(t)
	var requests atomic.Int32
	endpoint := startTransportTestOwner(t, publishClientTestTLS(t, ca, workloadPublisherPeer), func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	config := publishClientTestConfig(t, ca, endpoint, snapshot.InstallationID)
	client, err := NewWorkloadPublishClient(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*WorkloadSnapshot)
	}{
		{name: "missing stable ID", mutate: func(next *WorkloadSnapshot) { next.SnapshotID = "" }},
		{name: "foreign installation", mutate: func(next *WorkloadSnapshot) { next.InstallationID = "other" }},
		{name: "invalid interval", mutate: func(next *WorkloadSnapshot) { next.ValidThrough = next.MeasuredAt.Add(time.Nanosecond) }},
		{name: "oversized data", mutate: func(next *WorkloadSnapshot) { next.Data = make([]byte, maxOwnerBodyBytes+1) }},
		{name: "unexpected data field", mutate: func(next *WorkloadSnapshot) {
			next.Data = bytes.Replace(next.Data, []byte(`"resourceVersion":"410"`), []byte(`"unexpected":true,"resourceVersion":"410"`), 1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := snapshot
			test.mutate(&invalid)
			if err := client.PublishWorkloadSnapshot(t.Context(), invalid); !errors.Is(err, ErrInvalidWorkloadSnapshot) || requests.Load() != 0 {
				t.Fatalf("invalid input returned %v and made %d requests", err, requests.Load())
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(*WorkloadPublishClientConfig)
	}{
		{name: "empty installation", mutate: func(c *WorkloadPublishClientConfig) { c.InstallationID = "" }},
		{name: "non-origin URL", mutate: func(c *WorkloadPublishClientConfig) { c.Origin += "/other" }},
		{name: "missing client certificate", mutate: func(c *WorkloadPublishClientConfig) { c.ClientCertificate = tls.Certificate{} }},
		{name: "missing roots", mutate: func(c *WorkloadPublishClientConfig) { c.RootCAs = nil }},
		{name: "noncanonical SPIFFE pin", mutate: func(c *WorkloadPublishClientConfig) { c.PeerURI += "#" }},
		{name: "missing timeout", mutate: func(c *WorkloadPublishClientConfig) { c.Timeout = 0 }},
		{name: "excessive timeout", mutate: func(c *WorkloadPublishClientConfig) { c.Timeout = 3*time.Second + time.Nanosecond }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := config
			test.mutate(&invalid)
			if client, err := NewWorkloadPublishClient(invalid); err == nil || client != nil || requests.Load() != 0 {
				t.Fatalf("invalid configuration returned %v and made %d requests", err, requests.Load())
			}
		})
	}
}

func publishClientTestConfig(t *testing.T, ca transportTestCA, origin, installation string) WorkloadPublishClientConfig {
	t.Helper()
	return WorkloadPublishClientConfig{
		InstallationID: installation, Origin: origin, PeerURI: workloadPublisherPeer,
		RootCAs: ca.pool, ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", workloadObserverPeer), Timeout: time.Second,
	}
}

func publishClientTestTLS(t *testing.T, ca transportTestCA, peer string) *tls.Config {
	t.Helper()
	return &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", peer)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}
}

func writeRawPublishResponse(t *testing.T, w http.ResponseWriter, response string) {
	t.Helper()
	conn, buffered, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("hijack publication response: %v", err)
		return
	}
	defer conn.Close()
	// A client that enforces the header cap can close before the write completes.
	_, _ = buffered.WriteString(response)
	_ = buffered.Flush()
}
