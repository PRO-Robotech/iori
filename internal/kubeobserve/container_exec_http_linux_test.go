// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const containerExecTestReader = "spiffe://test/exec-reader"

func TestContainerExecReadbackBindsPeerAndAttempt(t *testing.T) {
	fact := newContainerExecFact()
	var calls atomic.Int32
	history := containerExecHistoryFunc(func(context.Context, ManifestBirthKey) (ContainerExec, error) {
		calls.Add(1)
		return fact, nil
	})
	handler, err := NewContainerExecHandler(fact.Key.Scope, containerExecTestReader, time.Second, history)
	if err != nil {
		t.Fatal(err)
	}
	config, wrongReader := containerExecTestServer(t, handler)
	if got, err := readContainerExecTest(t, config, fact.Key); err != nil || got != fact || calls.Load() != 1 {
		t.Fatalf("exec read-back = %+v, %v, reads = %d", got, err, calls.Load())
	}
	wrong := config
	wrong.ClientCertificate = wrongReader
	if _, err := readContainerExecTest(t, wrong, fact.Key); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 1 {
		t.Fatalf("wrong reader reached history, reads = %d, error = %v", calls.Load(), err)
	}
	wrong = config
	wrong.PeerURI = "spiffe://test/other-authority"
	if _, err := readContainerExecTest(t, wrong, fact.Key); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 1 {
		t.Fatalf("wrong authority reached history, reads = %d, error = %v", calls.Load(), err)
	}
	stale := fact.Key
	stale.Scope.RuntimeEpoch = "retired"
	if _, err := readContainerExecTest(t, config, stale); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 1 {
		t.Fatalf("wrong runtime epoch reached history, reads = %d, error = %v", calls.Load(), err)
	}
	restarted := fact.Key
	restarted.Attempt++
	if _, err := readContainerExecTest(t, config, restarted); !errors.Is(err, ErrRuntimeUnavailable) || calls.Load() != 2 {
		t.Fatalf("mismatched history reply, reads = %d, error = %v", calls.Load(), err)
	}
}

func TestContainerExecClientRejectsUnboundReplies(t *testing.T) {
	fact := newContainerExecFact()
	for _, test := range []struct {
		name   string
		change func(*containerExecResponse)
	}{
		{"old request", func(r *containerExecResponse) { r.RequestID = uuid.NewString() }},
		{"other attempt", func(r *containerExecResponse) { r.Exec.Key.Attempt++ }},
		{"stale read time", func(r *containerExecResponse) { r.ReadAt = r.ReadAt.Add(-time.Hour) }},
		{"wrong boot", func(r *containerExecResponse) { r.Exec.BootID = uuid.NewString() }},
		{"noncanonical boot", func(r *containerExecResponse) { r.Exec.BootID = strings.ToUpper(r.Exec.BootID) }},
		{"host init pid", func(r *containerExecResponse) { r.Exec.HostPID = 1 }},
		{"prefixed launcher hash", func(r *containerExecResponse) { r.Exec.LauncherSHA256 = "sha256:" + r.Exec.LauncherSHA256 }},
		{"uppercase application hash", func(r *containerExecResponse) { r.Exec.ApplicationSHA256 = strings.ToUpper(r.Exec.ApplicationSHA256) }},
		{"zero start time", func(r *containerExecResponse) { r.Exec.ProcessStartBootNS = 0 }},
		{"start after launcher", func(r *containerExecResponse) { r.Exec.ProcessStartBootNS = r.Exec.LauncherExecBootNS + 1 }},
		{"equal exec times", func(r *containerExecResponse) { r.Exec.ApplicationExecBootNS = r.Exec.LauncherExecBootNS }},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request manifestBirthRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || r.URL.Path != ContainerExecPath {
					t.Errorf("unexpected client request, path = %q, error = %v", r.URL.Path, err)
					return
				}
				reply := containerExecResponse{Version: 1, RequestID: request.RequestID, Exec: fact, ReadAt: time.Now().UTC()}
				test.change(&reply)
				raw, err := json.Marshal(reply)
				if err != nil {
					t.Error(err)
					return
				}
				canonical, err := jcs.Transform(raw)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(canonical)
			})
			config, _ := containerExecTestServer(t, handler)
			if got, err := readContainerExecTest(t, config, fact.Key); !errors.Is(err, ErrRuntimeUnavailable) || got != (ContainerExec{}) {
				t.Fatalf("unbound exec reply = %+v, %v", got, err)
			}
		})
	}
}

func newContainerExecFact() ContainerExec {
	key := newManifestFixture().birth.Key
	boot, _, _ := strings.Cut(key.Scope.RuntimeIncarnation, ".")
	// Consecutive int64 values above 2^53 must survive canonical JSON.
	const bootNS = 1<<53 + 1
	return ContainerExec{
		Key: key, HostPID: 42, BootID: boot,
		LauncherSHA256: strings.Repeat("a", 64), ApplicationSHA256: strings.Repeat("b", 64),
		ProcessStartBootNS: bootNS, LauncherExecBootNS: bootNS, ApplicationExecBootNS: bootNS + 1,
	}
}

type containerExecHistoryFunc func(context.Context, ManifestBirthKey) (ContainerExec, error)

func (f containerExecHistoryFunc) ReadContainerExec(ctx context.Context, key ManifestBirthKey) (ContainerExec, error) {
	return f(ctx, key)
}

func containerExecTestServer(t *testing.T, handler http.Handler) (ownerhttp.Config, tls.Certificate) {
	t.Helper()
	const authority = "spiffe://test/exec-history"
	clientCert := manifestTestTLS(t, containerExecTestReader, x509.ExtKeyUsageClientAuth)
	wrongCert := manifestTestTLS(t, "spiffe://test/other-reader", x509.ExtKeyUsageClientAuth)
	serverCert := manifestTestTLS(t, authority, x509.ExtKeyUsageServerAuth)
	callers := x509.NewCertPool()
	callers.AddCert(clientCert.Leaf)
	callers.AddCert(wrongCert.Leaf)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: callers}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	return ownerhttp.Config{Origin: server.URL, PeerURI: authority, ClientCertificate: clientCert, RootCAs: roots, Timeout: time.Second}, wrongCert
}

func readContainerExecTest(t *testing.T, config ownerhttp.Config, key ManifestBirthKey) (ContainerExec, error) {
	t.Helper()
	client, err := NewContainerExecClient(key.Scope, config)
	if err != nil {
		t.Fatal(err)
	}
	return client.ReadContainerExec(t.Context(), key)
}
