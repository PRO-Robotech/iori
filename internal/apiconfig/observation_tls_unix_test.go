//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestObservabilityRuntimeReloadsProjectedMTLS(t *testing.T) {
	before, peerBefore := observationTestIdentity(t, 10)
	after, peerAfter := observationTestIdentity(t, 20)
	var currentPeer atomic.Pointer[tls.Config]
	currentPeer.Store(peerBefore)
	var wantReader, reads atomic.Int64
	wantReader.Store(10)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 ||
			r.TLS.PeerCertificates[0].SerialNumber.Int64() != wantReader.Load() || r.TLS.DidResume {
			t.Error("query did not use the current verified client identity")
		}
		switch r.URL.RequestURI() {
		case "/api/v1/query_range":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"matrix","result":[]}}`)
		case "/select/logsql/query":
			w.Header().Set("Content-Type", "application/stream+json")
		default:
			t.Error("unexpected observability runtime endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	peer.Config.ErrorLog = log.New(io.Discard, "", 0)
	peer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return currentPeer.Load(), nil },
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)

	mount := protectedFixtureDir(t)
	for _, name := range []string{"client.crt", "client.key", "server-ca.crt"} {
		link(t, "..data/"+name, filepath.Join(mount, name))
	}
	material := MTLS{CertificateFile: filepath.Join(mount, "client.crt"),
		KeyFile: filepath.Join(mount, "client.key"), CAFile: filepath.Join(mount, "server-ca.crt")}
	project := observationProjectTLS(mount)
	project(t, before)
	metricsConfig := applicationMetricsConfig{QueryRangeURL: peer.URL + "/api/v1/query_range", TLS: material}
	logsConfig := ingressLogsConfig{QueryURL: peer.URL + "/select/logsql/query", TLS: material}
	metrics, err := metricsConfig.load()
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := logsConfig.load()
	if err != nil {
		t.Fatal(err)
	}
	workload, err := logsConfig.loadWorkload()
	if err != nil {
		t.Fatal(err)
	}
	scope := store.Address{
		AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
		ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
	}
	for _, tc := range []struct {
		name   string
		change func(*testing.T)
		ok     bool
	}{
		{"initial material", func(*testing.T) {}, true},
		{"new peer with old projected trust", func(*testing.T) {
			wantReader.Store(20)
			currentPeer.Store(peerAfter)
		}, false},
		{"mismatched cert and key", func(t *testing.T) {
			mismatch := after
			mismatch.key = before.key
			project(t, mismatch)
		}, false},
		{"rotated pair and trust", func(t *testing.T) { project(t, after) }, true},
		{"malformed CA after valid requests", func(t *testing.T) {
			badCA := after
			badCA.roots = []byte("invalid CA")
			project(t, badCA)
		}, false},
		{"different valid CA", func(t *testing.T) {
			wrongCA := after
			wrongCA.roots = before.roots
			project(t, wrongCA)
		}, false},
		{"client signed by old CA", func(t *testing.T) {
			wrongClient := before
			wrongClient.roots = after.roots
			project(t, wrongClient)
		}, false},
		{"recovery on the same runtime clients", func(t *testing.T) { project(t, after) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change(t)
			count := reads.Load()
			now := time.Now().Unix()
			q := ingresslogs.Query{Start: now - 60, End: now, Limit: 2}
			samples, metricsErr := metrics.Read(t.Context(), scope,
				appmetrics.Query{Metric: appmetrics.RequestRate, Start: now - 60, End: now, Step: 30})
			events, ingressErr := ingress.Read(t.Context(), scope, q)
			rows, workloadErr := workload.ReadWorkload(t.Context(), scope, ingresslogs.BuildLogs, "", q)
			if tc.ok {
				if samples == nil || events == nil || rows == nil || metricsErr != nil || ingressErr != nil || workloadErr != nil {
					t.Fatalf("new mTLS requests failed: metrics=%v ingress=%v workload=%v", metricsErr, ingressErr, workloadErr)
				}
				if reads.Load() != count+3 {
					t.Fatal("all runtime readers must reach the peer")
				}
			} else if !errors.Is(metricsErr, appmetrics.ErrUnavailable) || !errors.Is(ingressErr, ingresslogs.ErrUnavailable) ||
				!errors.Is(workloadErr, ingresslogs.ErrUnavailable) || reads.Load() != count {
				t.Fatalf("bad material was used or stale connections survived: metrics=%v ingress=%v workload=%v", metricsErr, ingressErr, workloadErr)
			}
		})
	}
}

type observationTLSFiles struct {
	cert, key, roots []byte
}

func observationTestIdentity(t *testing.T, serial int64) (observationTLSFiles, *tls.Config) {
	t.Helper()
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	const readerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
	const serverURI = "spiffe://iori-kind.local/owners/observation-query"
	reader := effectTestCertificate(t, directory, caFile, caKey, "reader", readerURI, x509.ExtKeyUsageClientAuth, serial)
	serving := effectTestCertificate(t, directory, caFile, caKey, "server", serverURI, x509.ExtKeyUsageServerAuth, serial+1)
	peer, err := serving.Load()
	if err != nil {
		t.Fatal(err)
	}
	peer.ClientAuth = tls.RequireAndVerifyClientCert
	peer.ClientCAs = peer.RootCAs
	peer.SessionTicketsDisabled = true
	read := func(path string) []byte {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return observationTLSFiles{cert: read(reader.CertificateFile), key: read(reader.KeyFile), roots: read(caFile)}, peer
}

func observationProjectTLS(mount string) func(*testing.T, observationTLSFiles) {
	var revision int
	var previous string
	return func(t *testing.T, files observationTLSFiles) {
		t.Helper()
		revision++
		generation := fmt.Sprintf("..2026_12_20_00_00_00.%d", revision)
		directory := filepath.Join(mount, generation)
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, directory, "client.crt", files.cert, 0644)
		writeFile(t, directory, "client.key", files.key, 0600)
		writeFile(t, directory, "server-ca.crt", files.roots, 0644)
		next := filepath.Join(mount, "..data_tmp")
		link(t, generation, next)
		if err := os.Rename(next, filepath.Join(mount, "..data")); err != nil {
			t.Fatal(err)
		}
		if previous != "" {
			if err := os.RemoveAll(previous); err != nil {
				t.Fatal(err)
			}
		}
		previous = directory
	}
}
