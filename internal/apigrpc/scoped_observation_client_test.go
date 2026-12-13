// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const scopedClientTestSlot = "slot-a"

func TestObservationOwnerClientUsesOwnFreshCredential(t *testing.T) {
	var calls, credentials atomic.Int32
	selector := "sha256:" + strings.Repeat("7", 64)
	config := observationClientTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		request := calls.Add(1)
		if r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil ||
			len(r.TLS.VerifiedChains) == 0 || len(r.Header.Values("Idempotency-Key")) != 0 ||
			r.Header.Get("Authorization") != fmt.Sprintf("Bearer effect.original.%d", request) {
			t.Error("scoped call did not use its fresh owner credential and pinned h2 transport")
		}
		switch r.URL.EscapedPath() {
		case ObservationClaimPath:
			var packet ObservationClaimRequest
			if err := json.NewDecoder(r.Body).Decode(&packet); err != nil || packet.Slot != scopedClientTestSlot ||
				packet.Opening != "opening" || packet.Step != 2 || packet.Selector != selector ||
				len(packet.Predecessors) != 1 || packet.Predecessors[0].Receipt != "prior" {
				t.Errorf("Claim request lost exact inputs: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"reservation":"signed.result"}`)
		case ObservationConfirmPath:
			var packet ObservationConfirmRequest
			if err := json.NewDecoder(r.Body).Decode(&packet); err != nil || packet.Slot != scopedClientTestSlot ||
				packet.Opening != "opening" || packet.Step != 2 || packet.Selector != selector ||
				packet.Reservation != "signed.result" {
				t.Errorf("Confirm request lost exact inputs: %v", err)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected observation URL")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	config.Credential = func(ctx context.Context) (string, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("owner credential reader received no deadline")
		}
		return fmt.Sprintf("effect.original.%d", credentials.Add(1)), nil
	}
	client, err := NewObservationOwnerClient(config)
	if err != nil {
		t.Fatal(err)
	}
	predecessors := []workloadobservation.ObservationOutcome{{Receipt: "prior"}}
	reservation, err := client.Claim(t.Context(), "opening", 2, selector, predecessors)
	if err != nil || reservation != "signed.result" {
		t.Fatalf("Claim failed: %v", err)
	}
	if err := client.Confirm(t.Context(), "opening", reservation, 2, selector); err != nil {
		t.Fatalf("Confirm failed: %v", err)
	}
	if got, err := client.Claim(t.Context(), "opening", 1, selector, predecessors); got != "" || err != ownerhttp.ErrInvalidRequest {
		t.Fatalf("invalid predecessors escaped the client: %v", err)
	}
	if calls.Load() != 2 || credentials.Load() != 2 {
		t.Fatalf("requests=%d, credential reads=%d", calls.Load(), credentials.Load())
	}
}

func TestObservationOwnerClientRejectsUnconfirmedOrNoncanonicalReplies(t *testing.T) {
	config := observationClientTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case ObservationClaimPath:
			var packet ObservationClaimRequest
			if err := json.NewDecoder(r.Body).Decode(&packet); err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch packet.Opening {
			case "denied":
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"reservation":"apparently.valid"}`)
			case "duplicate":
				_, _ = io.WriteString(w, `{"reservation":"a","reservation":"b"}`)
			case "extra":
				_, _ = io.WriteString(w, `{"reservation":"a","extra":"b"}`)
			case "whitespace":
				_, _ = io.WriteString(w, "{\"reservation\":\"a\"}\n")
			case "empty":
				_, _ = io.WriteString(w, `{"reservation":""}`)
			}
		case ObservationConfirmPath:
			w.WriteHeader(http.StatusOK)
		default:
			t.Error("unexpected observation URL")
		}
	})
	client, err := NewObservationOwnerClient(config)
	if err != nil {
		t.Fatal(err)
	}
	selector := "sha256:" + strings.Repeat("a", 64)
	for _, name := range []string{"denied", "duplicate", "extra", "whitespace", "empty"} {
		if reservation, err := client.Claim(t.Context(), name, 1, selector, nil); err == nil || reservation != "" {
			t.Fatalf("%s reply was accepted", name)
		}
	}
	if err := client.Confirm(t.Context(), "opening", "reservation", 1, selector); err != ownerhttp.ErrUnavailable {
		t.Fatalf("Confirm accepted a status other than 204: %v", err)
	}
}

func TestProjectionMetadataEffectConfirmTimingRedactsTransport(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	config := observationClientTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != ProjectionMetadataConfirmPath && r.URL.Path != ObservationConfirmPath {
			t.Error("unexpected Confirm endpoint")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	config.Slot = "private-slot"
	config.Credential = func(context.Context) (string, error) { return "private-bearer", nil }
	selector := "sha256:" + strings.Repeat("a", 64)
	for _, newClient := range []func(ObservationOwnerClientConfig) (*ObservationOwnerClient, error){
		NewObservationOwnerClient, NewProjectionMetadataOwnerClient,
	} {
		client, err := newClient(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Confirm(t.Context(), "private-opening", "private-reservation", 1, selector); err != nil {
			t.Fatal(err)
		}
	}
	decoder := json.NewDecoder(&logs)
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	if record[slog.MessageKey] != projectionMetadataEffectConfirmTimingMessage ||
		record["role"] != "effect" || record["modality"] != "client" || record["outcome"] != "ok" ||
		record["step"] != float64(1) || record["stage"] != "authenticated_transport" {
		t.Fatalf("unexpected Confirm diagnostic labels: %#v", record)
	}
	for _, key := range []string{"elapsed_ms", "remaining_at_start_ms", "remaining_ms", "credential_ms", "authenticated_transport_ms"} {
		if value, ok := record[key].(float64); !ok || value < 0 {
			t.Fatalf("invalid %s timing", key)
		}
	}
	if len(record) != 13 {
		t.Fatal("Confirm diagnostic carries unexpected fields")
	}
	if err := decoder.Decode(&record); err != io.EOF {
		t.Fatal("non-metadata Confirm emitted a diagnostic")
	}
}

func observationClientTestConfig(t *testing.T, handler http.HandlerFunc) ObservationOwnerClientConfig {
	t.Helper()
	const peer = "spiffe://site.test/iori-private"
	ca := issueCertificate(t, 800, nil, x509.ExtKeyUsageAny)
	client := issueCertificate(t, 801, &ca, x509.ExtKeyUsageClientAuth)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(802), NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Leaf, &serverKey.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: serverKey}},
		ClientCAs:    roots, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ObservationOwnerClientConfig{
		Slot: scopedClientTestSlot,
		Owner: ownerhttp.Config{Origin: server.URL, PeerURI: peer, RootCAs: roots,
			ClientCertificate: client, Timeout: 2 * time.Second},
		Credential: func(context.Context) (string, error) { return "effect.original", nil },
	}
}
