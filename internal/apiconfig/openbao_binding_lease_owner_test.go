// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

func TestOpenBaoBindingLeaseRejectsOverlappingCallerIdentities(t *testing.T) {
	reader := openBaoLeaseCallerConfiguration{URI: leaseReaderURI, SPKISHA256: strings.Repeat("1", 64)}
	workload := openBaoLeaseCallerConfiguration{URI: leaseProxyURI + "binding-lease", SPKISHA256: strings.Repeat("2", 64)}
	data := openBaoDataLeaseCallerConfiguration{URI: leaseProxyURI + "data-lease", SPKISHA256: strings.Repeat("3", 64)}
	for _, test := range []struct {
		name    string
		change  func(*openBaoLeaseCallerConfiguration, *openBaoDataLeaseCallerConfiguration)
		message string
	}{
		{"binding URI", func(w *openBaoLeaseCallerConfiguration, d *openBaoDataLeaseCallerConfiguration) { w.URI = reader.URI }, "separate enrolled workload caller"},
		{"binding pin", func(w *openBaoLeaseCallerConfiguration, d *openBaoDataLeaseCallerConfiguration) {
			w.SPKISHA256 = reader.SPKISHA256
		}, "separate enrolled workload caller"},
		{"data URI", func(w *openBaoLeaseCallerConfiguration, d *openBaoDataLeaseCallerConfiguration) { d.URI = w.URI }, "separate enrolled caller"},
		{"data pin", func(w *openBaoLeaseCallerConfiguration, d *openBaoDataLeaseCallerConfiguration) {
			d.SPKISHA256 = w.SPKISHA256
		}, "separate enrolled caller"},
	} {
		t.Run(test.name, func(t *testing.T) {
			binding, broker := workload, data
			test.change(&binding, &broker)
			cfg := map[string]any{
				"version": 1, "installationId": "installation", "timeout": "1s",
				"caller": reader, "workloadBindingCaller": binding, "dataCaller": broker,
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "lease.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenOpenBaoBindingLeaseOwner(t.Context(), path); err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("expected %q, got %v", test.message, err)
			}
		})
	}
}

func TestManagedOpenBaoBindingLeaseRequiresProjectedProxyCallers(t *testing.T) {
	for _, test := range []struct {
		name   string
		amend  func(map[string]any)
		reason string
	}{
		{"legacy caller", func(cfg map[string]any) {
			cfg["workloadBindingCaller"] = openBaoLeaseCallerConfiguration{URI: leaseReaderURI, SPKISHA256: strings.Repeat("1", 64)}
		}, "requires separate projected binding and data callers"},
		{"inline binding pin", func(cfg map[string]any) {
			cfg["caller"] = openBaoLeaseCallerConfiguration{URI: leaseProxyURI + "binding-lease", SPKISHA256: strings.Repeat("1", 64)}
		}, "requires separate projected binding and data callers"},
		{"missing data caller", func(cfg map[string]any) { delete(cfg, "dataCaller") },
			"requires separate projected binding and data callers"},
		{"legacy projected pin", func(cfg map[string]any) {
			cfg["caller"] = openBaoLeaseCallerConfiguration{URI: leaseProxyURI + "binding-lease", SPKISHA256File: leasePinMount + "d5-lease-client.spki.sha256"}
		}, "invalid OpenBao binding lease installation or caller"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := map[string]any{
				"version": 1, "installationId": "installation", "timeout": "1s",
				"caller":     openBaoLeaseCallerConfiguration{URI: leaseProxyURI + "binding-lease", SPKISHA256File: leasePinMount + leaseBindingPin},
				"dataCaller": openBaoDataLeaseCallerConfiguration{URI: leaseProxyURI + "data-lease", SPKISHA256File: leasePinMount + leaseDataPin},
			}
			test.amend(cfg)
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "lease.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenOpenBaoBindingLeaseOwner(t.Context(), path); err == nil || !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("expected %q, got %v", test.reason, err)
			}
		})
	}
}

func TestOpenBaoBindingLeaseRejectsExpiredEstablishedPeer(t *testing.T) {
	uri, err := url.Parse("spiffe://iori.local/ns/prt-iori/sa/iori-database-reference-owner")
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri.String())}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		Raw: []byte{2}, RawSubjectPublicKeyInfo: []byte("database reference peer key"), URIs: []*url.URL{uri},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	}
	ca := &x509.Certificate{Raw: []byte{1}, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	peer := referencemeta.DatabaseOwnerPeer{URI: uri.String(), SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	state := &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}},
	}
	var received int
	handler := openBaoBindingLeaseHandler("installation", []referencemeta.DatabaseOwnerPeer{peer}, time.Second, func(_ context.Context,
		request dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
		received++
		return dborderowner.OpenBaoBindingSignedFenceLease{Lease: dborderowner.OpenBaoBindingFenceLease{Request: request}}, nil
	})
	var request dborderowner.OpenBaoBindingFenceRequest
	request.Enrollment.Enrollment.Read.Scope.InstallationID = "installation"
	packet, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	call := func() int {
		r := httptest.NewRequest(http.MethodPost, DatabaseReferenceLeasePath, bytes.NewReader(packet))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = state
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, r)
		return result.Code
	}
	if code := call(); code != http.StatusOK || received != 1 {
		t.Fatalf("valid peer: HTTP %d, %d signer calls", code, received)
	}
	leaf.NotAfter = time.Now().Add(-time.Second)
	if code := call(); code != http.StatusForbidden || received != 1 {
		t.Fatalf("expired peer on established connection: HTTP %d, %d signer calls", code, received)
	}
}
