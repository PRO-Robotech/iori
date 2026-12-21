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

func TestManagedOpenBaoBindingLeaseRequiresProjectedProxyCallers(t *testing.T) {
	const invalidCallers = "requires separate projected binding and data callers"
	const unknownProperty = "has an unknown JSON property"
	for _, test := range []struct {
		name   string
		amend  func(map[string]any)
		reason string
	}{
		{"alternative binding caller", func(cfg map[string]any) {
			cfg["workloadBindingCaller"] = cfg["caller"]
		}, unknownProperty},
		{"legacy reader URI", func(cfg map[string]any) {
			cfg["caller"].(map[string]string)["uri"] = "spiffe://iori-kind.local/database-reference/lease"
		}, invalidCallers},
		{"legacy projected pin", func(cfg map[string]any) {
			cfg["caller"].(map[string]string)["spkiSha256File"] = leasePinMount + "d5-lease-client.spki.sha256"
		}, invalidCallers},
		{"inline binding pin", func(cfg map[string]any) {
			caller := cfg["caller"].(map[string]string)
			delete(caller, "spkiSha256File")
			caller["spkiSha256"] = strings.Repeat("1", 64)
		}, unknownProperty},
		{"inline data pin", func(cfg map[string]any) {
			cfg["dataCaller"].(map[string]string)["spkiSha256"] = strings.Repeat("2", 64)
		}, unknownProperty},
		{"missing binding caller", func(cfg map[string]any) { delete(cfg, "caller") }, invalidCallers},
		{"missing data caller", func(cfg map[string]any) { delete(cfg, "dataCaller") }, invalidCallers},
		{"shared binding URI", func(cfg map[string]any) {
			cfg["caller"].(map[string]string)["uri"] = leaseDataURI
		}, invalidCallers},
		{"shared data URI", func(cfg map[string]any) {
			cfg["dataCaller"].(map[string]string)["uri"] = leaseBindingURI
		}, invalidCallers},
		{"shared pin path", func(cfg map[string]any) {
			cfg["dataCaller"].(map[string]string)["spkiSha256File"] = leasePinMount + leaseBindingPin
		}, invalidCallers},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := openBaoBindingLeaseTestConfig()
			test.amend(cfg)
			server, closeSigner, err := OpenOpenBaoBindingLeaseOwner(t.Context(), writeOpenBaoBindingLeaseTestConfig(t, cfg))
			if server != nil || closeSigner != nil || err == nil || !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("expected %q, got %v", test.reason, err)
			}
		})
	}
}

func TestOpenBaoBindingLeaseRejectsOverlappingCallerIdentities(t *testing.T) {
	path := writeOpenBaoBindingLeaseTestConfig(t, openBaoBindingLeaseTestConfig())
	server, closeSigner, err := openOpenBaoBindingLeaseOwner(t.Context(), path, func(string) (string, error) {
		return strings.Repeat("1", 64), nil
	})
	if server != nil || closeSigner != nil || err == nil || !strings.Contains(err.Error(), "requires a separate enrolled caller") {
		t.Fatalf("accepted the same SPKI in two projected pin files: %v", err)
	}
}

func openBaoBindingLeaseTestConfig() map[string]any {
	return map[string]any{
		"version": 1, "installationId": "installation", "timeout": "1s",
		"caller":     map[string]string{"uri": leaseBindingURI, "spkiSha256File": leasePinMount + leaseBindingPin},
		"dataCaller": map[string]string{"uri": leaseDataURI, "spkiSha256File": leasePinMount + leaseDataPin},
	}
}

func writeOpenBaoBindingLeaseTestConfig(t *testing.T, cfg map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(protectedFixtureDir(t), "lease.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenBaoBindingLeaseRejectsExpiredEstablishedPeer(t *testing.T) {
	uri, err := url.Parse(leaseBindingURI)
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri.String())}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		Raw: []byte{2}, RawSubjectPublicKeyInfo: []byte("proxy binding peer key"), URIs: []*url.URL{uri},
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
