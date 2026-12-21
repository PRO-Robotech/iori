//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGKindReaderDefersOnlyProtectedRoutes(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	serving := effectTestCertificate(t, dir, ca, caKey, "serving", cnpgKindReaderServerURI, x509.ExtKeyUsageServerAuth, 901, "iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local")
	ln := effectTestListener(t)
	server, err := ownerListener(ControllerListener{Address: ln.Addr().String(), CertificateFile: serving.CertificateFile, KeyFile: serving.KeyFile, ClientCAFile: ca}, "test", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pair := server.TLSConfig.Certificates[0]
	pin, err := cnpgKindObservedPin(pair, cnpgKindReaderServerURI, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	makeClient := func(name, uri string, n int64) (*http.Client, string) {
		files := effectTestCertificate(t, dir, ca, caKey, name, uri, x509.ExtKeyUsageClientAuth, n)
		pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return cnpgAuditTestClient(t, roots, tls.VersionTLS13, pair), fmt.Sprintf("%x", sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo))
	}
	controller, readerPin := makeClient("controller", cnpgKindReaderURI, 902)
	verifier, issuerPin := makeClient("proxy", cnpgKindCaptureCaller, 903)
	wrong, _ := makeClient("unregistered", cnpgKindReaderURI, 904)
	pins := map[string]string{kindQualificationReadCallerPin: readerPin, kindQualificationIssuerCallerPin: issuerPin,
		kindQualificationTargetServerPin: strings.Repeat("42", 32), kindQualificationWALServerPin: strings.Repeat("14", 32)}
	var snapshot atomic.Pointer[map[string]string]
	authority := &cnpgAuditCutAuthority{publication: &cnpgKindPublication{}, kind: &dbordereffect.CNPGKindAuditWindow{}}
	installCNPGKindReader(server, authority, map[string]string{"reader-server.spki.sha256": pin})
	handler := server.Handler.(*cnpgKindReader)
	handler.load = func() (map[string]string, error) {
		if values := snapshot.Load(); values != nil {
			return *values, nil
		}
		return nil, dborderowner.ErrUnavailable
	}
	handler.readProfile = func() ([]byte, error) { return nil, dborderowner.ErrUnavailable }
	// Use the test key in place of the projected certificate. Keep the actual
	// TLS protocol, trusted roots, peer routing and application middleware.
	server.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }
	effectTestServe(t, server, ln)
	request := func(c *http.Client, path string, want int) {
		t.Helper()
		status, _, err := cnpgAuditTestPost(t.Context(), c, "https://"+ln.Addr().String()+path, []byte(`{"version":1}`))
		if want == 0 {
			if err == nil {
				t.Fatalf("untrusted connection reached request handler (%d)", status)
			}
			return
		}
		if err != nil || status != want {
			t.Fatalf("%s: got %d (%v), want %d", path, status, err, want)
		}
	}
	const formerGuardPath = assignmentDatabaseAuditPath + "/writer-guard"
	request(controller, formerGuardPath, 0)
	invalid := maps.Clone(pins)
	invalid[kindQualificationIssuerCallerPin] = readerPin
	snapshot.Store(&invalid)
	request(controller, formerGuardPath, 0)
	snapshot.Store(&pins)
	request(controller, AssignmentDatabaseQualificationCapturePath, http.StatusServiceUnavailable)
	until := time.Now().Add(time.Minute)
	authority.publication.validUntil.Store(&until)
	request(wrong, formerGuardPath, 0)
	request(controller, formerGuardPath, http.StatusNotFound)
	request(controller, AssignmentDatabaseQualificationCapturePath, http.StatusNotFound)
	request(controller, AssignmentCNPGServerMetadataPath, http.StatusNotFound)
	request(verifier, AssignmentCNPGServerMetadataPath, http.StatusForbidden)
	request(controller, AssignmentCNPGMigrationMetadataPath, http.StatusNotFound)
	request(verifier, AssignmentCNPGMigrationMetadataPath, http.StatusForbidden)
	request(wrong, AssignmentCNPGServerMetadataPath, 0)
	request(controller, assignmentCNPGMaterialPath, http.StatusServiceUnavailable)
	request(verifier, assignmentCNPGMaterialPath, http.StatusForbidden)
	request(wrong, assignmentCNPGMaterialPath, 0)
	const formerBrokerPath = "/internal/iori/v1/cnpg-migration-broker-tls"
	request(controller, formerBrokerPath, http.StatusNotFound)
	request(verifier, formerBrokerPath, http.StatusForbidden)
	request(verifier, formerGuardPath, http.StatusForbidden)
	request(verifier, AssignmentDatabaseQualificationCapturePath, http.StatusForbidden)
	changed := maps.Clone(pins)
	changed[kindQualificationTargetServerPin] = strings.Repeat("22", 32)
	snapshot.Store(&changed)
	request(controller, formerGuardPath, 0)
}
func TestCNPGKindBootstrapKeepsEnrolledEpochOnRestart(t *testing.T) {
	input := []byte(`{"version":2,"kind":{"node":"iori-rollout-control-plane","nodeUid":"00000000-0000-4000-8000-000000000011","podUid":"00000000-0000-4000-8000-000000000012","address":"172.18.0.2"}}`)
	var cfg cnpgKindAuditBootstrap
	if err := decodeStrictJSON(input, &cfg, "CNPG Kind"); err != nil {
		t.Fatal(err)
	}
	plane, err := cfg.controlPlane()
	if err != nil || plane.Address != "172.18.0.2" || plane.Node != cfg.Kind.Node || plane.PodUID != cfg.Kind.PodUID {
		t.Fatal("unbound native route", err)
	}
	f := newCNPGNativeAuditAuthorityFixture(t, 4*time.Second)
	start := dbordereffect.CNPGKindAuditStart{Epoch: f.config.epoch(), ProcessStart: time.Now().Add(-time.Hour).UTC(),
		CoveredFrom: time.Now().Add(-time.Minute).UTC(), Source: sha256.Sum256([]byte("file on node"))}
	source := fmt.Sprintf("%x", start.Source)
	epoch := cfg.epochRecord(start)
	raw, err := json.Marshal(epoch)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.resumeStart(start.Epoch, string(raw), source)
	if err != nil || got != start {
		t.Fatal("did not recover pinned enrollment", err)
	}
	for _, fault := range []string{"node", "pod", "policy", "namespace", "malformed", "source", "alien"} {
		changed := epoch
		src := source
		switch fault {
		case "node":
			changed.Node.UID = cfg.Kind.PodUID
		case "pod":
			changed.APIServer.UID = cfg.Kind.NodeUID
		case "policy":
			changed.ConfigurationSHA256 = strings.Repeat("33", 32)
		case "namespace":
			changed.Namespace.UID = cfg.Kind.PodUID
		case "malformed":
			changed.CoveredFrom = "never"
		case "source":
			src = strings.Repeat("0", 64)
		case "alien":
			changed.Namespace.AccountID = "account"
		}
		if _, err := cfg.resumeStart(start.Epoch, string(auditFixtureJSON(t, changed)), src); err == nil {
			t.Fatalf("accepted %s", fault)
		}
	}
}
