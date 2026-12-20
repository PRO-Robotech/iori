// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestMigrationBrokerHTTPSPeerAndClosingLease(t *testing.T) {
	request, _, key := testMigrationPublicationPermit(t, dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{
		AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}})
	closing := dbordereffect.CNPGMigrationLeaseRecord{Request: request, Phase: dbordereffect.CNPGMigrationClosing, Version: 2}
	recipient := uuid.NewString()
	intent := kindidentity.JobMigrationBrokerIntent{Version: 1, Operation: kindidentity.JobMigrationBrokerDrain,
		Lease: closing, RecipientUID: recipient}
	raw, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	var retired atomic.Bool
	var reads atomic.Int64
	ca := newEnrollmentTestCertificate(t, nil, "", 41, nil)
	certificate := newEnrollmentTestCertificate(t, &ca, kindidentity.DatabaseEnrollmentDirectoryServerURI, 42, nil)
	holder := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindWriterGuardReaderURI, 43, nil)
	proxy := newEnrollmentTestCertificate(t, &ca, dbordereffect.CNPGKindQualificationVerifierURI, 44, nil)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: runtimeRoots(ca),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	migrationBrokerWorkAuthority{recipientUID: recipient, journal: migrationBrokerReadFixture{read: func() {
		reads.Add(1)
		retired.Store(true)
	}}, approval: key, lease: func(_ context.Context, q dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
		if q != request {
			return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
		}
		record := closing
		if retired.Load() {
			record.Version++
			record.Phase = dbordereffect.CNPGMigrationRetired
		}
		return record, nil
	}, peer: func(_ context.Context, state *tls.ConnectionState) (bool, error) {
		switch sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) {
		case sha256.Sum256(holder.Leaf.RawSubjectPublicKeyInfo):
			return true, nil
		case sha256.Sum256(proxy.Leaf.RawSubjectPublicKeyInfo):
			return false, nil
		default:
			return false, dborderowner.ErrDenied
		}
	}, slots: make(chan struct{}, 2)}.mount(server.Config)
	server.Listener = tls.NewListener(server.Listener, server.Config.TLSConfig)
	server.Start()
	t.Cleanup(server.Close)
	post := func(actor tls.Certificate, path string) int {
		t.Helper()
		client, err := ownerhttp.New(ownerhttp.Config{Origin: "https://" + server.Listener.Addr().String(),
			PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI, PeerSPKISHA256: sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo),
			RootCAs: runtimeRoots(ca), ClientCertificate: actor, Path: path, Timeout: time.Second, MinTLSVersion: tls.VersionTLS13,
			RequestLimit: kindidentity.JobMigrationBrokerPacketLimit, ResponseLimit: kindidentity.JobMigrationBrokerPacketLimit})
		if err != nil {
			t.Fatal(err)
		}
		_, status, err := client.PostStatus(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	if status := post(holder, kindidentity.JobMigrationBrokerIntentPath); status != http.StatusForbidden {
		t.Fatalf("holder reached proxy route: %d", status)
	}
	for _, path := range []string{kindidentity.JobMigrationBrokerClaimPath, kindidentity.JobMigrationBrokerLeasePath, kindidentity.JobMigrationBrokerCompletePath} {
		if status := post(proxy, path); status != http.StatusForbidden {
			t.Fatalf("proxy reached holder route %s: %d", path, status)
		}
	}
	if reads.Load() != 0 {
		t.Fatal("a foreign peer reached the durable intent")
	}
	if status := post(proxy, kindidentity.JobMigrationBrokerIntentPath); status != http.StatusForbidden || reads.Load() != 1 {
		t.Fatalf("a lease retired during readback returned a successful drain: %d", status)
	}
}

type migrationBrokerReadFixture struct {
	migrationBrokerWorkJournal
	read func()
}

func (j migrationBrokerReadFixture) Read(_ context.Context, raw json.RawMessage) (*store.MigrationBrokerWork, error) {
	j.read()
	return &store.MigrationBrokerWork{Intent: raw, Result: json.RawMessage(`{"outcome":"drained"}`)}, nil
}
