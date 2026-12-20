//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGKindAuditProjectsOnlySignedCreateToReader(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 4*time.Second)
	ctx := t.Context()
	process := time.Now().UTC().Add(-time.Hour)
	var completed atomic.Bool
	epoch := f.config.epoch()
	window, err := dbordereffect.OpenCNPGKindAuditWindow(ctx, epoch, f.config.AuditFile, func(context.Context) (dbordereffect.CNPGKindAuditSample, error) {
		s := dbordereffect.CNPGKindAuditSample{Epoch: epoch, ProcessStart: process}
		if completed.Load() {
			s.Requests = 1
			s.Events = 2
		}
		return s, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer window.Close()
	listener := effectTestListener(t)
	port := f.config.Reader
	port.Listen.Address = listener.Addr().String()
	server, err := port.listener(4 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authority := cnpgAuditCutAuthority{epoch: epoch, kind: window, publication: confirmedAuditPublicationFixture(), webhookName: f.config.CreateWebhookName, signingKey: f.authority.signingKey}
	server.Handler = port.protect(4*time.Second, http.HandlerFunc(authority.serveReader))
	effectTestServe(t, server, listener)
	profile := assignmentDatabaseOrderAudit{
		Owner: f.readerEndpoint.Owner, KindConfigurationSHA256: f.config.ConfigurationSHA256, KindPeerSPKISHA256: f.readerEndpoint.PeerSPKISHA256,
		CutPublicKey: base64.RawURLEncoding.EncodeToString(f.signingPublic),
		ItemReader:   &assignmentDatabaseOrderItemReader{Username: cnpgItemReaderUsername, KindNode: cnpgKindNode{Name: "db-test-control-plane", UID: "00000000-0000-4000-8000-0000000000b0"}, UID: "00000000-0000-4000-8000-000000000091", TokenFile: "/var/run/reader/token"},
	}
	profile.Owner.Origin = "https://" + listener.Addr().String()
	open := func(cfg assignmentDatabaseOrderAudit) (*assignmentDatabaseOrderAuditReader, error) {
		return cfg.open(4*time.Second, &controllerEndpointClaims{origins: map[string]bool{}, identities: map[string]bool{}})
	}
	bad := profile
	bad.AuditFile = f.config.AuditFile
	if _, err := open(bad); err == nil {
		t.Fatal("mixed local and Kind authority")
	}
	bad = profile
	bad.KindPeerSPKISHA256 = ""
	if _, err := open(bad); err == nil {
		t.Fatal("missing server pin")
	}
	reader, err := open(profile)
	if err != nil {
		t.Fatal(err)
	}
	readerEpoch := epoch
	readerEpoch.Namespace = f.query.Create.Target.NamespaceTarget
	read, err := dbordereffect.NewCNPGKindCreateAudit(readerEpoch, f.signingPublic, reader.readKindObservation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(ctx, f.query.Create); err == nil {
		t.Fatal("accepted empty log")
	}
	prefix, complete := assignmentDatabaseAuditEvents(f.query.Create, time.Now().UTC())
	var event map[string]any
	if err := json.Unmarshal(complete, &event); err != nil {
		t.Fatal(err)
	}
	q := f.query.Create
	event["objectRef"].(map[string]any)["name"] = q.Target.Name
	event["stageTimestamp"] = event["requestReceivedTimestamp"]
	event["responseStatus"] = map[string]int{"code": 201}
	event["annotations"] = map[string]string{
		q.WebhookName + "/" + dbordereffect.AuditAnnotationKey:                           "accepted",
		q.WebhookName + "/" + dbordereffect.AuditAnnotationKeyForRequest(q.AdmissionUID): "accepted",
	}
	obj := map[string]any{"kind": "Cluster", "apiVersion": "postgresql.cnpg.io/v1", "metadata": map[string]string{"namespace": q.Target.Namespace, "name": q.Target.Name}, "spec": map[string]int{"instances": 1}}
	event["responseObject"], event["requestObject"] = obj, obj
	final := auditFixtureJSON(t, event)
	if err := os.WriteFile(f.config.AuditFile, bytes.Replace(prefix, complete, final, 1), 0600); err != nil {
		t.Fatal(err)
	}
	completed.Store(true)
	batch, err := read(ctx, q)
	if err != nil || len(batch.Events) != 1 || !bytes.Equal(batch.Events[0], final) {
		t.Fatalf("failed to project complete native event: %v", err)
	}
	f.expect(t, f.readerClient, profile.Owner.Origin+assignmentDatabaseAuditPath, assignmentDatabaseAuditRequest{Version: 1, Query: f.query}, http.StatusBadRequest)
	f.expect(t, f.readerClient, f.readerURL+assignmentDatabaseAuditPath, assignmentDatabaseAuditRequest{Version: 2, Query: f.query}, http.StatusBadRequest)
	bad = profile
	bad.KindPeerSPKISHA256 = strings.Repeat("41", 32)
	foreign, err := open(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := foreign.readKindObservation(ctx, f.query); err == nil {
		t.Fatal("accepted unpinned source")
	}
}
