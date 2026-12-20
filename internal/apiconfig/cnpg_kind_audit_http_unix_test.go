//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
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
	epochUID := uuid.NewString()
	peer := cnpgGuardStatePeer{epoch: cnpgKindWriterFenceEpoch{APIServer: f.config.APIServer, Namespace: f.config.Namespace,
		CreateWebhookName: f.config.CreateWebhookName, ConfigurationSHA256: f.config.ConfigurationSHA256}, auditKey: f.signingPublic}
	persistent := &cnpgCreateAuditTestStore{epoch: epochUID, records: map[string]store.CNPGKindCreateAuditRecord{}}
	central := cnpgKindCreateAuditAuthority{peers: &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{AuditEpochUID: epochUID}}, store: persistent}
	call := func(witness bool) cnpgKindCreateAuditCall {
		return func(ctx context.Context, q cnpgKindCreateAuditRequest) (cnpgKindCreateAuditResponse, error) {
			q.Nonce = uuid.NewString()
			return central.exchange(ctx, peer, witness, q)
		}
	}
	worker := cnpgKindCreateAuditWorker{audit: &authority}
	reader := assignmentDatabaseOrderAuditReader{kindConfiguration: epoch.ConfigurationSHA256}
	readerEpoch := epoch
	readerEpoch.Namespace = f.query.Create.Target.NamespaceTarget
	read, err := dbordereffect.NewCNPGKindCreateAudit(readerEpoch, f.signingPublic, func(ctx context.Context, q dbordereffect.CNPGNativeAuditCutQuery) (dbordereffect.CNPGKindAuditObservation, []byte, error) {
		transport := call(false)
		run := func(ctx context.Context, p cnpgKindCreateAuditRequest) (cnpgKindCreateAuditResponse, error) {
			reply, err := transport(ctx, p)
			if err == nil && p.Action == "request" {
				worker.step(ctx, call(true))
			}
			return reply, err
		}
		signed, err := reader.readKindCreateAudit(ctx, run, q)
		return signed.Observation, signed.Signature, err
	})
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if _, err := read(short, f.query.Create); err == nil {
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
	base := "https://" + listener.Addr().String()
	f.expect(t, f.readerClient, base+assignmentDatabaseAuditPath, assignmentDatabaseAuditRequest{Version: 2, Query: f.query}, http.StatusNotFound)
	f.expect(t, f.readerClient, f.readerURL+assignmentDatabaseAuditPath, assignmentDatabaseAuditRequest{Version: 2, Query: f.query}, http.StatusBadRequest)
	selector := cnpgKindCreateAuditSelector{Query: f.query, ExpiresAt: time.Now().Add(time.Second).UTC().Truncate(time.Microsecond)}
	if _, err := call(true)(ctx, cnpgKindCreateAuditRequest{Action: "request", Selector: &selector}); err == nil {
		t.Fatal("capture could reserve a writer selection")
	}
	if _, err := call(false)(ctx, cnpgKindCreateAuditRequest{Action: "pending"}); err == nil {
		t.Fatal("writer could scan pending audit work")
	}
	foreign := selector
	foreign.Query.APIServer.UID = uuid.NewString()
	if _, err := call(false)(ctx, cnpgKindCreateAuditRequest{Action: "request", Selector: &foreign}); err == nil {
		t.Fatal("accepted a foreign API server lifetime")
	}
	if _, err := call(false)(ctx, cnpgKindCreateAuditRequest{Action: "request", Selector: &selector}); err != nil {
		t.Fatal(err)
	}
	signed, err := authority.signKindCreateObservation(ctx, selector.Query)
	if err != nil {
		t.Fatal(err)
	}
	signed.Observation.Event[0] ^= 1
	if _, err := call(true)(ctx, cnpgKindCreateAuditRequest{Action: "publish", Selector: &selector, Observation: &signed}); err == nil {
		t.Fatal("changed audit event with original signature was accepted")
	}
}

type cnpgCreateAuditTestStore struct {
	mu      sync.Mutex
	epoch   string
	records map[string]store.CNPGKindCreateAuditRecord
}

func (s *cnpgCreateAuditTestStore) ReadCNPGKindCreateAudit(_ context.Context, epoch, id string) ([]store.CNPGKindCreateAuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != s.epoch {
		return nil, dborderowner.ErrDenied
	}
	var out []store.CNPGKindCreateAuditRecord
	now := time.Now()
	for _, record := range s.records {
		if now.Before(record.ExpiresAt) && (id == record.Challenge || id == "" && record.Observation == nil) {
			out = append(out, record)
		}
	}
	return out, nil
}

func (s *cnpgCreateAuditTestStore) AdvanceCNPGKindCreateAudit(_ context.Context, epoch string, record store.CNPGKindCreateAuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != s.epoch {
		return dborderowner.ErrDenied
	}
	existing, exists := s.records[record.Challenge]
	if exists {
		if !existing.ExpiresAt.Equal(record.ExpiresAt) || !bytes.Equal(existing.Selector, record.Selector) {
			return store.ErrCNPGKindCreateAuditConflict
		}
		if record.Observation == nil {
			return nil
		}
	} else if record.Observation != nil {
		return store.ErrCNPGKindCreateAuditConflict
	}
	s.records[record.Challenge] = record
	return nil
}
