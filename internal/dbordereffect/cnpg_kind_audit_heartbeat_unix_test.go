//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGKindAuditHeartbeatKeepsAnExistingWitnessDuringDryRuns(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	w, s := kindAuditFixture(t, f, f.start.Epoch)
	a, b := f.events()
	certified := f.write(t, a, b)
	s.Requests, s.Events = 1, 2
	if err := w.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, cut := *s, w.through
	writer, qualifier, _ := kindHeartbeatActors(t.Context())
	started := time.Now().UTC().Add(-time.Second)
	events := []map[string]any{a, b}
	var closed []map[string]any
	for i, kind := range cnpgWriterGuardProbeKinds {
		open, complete := kindHeartbeatProbe(t, f, kind, i, writer, started)
		events, closed = append(events, open), append(closed, complete)
	}
	open, complete := kindHeartbeatProbe(t, f, "Cluster", cnpgWriterGuardProbeCount, qualifier, started)
	events, closed = append(events, open), append(closed, complete)
	metadataOpen, metadataClose := kindHeartbeatSecret(f, started)
	f.write(t, append(events, metadataOpen, metadataClose)...)
	s.Requests, s.MetadataRequests, s.Events = 5, 1, 8
	reads := 0
	w.sample = func(context.Context) (CNPGKindAuditSample, error) {
		reads++
		if reads == 1 {
			return before, nil
		}
		return *s, nil
	}
	if err := w.CheckHeartbeat(t.Context(), kindHeartbeatActors); err != nil || reads != 2 {
		t.Fatalf("heartbeat during independently identified dry-runs: %v (%d samples)", err, reads)
	}
	if w.size != len(certified) || w.digest != sha256.Sum256(certified) || w.through != cut ||
		w.certified != before || len(w.certifiedIDs) != 1 {
		t.Fatal("heartbeat advanced the certified cut")
	}
	query := CNPGNativeAuditCutQuery{APIServer: f.start.Epoch.APIServer, Qualification: f.query, Challenge: uid(1840)}
	if err := w.Check(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("full check during dry-runs: %v", err)
	}
	if _, err := w.ReadObservation(t.Context(), query); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("positive evidence during dry-runs: %v", err)
	}
	events = append(events, metadataOpen, metadataClose)
	for i := len(closed) - 1; i >= 0; i-- {
		events = append(events, closed[i])
	}
	raw := f.write(t, events...)
	s.Events = 2 * (s.Requests + s.MetadataRequests)
	if err := w.CheckHeartbeat(t.Context(), nil); err != nil {
		t.Fatalf("heartbeat for a complete suffix: %v", err)
	}
	observation, err := w.ReadObservation(t.Context(), query)
	if err != nil || observation.Cut.PrefixSHA256 != sha256.Sum256(raw) || !bytes.Equal(observation.Event, encodeCNPGNativeAuditTestEvent(t, b)) {
		t.Fatalf("drained audit evidence: %v", err)
	}
}

func TestCNPGKindAuditHeartbeatRejectsUnprovenContinuity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		permanent bool
	}{
		{name: "live create"}, {name: "wrong manager"}, {name: "wrong account"}, {name: "wrong account UID"}, {name: "no actor read"},
		{name: "duplicate query option"}, {name: "secret pending"}, {name: "stale opening"}, {name: "too many guard probes"},
		{name: "duplicate nonce"}, {name: "lost event"}, {name: "uncounted event"}, {name: "wrong metric level"},
		{name: "partial line"}, {name: "append during check"}, {name: "cancelled"},
		{name: "process restarted", permanent: true}, {name: "namespace replaced", permanent: true},
		{name: "sink failed", permanent: true}, {name: "request rejected", permanent: true}, {name: "counter regressed", permanent: true},
		{name: "inode rotated", permanent: true}, {name: "certified prefix rewritten", permanent: true},
		{name: "certified prefix truncated", permanent: true}, {name: "duplicate audit ID", permanent: true},
		{name: "future opening", permanent: true}, {name: "completion without opening", permanent: true},
		{name: "changed identity on completion", permanent: true}, {name: "malformed JSON", permanent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGNativeAuditCoverageFixture(t)
			w, s := kindAuditFixture(t, f, f.start.Epoch)
			a, b := f.events()
			certified := f.write(t, a, b)
			s.Requests, s.Events = 1, 2
			if err := w.Check(t.Context()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			actors := kindHeartbeatActors
			writer, _, _ := actors(ctx)
			started := time.Now().UTC().Add(-time.Second)
			opening, completion := kindHeartbeatProbe(t, f, "Cluster", 0, writer, started)
			raw := f.write(t, a, b, opening)
			s.Requests, s.Events = 2, 3
			switch tc.name {
			case "live create":
				opening["requestURI"] = strings.Replace(opening["requestURI"].(string), "dryRun=All&", "", 1)
				f.write(t, a, b, opening)
			case "wrong manager":
				opening["requestURI"] = strings.Replace(opening["requestURI"].(string), cnpgCreateFieldManagerPrefix, "other-", 1)
				f.write(t, a, b, opening)
			case "wrong account":
				opening["user"].(map[string]any)["username"] = "system:serviceaccount:prt-iori:other"
				f.write(t, a, b, opening)
			case "wrong account UID":
				opening["user"].(map[string]any)["uid"] = uid(1899)
				f.write(t, a, b, opening)
			case "no actor read":
				actors = nil
			case "duplicate query option":
				opening["requestURI"] = opening["requestURI"].(string) + "&dryRun=All"
				f.write(t, a, b, opening)
			case "secret pending":
				secret, _ := kindHeartbeatSecret(f, started)
				f.write(t, a, b, secret)
				s.Requests, s.MetadataRequests = 1, 1
			case "stale opening", "future opening":
				at := started.Add(-cnpgWriterGuardMaxExchange)
				if tc.name == "future opening" {
					at = started.Add(time.Minute)
				}
				opening["requestReceivedTimestamp"], opening["stageTimestamp"] = at, at
				f.write(t, a, b, opening)
			case "too many guard probes":
				batch := []map[string]any{a, b, opening}
				for i := 1; i <= cnpgWriterGuardProbeCount; i++ {
					other, _ := kindHeartbeatProbe(t, f, "Cluster", i, writer, started)
					batch = append(batch, other)
				}
				f.write(t, batch...)
				s.Requests, s.Events = 5, 6
			case "duplicate nonce":
				other, _ := kindHeartbeatProbe(t, f, "Cluster", 1, writer, started)
				other["requestURI"] = opening["requestURI"]
				f.write(t, a, b, opening, other)
				s.Requests, s.Events = 3, 4
			case "lost event":
				s.Events++
			case "uncounted event":
				s.Events--
			case "wrong metric level":
				s.Requests, s.MetadataRequests = 1, 1
			case "partial line":
				f.writeRaw(t, raw[:len(raw)-1])
			case "append during check":
				actors = func(ctx context.Context) (WriterIdentity, WriterIdentity, error) {
					f.write(t, a, b, opening, completion)
					s.Events++
					return kindHeartbeatActors(ctx)
				}
			case "cancelled":
				cancel()
			case "process restarted":
				s.ProcessStart = s.ProcessStart.Add(time.Second)
			case "namespace replaced":
				s.Epoch.Namespace.NamespaceUID = uid(1898)
			case "sink failed":
				s.SinkErrors++
			case "request rejected":
				s.RejectedRequests++
			case "counter regressed":
				s.Events = 1
			case "inode rotated":
				if err := os.Rename(f.path, f.path+".old"); err != nil {
					t.Fatal(err)
				}
				f.writeRaw(t, raw)
			case "certified prefix rewritten":
				f.writeRaw(t, bytes.Replace(raw, []byte("synthetic-writer"), []byte("different-writer"), 1))
			case "certified prefix truncated":
				f.writeRaw(t, certified[:len(certified)-1])
			case "duplicate audit ID":
				opening["auditID"] = a["auditID"]
				f.write(t, a, b, opening)
			case "completion without opening":
				f.write(t, a, b, completion)
			case "changed identity on completion":
				completion["user"] = map[string]any{"username": writer.Username, "uid": uid(1899)}
				f.write(t, a, b, opening, completion)
				s.Events++
			case "malformed JSON":
				f.writeRaw(t, append(certified, []byte("{\n")...))
			}
			if err := w.CheckHeartbeat(ctx, actors); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("unexpected heartbeat result: %v", err)
			}
			if w.failed.Load() != tc.permanent {
				t.Fatalf("permanent failure = %v, want %v", w.failed.Load(), tc.permanent)
			}
		})
	}
}

func kindHeartbeatActors(context.Context) (WriterIdentity, WriterIdentity, error) {
	return WriterIdentity{Username: cnpgInstallationWriter, UID: uid(1841)}, WriterIdentity{Username: cnpgKindAuditQualifier, UID: uid(1842)}, nil
}

func kindHeartbeatProbe(t *testing.T, f cnpgNativeAuditCoverageFixture, kind string, i int, actor WriterIdentity, started time.Time) (map[string]any, map[string]any) {
	t.Helper()
	target := f.query.Target
	target.Kind, target.Resource = kind, cnpgResource(kind)
	nonce := uid(1850 + i)
	query := CNPGQualificationAuditQuery{Target: target, AuditID: uid(1860 + i), StartedAt: started, FinishedAt: started.Add(time.Millisecond)}
	var event map[string]any
	if actor.Username == cnpgKindAuditQualifier {
		request := CNPGQualificationRequest{Target: target, Operation: dborderowner.CreateCluster, Nonce: nonce,
			Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: target.Scope}}}
		query.RequestURI = request.RequestURI()
		event = cnpgNativeAuditTestQualificationEvent(query)
	} else {
		query.RequestURI = CNPGWriterGuardProbeRequestURI(target, nonce)
		event = cnpgWriterGuardAuditFileEvent(CNPGWriterGuardProbeAuditQuery{CNPGQualificationAuditQuery: query})
	}
	if query.RequestURI == "" {
		t.Fatal("invalid dry-run fixture")
	}
	event["user"] = map[string]any{"username": actor.Username, "uid": actor.UID}
	return cnpgNativeAuditTestOpening(event), event
}

func kindHeartbeatSecret(f cnpgNativeAuditCoverageFixture, started time.Time) (map[string]any, map[string]any) {
	namespace := f.query.Target.Namespace
	completed := map[string]any{"apiVersion": cnpgNativeAuditEventVersion, "kind": "Event", "auditID": uid(1880), "level": "Metadata",
		"stage": "ResponseComplete", "requestURI": "/api/v1/namespaces/" + namespace + "/secrets", "verb": "create",
		"requestReceivedTimestamp": started, "stageTimestamp": started.Add(time.Millisecond), "responseStatus": map[string]int{"code": 201},
		"objectRef": map[string]any{"namespace": namespace, "resource": "secrets", "apiVersion": "v1", "name": "writer-password"},
		"user":      map[string]any{"username": CNPGKindPasswordOperator, "uid": uid(1881)}}
	return cnpgNativeAuditTestOpening(completed), completed
}
