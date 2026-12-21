// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	// Leave half of the eight-second witness lifetime for publication.
	cnpgKindAuditHeartbeatTimeout = 4 * time.Second
	// Allow one qualification request alongside the three guard probes.
	cnpgKindAuditHeartbeatPending = cnpgWriterGuardProbeCount + 1
	cnpgKindAuditQualifier        = "system:serviceaccount:prt-cnpg:iori-cnpg-qualification-capture"
)

// CheckHeartbeat rechecks the audit source while an already issued Kind lease
// is in use. It verifies every available record and allows only bounded,
// authenticated dry-runs to be unfinished. An actor read is required when such
// a request is present. The result carries no evidence and leaves the certified
// cut untouched. Issuance and positive CREATE proofs require the drained check.
func (w *CNPGKindAuditWindow) CheckHeartbeat(ctx context.Context, actors func(context.Context) (writer, qualifier WriterIdentity, err error)) error {
	if w == nil || ctx == nil {
		return dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, cnpgKindAuditHeartbeatTimeout)
	defer cancel()
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.read(ctx); err != nil {
		return err
	}
	raw, err := w.readFile()
	if err != nil {
		return err
	}
	defer clear(raw)
	through := time.Now().UTC()
	if through.Before(w.through) {
		w.failed.Store(true)
		return dborderowner.ErrUnavailable
	}
	suffix := raw[w.size:]
	events := uint64(bytes.Count(suffix, []byte{'\n'}))
	if events > 2*cnpgNativeAuditMaxExchanges || len(suffix) > 0 && suffix[len(suffix)-1] != '\n' {
		return dborderowner.ErrUnavailable
	}
	tail, valid := w.heartbeatTail(ctx, suffix, through)
	var oldest time.Time
	var knownPending bool
	if valid {
		oldest, knownPending = tail.confirmPending(ctx, w.epoch.Namespace.Namespace, actors)
	}
	after, err := w.read(ctx)
	if err != nil || !w.currentFile(int64(len(raw))) || ctx.Err() != nil || events != after.Events-w.certified.Events {
		return dborderowner.ErrUnavailable
	}
	if !valid {
		w.failed.Store(true)
		return dborderowner.ErrUnavailable
	}
	observed := time.Now().UTC()
	if !knownPending || tail.requests != after.Requests-w.certified.Requests || tail.metadata != after.MetadataRequests-w.certified.MetadataRequests ||
		observed.Before(through) || (!oldest.IsZero() && observed.Sub(oldest) >= cnpgWriterGuardMaxExchange) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

type cnpgKindAuditHeartbeatOpening struct {
	raw      []byte
	resource string
	verb     string
}

type cnpgKindAuditHeartbeatTail struct {
	opened             map[string]cnpgKindAuditHeartbeatOpening
	requests, metadata uint64
	pending            int
}

func (w *CNPGKindAuditWindow) heartbeatTail(ctx context.Context, raw []byte, through time.Time) (cnpgKindAuditHeartbeatTail, bool) {
	tail := cnpgKindAuditHeartbeatTail{opened: make(map[string]cnpgKindAuditHeartbeatOpening)}
	namespace := w.epoch.Namespace.Namespace
	selector := cnpgNativeAuditSelector{namespace: namespace}
	for len(raw) > 0 && ctx.Err() == nil {
		line, rest, complete := bytes.Cut(raw, []byte{'\n'})
		raw = rest
		header, valid := readCNPGNativeAuditHeader(line)
		if !complete || !valid {
			return tail, false
		}
		if _, duplicate := w.certifiedIDs[header.id]; duplicate {
			return tail, false
		}
		body := jsonObject(line)
		var event cnpgNativeAuditCoverageEvent
		if header.level == "Metadata" {
			event, valid = cnpgSecretMetadataReceipt(header, body, namespace)
			valid = valid && !header.bodies
		} else {
			event, valid = cnpgNativeAuditCoverageReceipt(body, namespace, true)
		}
		if !valid {
			return tail, false
		}
		opening, exists := tail.opened[event.id]
		if event.opening {
			started := auditTime(body["requestReceivedTimestamp"])
			if exists || header.bodies || len(tail.opened)+len(w.certifiedIDs) == cnpgNativeAuditMaxExchanges ||
				started.IsZero() || started.Before(w.start) || started.After(through) || !started.Equal(auditTime(body["stageTimestamp"])) {
				return tail, false
			}
			tail.opened[event.id] = cnpgKindAuditHeartbeatOpening{raw: line, resource: event.resource, verb: header.verb}
			tail.pending++
			if header.level == "Metadata" {
				tail.metadata++
			} else {
				tail.requests++
			}
			continue
		}
		if opening.raw == nil || opening.resource != event.resource || opening.verb != header.verb {
			return tail, false
		}
		started, finished := selector.pairTimestamps(&cnpgNativeAuditExchange{received: opening.raw, completed: line, resource: event.resource})
		if started.IsZero() || started.Before(w.start) || finished.After(through) {
			return tail, false
		}
		tail.opened[event.id] = cnpgKindAuditHeartbeatOpening{}
		tail.pending--
	}
	return tail, ctx.Err() == nil
}

func (tail cnpgKindAuditHeartbeatTail) confirmPending(ctx context.Context, namespace string,
	actors func(context.Context) (writer, qualifier WriterIdentity, err error),
) (time.Time, bool) {
	var oldest time.Time
	if tail.pending == 0 {
		return oldest, true
	}
	if tail.pending > cnpgKindAuditHeartbeatPending || actors == nil {
		return oldest, false
	}
	pending := make(map[string]WriterIdentity, tail.pending)
	guardCount, qualifierCount := 0, 0
	for id, opening := range tail.opened {
		if opening.raw == nil {
			continue
		}
		event := jsonObject(opening.raw)
		actor, nonce, known := cnpgKindAuditHeartbeatProbe(event, id, namespace, opening.resource)
		started := auditTime(event["requestReceivedTimestamp"])
		if !known || pending[nonce] != (WriterIdentity{}) || time.Since(started) >= cnpgWriterGuardMaxExchange || ctx.Err() != nil {
			return oldest, false
		}
		pending[nonce] = actor
		if actor.Username == cnpgInstallationWriter {
			guardCount++
		} else {
			qualifierCount++
		}
		if oldest.IsZero() || started.Before(oldest) {
			oldest = started
		}
	}
	if guardCount > cnpgWriterGuardProbeCount || qualifierCount > 1 {
		return oldest, false
	}
	writer, qualifier, err := actors(ctx)
	if err != nil || ctx.Err() != nil {
		return oldest, false
	}
	for _, actor := range pending {
		want := writer
		if actor.Username == cnpgKindAuditQualifier {
			want = qualifier
		}
		if actor != want {
			return oldest, false
		}
	}
	return oldest, true
}

func cnpgKindAuditHeartbeatProbe(event map[string]any, id, namespace, resource string) (WriterIdentity, string, bool) {
	user, _ := event["user"].(map[string]any)
	name, _ := user["username"].(string)
	uid, _ := user["uid"].(string)
	var prefix string
	switch name {
	case cnpgInstallationWriter:
		prefix = cnpgCreateFieldManagerPrefix
	case cnpgKindAuditQualifier:
		prefix = "iori-db-qualify-v1-"
	default:
		return WriterIdentity{}, "", false
	}
	uri, _ := event["requestURI"].(string)
	manager, exact := strings.CutPrefix(uri, cnpgNativeAuditNamespacePath(namespace)+resource+"?dryRun=All&fieldManager="+prefix)
	nonce, strict := strings.CutSuffix(manager, "&fieldValidation=Strict")
	ref, _ := event["objectRef"].(map[string]any)
	_, hasStatus := event["responseStatus"]
	if event["level"] != "RequestResponse" || event["impersonatedUser"] != nil || hasStatus || !emptyString(ref["name"]) ||
		!emptyString(ref["uid"]) || !emptyString(ref["resourceVersion"]) || !exact || !strict || !jwsv1.ValidJTI(nonce) || nonce == id || !jwsv1.ValidJTI(uid) {
		return WriterIdentity{}, "", false
	}
	return WriterIdentity{Username: name, UID: uid}, nonce, true
}
