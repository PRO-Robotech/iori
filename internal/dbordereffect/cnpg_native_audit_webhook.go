// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	CNPGNativeAuditWebhookPath  = "/internal/iori/v1/cnpg-native-audit-events"
	cnpgNativeAuditEventVersion = "audit.k8s.io/v1"
	cnpgNativeAuditMaxExchanges = 1 << 16
)

type cnpgNativeAuditCoverageStages struct {
	received, completed [sha256.Size]byte
}

type cnpgNativeAuditCoverageEvent struct {
	id, resource string
	opening      bool
	digest       [sha256.Size]byte
}

func (c *CNPGNativeAuditCoverage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !ownerhttp.MatchesKubernetesWebhookURL(r.URL, CNPGNativeAuditWebhookPath) {
		http.NotFound(w, r)
		return
	}
	if !c.cfg.Webhook.matches(r.TLS) {
		http.Error(w, "unverified audit peer", http.StatusForbidden)
		return
	}
	c.mu.Lock()
	if c.file == nil || c.failed {
		c.failed = true
		c.mu.Unlock()
		http.Error(w, "audit coverage unavailable", http.StatusServiceUnavailable)
		return
	}
	c.inFlight++
	c.mu.Unlock()

	event, valid := c.readWebhookEvent(w, r)
	c.mu.Lock()
	c.inFlight--
	if !valid || c.failed || !c.storeWebhookEvent(event) {
		c.failed = true
		c.mu.Unlock()
		http.Error(w, "audit coverage unavailable", http.StatusServiceUnavailable)
		return
	}
	c.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (c *CNPGNativeAuditCoverage) readWebhookEvent(w http.ResponseWriter, r *http.Request) (cnpgNativeAuditCoverageEvent, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		r.Header.Get("Content-Encoding") != "" || r.Method != http.MethodPost {
		return cnpgNativeAuditCoverageEvent{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), reviewTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewSize))
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return cnpgNativeAuditCoverageEvent{}, false
	}
	packet := jsonObject(raw)
	items, _ := packet["items"].([]any)
	if packet["apiVersion"] != cnpgNativeAuditEventVersion || packet["kind"] != "EventList" || len(items) != 1 {
		return cnpgNativeAuditCoverageEvent{}, false
	}
	event, _ := items[0].(map[string]any)
	receipt, ok := cnpgNativeAuditCoverageReceipt(event, c.cfg.Epoch.Namespace.Namespace, false)
	return receipt, ok && ctx.Err() == nil
}

// storeWebhookEvent runs under mu. Kubernetes can retry the same EventList
// after a lost HTTP acknowledgement.
func (c *CNPGNativeAuditCoverage) storeWebhookEvent(event cnpgNativeAuditCoverageEvent) bool {
	stages, present := c.receipts[event.id]
	if event.opening {
		if present {
			return stages.received == event.digest
		}
		if len(c.receipts) == cnpgNativeAuditMaxExchanges {
			return false
		}
		stages.received = event.digest
	} else {
		if !present {
			return false
		}
		if stages.completed != ([sha256.Size]byte{}) {
			return stages.completed == event.digest
		}
		stages.completed = event.digest
	}
	c.receipts[event.id] = stages
	return true
}

func cnpgNativeAuditCoverageReceipt(event map[string]any, namespace string, native bool) (cnpgNativeAuditCoverageEvent, bool) {
	var none cnpgNativeAuditCoverageEvent
	if native || event["apiVersion"] != nil || event["kind"] != nil {
		if event["apiVersion"] != cnpgNativeAuditEventVersion || event["kind"] != "Event" {
			return none, false
		}
	}
	id, _ := event["auditID"].(string)
	stage, _ := event["stage"].(string)
	uriText, _ := event["requestURI"].(string)
	uri, err := url.ParseRequestURI(uriText)
	if !jwsv1.ValidJTI(id) || event["verb"] != "create" || event["level"] != "RequestResponse" ||
		(stage != "RequestReceived" && stage != "ResponseComplete") || err != nil || uri.IsAbs() || uri.Host != "" {
		return none, false
	}
	resource, ok := strings.CutPrefix(uri.EscapedPath(), cnpgNativeAuditNamespacePath(namespace))
	if !ok || (resource != "clusters" && resource != "databases" && resource != "databaseroles") {
		return none, false
	}
	ref, _ := event["objectRef"].(map[string]any)
	annotations, _ := event["annotations"].(map[string]any)
	_, truncated := annotations["audit.k8s.io/truncated"]
	if truncated || ref["namespace"] != namespace || ref["apiGroup"] != cnpgGroup || ref["apiVersion"] != cnpgVersion ||
		ref["resource"] != resource || !emptyString(ref["subresource"]) {
		return none, false
	}
	opening := stage == "RequestReceived"
	if opening && (event["requestObject"] != nil || event["responseObject"] != nil || event["responseStatus"] != nil) {
		return none, false
	}
	// The standalone JSONL Event has TypeMeta. EventList items need not have it.
	// Hash all fields common to both representations and discard the bodies.
	delete(event, "apiVersion")
	delete(event, "kind")
	canonical, err := json.Marshal(event)
	defer clear(canonical)
	if err != nil {
		return none, false
	}
	return cnpgNativeAuditCoverageEvent{id: id, resource: resource, opening: opening, digest: sha256.Sum256(canonical)}, true
}

func (c *CNPGNativeAuditCoverage) matchesAuditFile(ctx context.Context, raw []byte, through time.Time) bool {
	return validateCNPGNativeAuditPairs(ctx, raw, c.cfg.Epoch.Namespace.Namespace, c.startedAt, through, len(c.receipts),
		func(event cnpgNativeAuditCoverageEvent) bool {
			stages, witnessed := c.receipts[event.id]
			if event.opening {
				return witnessed && event.digest == stages.received
			}
			return witnessed && event.digest == stages.completed
		})
}

// validateCNPGNativeAuditPairs checks the full JSONL stream, including all
// competing attempts. Each mode supplies its own independent witness.
func validateCNPGNativeAuditPairs(ctx context.Context, raw []byte, namespace string, start, through time.Time, count int,
	witness func(cnpgNativeAuditCoverageEvent) bool,
) bool {
	return validateCNPGMixedAuditPairs(ctx, raw, namespace, start, through, count, 0, witness)
}

func validateCNPGMixedAuditPairs(ctx context.Context, raw []byte, namespace string, start, through time.Time, count, metadataCount int,
	witness func(cnpgNativeAuditCoverageEvent) bool,
) bool {
	selector := cnpgNativeAuditSelector{namespace: namespace}
	seen := make(map[string][]byte, count+metadataCount)
	completed, metadataCompleted := 0, 0
	for len(raw) > 0 && ctx.Err() == nil {
		line, rest, newline := bytes.Cut(raw, []byte{'\n'})
		raw = rest
		header, valid := readCNPGNativeAuditHeader(line)
		if !newline || !valid || (header.level == "Metadata" && (metadataCount == 0 || header.bodies)) {
			return false
		}
		var event cnpgNativeAuditCoverageEvent
		if header.level == "Metadata" {
			event, valid = cnpgSecretMetadataReceipt(header, jsonObject(line), namespace)
		} else {
			event, valid = cnpgNativeAuditCoverageReceipt(jsonObject(line), selector.namespace, true)
		}
		if !valid || (witness != nil && !witness(event)) {
			return false
		}
		opening, inFile := seen[event.id]
		if event.opening {
			if inFile || len(seen) >= count+metadataCount {
				return false
			}
			seen[event.id] = line
			continue
		}
		if opening == nil {
			return false
		}
		started, finished := selector.pairTimestamps(&cnpgNativeAuditExchange{received: opening, completed: line, resource: event.resource})
		if started.IsZero() || started.Before(start) || finished.After(through) {
			return false
		}
		seen[event.id] = nil
		if header.level == "Metadata" {
			metadataCompleted++
		} else {
			completed++
		}
	}
	return ctx.Err() == nil && completed == count && metadataCompleted == metadataCount
}
