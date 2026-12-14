// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type terminalFenceAuditSourceFunc func(context.Context, string, string, string) ([]byte, error)

func (f terminalFenceAuditSourceFunc) ReadJobFenceCreateAudit(ctx context.Context, auditID, writer, writerUID string) ([]byte, error) {
	return f(ctx, auditID, writer, writerUID)
}

func TestObserveTerminalJobInventoryJoinsTheDurableFenceDispatch(t *testing.T) {
	const auditID = "a2373339-0c4d-42b6-8ef2-eeb0daf7d692"
	const writer = "system:serviceaccount:iori:job-writer"
	const writerUID = "c2edf026-db90-41d5-9390-7f1bb591dd14"
	const webhook = "account.jobs.iori.example"
	const candidateUID = "b93474e0-51a7-4ecc-bcf7-41673f908747"
	for _, test := range []struct {
		name        string
		changeClaim func(*terminalLineageFixture)
		changeAudit func(map[string]any)
		wantReads   int
		deny        bool
		wantResult  kubeobserve.JobFenceCreateAuditResult
	}{
		{name: "retained run won the audited CREATE race", wantReads: 1, wantResult: kubeobserve.JobFenceCreateCollision},
		{name: "run was bound before exact fence admission denial", wantReads: 1, deny: true, wantResult: kubeobserve.JobFenceCreateDeniedRetainedRun},
		{name: "historical boolean claim has no audit identity", changeClaim: func(f *terminalLineageFixture) {
			f.entry.FenceDispatch = jobledger.FenceDispatch{}
		}},
		{name: "audit belongs to another dispatch", changeAudit: func(event map[string]any) {
			event["auditID"] = candidateUID
		}, wantReads: 1},
		{name: "retained-run denial belongs to a previous dispatch", deny: true, changeAudit: func(event map[string]any) {
			event["auditID"] = candidateUID
		}, wantReads: 1},
		{name: "audit reports timeout rather than native collision", changeAudit: func(event map[string]any) {
			event["responseStatus"] = map[string]any{"code": http.StatusGatewayTimeout}
		}, wantReads: 1},
		{name: "durable dispatch changed before final read", changeClaim: func(f *terminalLineageFixture) {
			changed := f.entry
			changed.FenceDispatch.AuditID = candidateUID
			f.closingEntry = &changed
		}, wantReads: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, runtime := terminalInventoryFixture(t)
			ticket := f.entry.Ticket
			gate := jobledger.Gate{Scope: ticket.Scope, Pair: ticket.Pair, ControllerID: ticket.ControllerID}
			gate.Pair.Generation++
			f.entry.FenceClaimed = true
			f.entry.FenceDispatch = jobledger.FenceDispatch{Gate: gate, AuditID: auditID}
			if test.changeClaim != nil {
				test.changeClaim(f)
			}
			inventoryPages(t, f, []inventoryPage{{version: "50", pods: [][]byte{f.podBody}}, {version: "54", pods: [][]byte{f.podBody}}})
			reads := 0
			image := "registry.example/ioritest/fence@sha256:" + strings.Repeat("d", 64)
			source := terminalFenceAuditSourceFunc(func(_ context.Context, gotID, gotWriter, gotUID string) ([]byte, error) {
				reads++
				if gotID != auditID || gotWriter != writer || gotUID != writerUID {
					t.Fatalf("queried the wrong dispatch or writer: %s %s %s", gotID, gotWriter, gotUID)
				}
				annotation := map[string]any{"namespace": ticket.Slot.Namespace, "namespaceUID": ticket.Slot.NamespaceUID,
					"name": ticket.Slot.Name, "fenceMarker": ticket.FenceMarker, "candidateUID": candidateUID,
					"sentinelImage": image, "matchLabels": runtime.Labels}
				annotationKey := kubeobserve.JobFenceCreateAuditAnnotation
				status := map[string]any{"code": http.StatusConflict, "status": "Failure", "reason": "AlreadyExists",
					"message": "jobs.batch \"" + ticket.Slot.Name + "\" already exists",
					"details": map[string]string{"group": "batch", "kind": "jobs", "name": ticket.Slot.Name}}
				if test.deny {
					annotationKey = kubeobserve.JobFenceCreateDenialAuditAnnotation
					annotation["retainedRunUID"] = f.job.UID
					status = map[string]any{"code": http.StatusForbidden, "status": "Failure", "reason": "Forbidden",
						"message": "admission webhook \"" + webhook + "\" denied the request: " + kubeobserve.JobFenceCreateRetainedRunDenialMessage}
				}
				event := map[string]any{
					"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete", "verb": "create",
					"auditID": auditID, "requestURI": "/apis/batch/v1/namespaces/" + ticket.Slot.Namespace + "/jobs",
					"requestReceivedTimestamp": "2026-12-13T03:00:00.123456Z", "stageTimestamp": "2026-12-13T03:00:00.234567Z",
					"user": map[string]string{"username": writer, "uid": writerUID},
					"objectRef": map[string]string{"resource": "jobs", "namespace": ticket.Slot.Namespace, "name": ticket.Slot.Name,
						"apiGroup": "batch", "apiVersion": "v1"},
					"annotations":    map[string]string{webhook + "/" + annotationKey: string(mustJSON(t, annotation))},
					"responseStatus": status,
				}
				if test.changeAudit != nil {
					test.changeAudit(event)
				}
				return mustJSON(t, event), nil
			})
			reader := f.readerWithFenceAudit(t, runtime, &TerminalJobFenceAuditConfig{
				Writer: writer, WriterUID: writerUID, WebhookName: webhook, SentinelImage: image, Source: source,
			})
			result, err := reader.ObserveInventory(t.Context(), ticket, f.entry.Object, f.job)
			if reads != test.wantReads {
				t.Fatalf("read audit %d times, want %d", reads, test.wantReads)
			}
			if test.wantResult != "" {
				if err != nil || result == nil || result.FenceDispatch == nil ||
					result.FenceDispatch.AuditID != auditID || result.FenceDispatch.Retained.UID != f.job.UID ||
					result.FenceDispatch.Result != test.wantResult {
					t.Fatalf("failed to confirm the durable dispatch: %+v, %v", result, err)
				}
				return
			}
			if result != nil || !errors.Is(err, jobledger.ErrUnavailable) {
				t.Fatalf("incomplete dispatch was accepted: %+v, %v", result, err)
			}
		})
	}
}
