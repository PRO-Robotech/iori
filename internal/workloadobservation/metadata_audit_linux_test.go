// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	auditFileUID        kubeobserve.UID = "7b993709-0bcf-49fb-9a87-e6e292ee6080"
	auditFileForeignUID kubeobserve.UID = "bc7686f6-0d3a-4efc-8b49-28f54f324f9c"
	auditFileWebhook                    = "validate.launcher.iori.example"
	auditFileNamespace                  = "account-a"
	auditFileCreator                    = "system:serviceaccount:kube-system:replicaset-controller"
)

func metadataAuditEvent(uid kubeobserve.UID) string {
	return fmt.Sprintf(` { "kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata",`+
		`"auditID":"34f954a8-e5e0-4aa0-989a-4368d3e90636","stage":"ResponseComplete","verb":"create",`+
		`"requestURI":"/api/v1/namespaces/account-a/pods?fieldManager=replicaset-controller",`+
		`"user":{"username":%q},"objectRef":{"resource":"pods","namespace":"account-a","apiVersion":"v1"},`+
		`"responseStatus":{"code":201},"requestReceivedTimestamp":"2026-12-05T12:00:00.000001Z",`+
		`"stageTimestamp":"2026-12-05T12:00:00.000002Z","annotations":{%q:%q} } `,
		auditFileCreator, auditFileWebhook+"/"+podshape.AuditAnnotationKeyForPod(string(uid)), "sha256:"+strings.Repeat("a", 64))
}

func writeMetadataAudit(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func metadataAuditFile(t *testing.T, path string) *MetadataAuditFile {
	t.Helper()
	audit, err := NewMetadataAuditFile(path, auditFileWebhook, auditFileNamespace, auditFileCreator)
	if err != nil {
		t.Fatal(err)
	}
	return audit
}

func metadataFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}

func TestMetadataAuditFileSelectsExactUIDAndPreservesRecord(t *testing.T) {
	path := filepath.Join(metadataFixtureDir(t), "active.jsonl")
	const unrelated = `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","verb":"get"}`
	foreign := strings.Replace(metadataAuditEvent(auditFileForeignUID), "34f954a8", "cdb4fa41", 1)
	legacy := strings.Replace(metadataAuditEvent(auditFileUID), podshape.AuditAnnotationKeyForPod(string(auditFileUID)), podshape.AuditAnnotationKey, 1)
	legacy = strings.Replace(legacy, "34f954a8", "30a4d6ef", 1)
	expected := strings.Replace(metadataAuditEvent(auditFileUID), "iori-pod-shape", `iori\u002dpod-shape`, 1)
	writeMetadataAudit(t, path, unrelated+"\n"+foreign+"\n"+legacy+"\n"+expected+"\n")
	audit := metadataAuditFile(t, path)
	got, err := audit.ReadPodCreateAudit(t.Context(), auditFileUID)
	if err != nil || string(got) != expected {
		t.Fatalf("audit record was not preserved: %v", err)
	}
	clear(got)
	got, err = audit.ReadPodCreateAudit(t.Context(), auditFileForeignUID)
	if err != nil || string(got) != foreign {
		t.Fatalf("audit record for the second UID was not preserved: %v", err)
	}
}

func TestMetadataAuditFileRejectsUnavailableEvidence(t *testing.T) {
	event := metadataAuditEvent(auditFileUID)
	key := auditFileWebhook + "/" + podshape.AuditAnnotationKeyForPod(string(auditFileUID))
	for _, test := range []struct{ name, data string }{
		{"legacy annotation only", strings.Replace(event, podshape.AuditAnnotationKeyForPod(string(auditFileUID)), podshape.AuditAnnotationKey, 1) + "\n"},
		{"foreign webhook", strings.Replace(event, auditFileWebhook, "foreign.example", 1) + "\n"},
		{"wrong stage", strings.Replace(event, "ResponseComplete", "RequestReceived", 1) + "\n"},
		{"wrong verb", strings.Replace(event, `"create"`, `"update"`, 1) + "\n"},
		{"wrong resource", strings.Replace(event, `"resource":"pods"`, `"resource":"services"`, 1) + "\n"},
		{"dry run", strings.Replace(event, "?fieldManager", "?%64ryRun=All&fieldManager", 1) + "\n"},
		{"foreign namespace", strings.ReplaceAll(event, auditFileNamespace, "account-b") + "\n"},
		{"foreign creator", strings.Replace(event, auditFileCreator, "controller-b", 1) + "\n"},
		{"different reference UID", strings.Replace(event, `"objectRef":{`, `"objectRef":{"uid":"`+string(auditFileForeignUID)+`",`, 1) + "\n"},
		{"failed create", strings.Replace(event, `"code":201`, `"code":403`, 1) + "\n"},
		{"non metadata", strings.Replace(event, `"Metadata"`, `"RequestResponse"`, 1) + "\n"},
		{"body present", strings.Replace(event, `"user":`, `"requestObject":{"secret":"opaque-test-value"},"user":`, 1) + "\n"},
		{"impersonated request", strings.Replace(event, `"user":`, `"impersonatedUser":{"username":"other"},"user":`, 1) + "\n"},
		{"invalid audit ID", strings.Replace(event, "34f954a8-e5e0-4aa0-989a-4368d3e90636", "opaque-test-value", 1) + "\n"},
		{"malformed scoped value", strings.Replace(event, "sha256:", "opaque-test-value:", 1) + "\n"},
		{"duplicate scoped key", strings.Replace(event, `"annotations":{`, fmt.Sprintf(`"annotations":{%q:null,`, key), 1) + "\n"},
		{"duplicate annotation object", strings.Replace(event, `"annotations":`, `"annotations":{},"annotations":`, 1) + "\n"},
		{"duplicate matching record", event + "\n" + event + "\n"},
		{"bounded record", strings.Repeat(" ", kubeobserve.MaxMetadataAuditEventBytes) + event + "\n"},
		{"incomplete tail", event + "\n{"},
		{"unterminated matching record", event},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(metadataFixtureDir(t), "active.jsonl")
			writeMetadataAudit(t, path, test.data)
			audit := metadataAuditFile(t, path)
			got, err := audit.ReadPodCreateAudit(t.Context(), auditFileUID)
			if got != nil || !errors.Is(err, ErrLaunchUnavailable) || strings.Contains(err.Error(), "opaque-test-value") {
				t.Fatalf("unavailable evidence escaped the source: %v", err)
			}
		})
	}
}

func TestMetadataAuditFileRequiresTrustedActivePath(t *testing.T) {
	root := metadataFixtureDir(t)
	path := filepath.Join(root, "active.jsonl")
	writeMetadataAudit(t, path, metadataAuditEvent(auditFileUID)+"\n")
	audit := metadataAuditFile(t, path)
	archived := filepath.Join(root, "archive.jsonl")
	if err := os.Rename(path, archived); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(archived, path); err != nil {
		t.Fatal(err)
	}
	if got, err := audit.ReadPodCreateAudit(t.Context(), auditFileUID); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
		t.Fatalf("rotation symlink was accepted: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeMetadataAudit(t, path, metadataAuditEvent(auditFileForeignUID)+"\n")
	if got, err := audit.ReadPodCreateAudit(t.Context(), auditFileUID); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
		t.Fatalf("evicted evidence was accepted: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := audit.ReadPodCreateAudit(ctx, auditFileForeignUID); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
		t.Fatalf("canceled lookup returned evidence: %v", err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if got, err := audit.ReadPodCreateAudit(t.Context(), auditFileForeignUID); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
		t.Fatalf("writable source was accepted after configuration: %v", err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMetadataAuditFile(path, auditFileWebhook, auditFileNamespace, auditFileCreator); err != nil {
		t.Fatalf("dedicated reader group was not accepted: %v", err)
	}
	if err := os.Truncate(path, maxMetadataAuditFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if got, err := audit.ReadPodCreateAudit(t.Context(), auditFileForeignUID); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
		t.Fatalf("oversized source was accepted: %v", err)
	}

	link := filepath.Join(root, "hardlink.jsonl")
	if err := os.Link(archived, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo.jsonl")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	directoryLink := filepath.Join(root, "symlink")
	if err := os.Symlink(root, directoryLink); err != nil {
		t.Fatal(err)
	}
	writeMetadataAudit(t, filepath.Join(root, "safe.jsonl"), metadataAuditEvent(auditFileUID)+"\n")
	writableDirectory := filepath.Join(root, "writable")
	if err := os.Mkdir(writableDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableDirectory, 0770); err != nil {
		t.Fatal(err)
	}
	writablePath := filepath.Join(writableDirectory, "active.jsonl")
	writeMetadataAudit(t, writablePath, metadataAuditEvent(auditFileUID)+"\n")
	for _, unsafePath := range []string{link, fifo, filepath.Join(directoryLink, "safe.jsonl"), writablePath, "relative.jsonl"} {
		if got, err := NewMetadataAuditFile(unsafePath, auditFileWebhook, auditFileNamespace, auditFileCreator); got != nil || !errors.Is(err, ErrLaunchUnavailable) {
			t.Fatalf("unsafe source path was accepted: %v", err)
		}
	}
}

func TestMetadataAuditFileAcceptsGrowthWithUnchangedPrefix(t *testing.T) {
	for _, test := range []struct {
		name          string
		rewritePrefix bool
		rotate        bool
		want          bool
	}{
		{name: "unrelated record appended", want: true},
		{name: "changed prefix and appended record", rewritePrefix: true},
		{name: "replaced with same prefix and appended record", rotate: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(metadataFixtureDir(t), "active.jsonl")
			record := metadataAuditEvent(auditFileUID)
			prefix := record + "\n"
			writeMetadataAudit(t, path, prefix)
			audit := metadataAuditFile(t, path)
			file, before, err := openMetadataAuditFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			got, err := audit.readRecord(t.Context(), file, auditFileUID)
			if err != nil || string(got) != record {
				t.Fatalf("capture original record: %v", err)
			}
			clear(got)
			digest := sha256.Sum256([]byte(prefix))
			if test.rotate {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				writeMetadataAudit(t, path, prefix)
			}
			if test.rewritePrefix {
				writeMetadataAudit(t, path, strings.Replace(prefix, "34f954a8", "cdb4fa41", 1))
			}
			suffix := strings.Replace(metadataAuditEvent(auditFileForeignUID), "34f954a8", "9d3ae34e", 1) + "\n"
			writer, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = writer.WriteString(suffix)
			if closeErr := writer.Close(); err != nil || closeErr != nil {
				t.Fatalf("append audit record: %v / %v", err, closeErr)
			}
			if confirmed := audit.confirmPrefix(t.Context(), before, digest[:]); confirmed != test.want {
				t.Fatalf("confirmed = %t, want %t", confirmed, test.want)
			}
		})
	}
}
