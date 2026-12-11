// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestExchangeNativeWindowPublishesAtTheSelectedMillisecond(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Millisecond)
	notice := nativeWindowNotice{Version: 1, NotBefore: at.Add(-time.Millisecond), ExpiresAt: at.Add(time.Second),
		InstallationID: "installation", TargetID: "owner", ComponentID: "web", AssignmentGeneration: 3, SpecRevision: 7}
	receipt := workloadobservation.SnapshotReceipt{SnapshotID: "snapshot", ObservedAt: at,
		InstallationID: notice.InstallationID, TargetID: notice.TargetID, ComponentID: notice.ComponentID,
		AssignmentGeneration: notice.AssignmentGeneration, SpecRevision: notice.SpecRevision}

	var output bytes.Buffer
	err := exchangeNativeWindow(t.Context(), strings.NewReader(at.Format(nativeWindowPointLayout)), &output, notice,
		func(ctx context.Context, selected time.Time) (workloadobservation.SnapshotReceipt, error) {
			deadline, ok := ctx.Deadline()
			if !selected.Equal(at) || !ok || !deadline.Equal(notice.ExpiresAt) {
				t.Fatalf("selected %s with deadline %s", selected, deadline)
			}
			return receipt, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(&output)
	var gotNotice nativeWindowNotice
	if err := decoder.Decode(&gotNotice); err != nil || gotNotice != notice {
		t.Fatalf("observation window = %+v, %v", gotNotice, err)
	}
	var gotReceipt workloadobservation.SnapshotReceipt
	if err := decoder.Decode(&gotReceipt); err != nil || gotReceipt.SnapshotID != receipt.SnapshotID || !gotReceipt.ObservedAt.Equal(at) {
		t.Fatalf("publication receipt = %+v, %v", gotReceipt, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected extra frame: %v", err)
	}
}

func TestExchangeNativeWindowRejectsUnusableSelection(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Millisecond)
	notice := nativeWindowNotice{NotBefore: at, ExpiresAt: at.Add(time.Second)}
	line := at.Format(nativeWindowPointLayout)
	for name, input := range map[string]string{
		"empty stream":     "",
		"missing newline":  strings.TrimSuffix(line, "\n"),
		"extra command":    line + line,
		"ambiguous offset": strings.Replace(line, "Z", "+00:00", 1),
		"decimal comma":    strings.Replace(line, ".", ",", 1),
		"submillisecond":   strings.Replace(line, "Z", "1Z", 1),
		"before window":    at.Add(-time.Millisecond).Format(nativeWindowPointLayout),
		"after window":     notice.ExpiresAt.Format(nativeWindowPointLayout),
		"future point":     at.Add(750 * time.Millisecond).Format(nativeWindowPointLayout),
	} {
		t.Run(name, func(t *testing.T) {
			err := exchangeNativeWindow(t.Context(), strings.NewReader(input), io.Discard, notice,
				func(context.Context, time.Time) (workloadobservation.SnapshotReceipt, error) {
					t.Fatal("unusable selection reached the publisher")
					return workloadobservation.SnapshotReceipt{}, nil
				})
			if err == nil {
				t.Fatal("unusable selection was accepted")
			}
		})
	}
}

func TestExchangeNativeWindowExpiresWhileWaitingForInput(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	at := time.Now().UTC().Truncate(time.Millisecond)
	notice := nativeWindowNotice{NotBefore: at, ExpiresAt: at.Add(30 * time.Millisecond)}
	go func() {
		// A complete timestamp without EOF is still an unfinished frame.
		_, _ = io.WriteString(writer, at.Format(nativeWindowPointLayout))
	}()
	err := exchangeNativeWindow(t.Context(), reader, io.Discard, notice,
		func(context.Context, time.Time) (workloadobservation.SnapshotReceipt, error) {
			t.Fatal("idle caller reached the publisher")
			return workloadobservation.SnapshotReceipt{}, nil
		})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle caller got %v", err)
	}
}

func TestExchangeNativeWindowExpiresWithBlockedOutput(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	at := time.Now().UTC().Truncate(time.Millisecond)
	notice := nativeWindowNotice{NotBefore: at, ExpiresAt: at.Add(30 * time.Millisecond)}
	err := exchangeNativeWindow(t.Context(), strings.NewReader(at.Format(nativeWindowPointLayout)), writer, notice,
		func(context.Context, time.Time) (workloadobservation.SnapshotReceipt, error) {
			t.Fatal("unacknowledged window reached the publisher")
			return workloadobservation.SnapshotReceipt{}, nil
		})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked output got %v", err)
	}
}
