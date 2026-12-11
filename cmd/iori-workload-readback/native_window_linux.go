// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const nativeWindowPointLayout = "2006-01-02T15:04:05.000Z\n"

type nativeWindowNotice struct {
	Version                int       `json:"version"`
	NotBefore              time.Time `json:"notBefore"`
	ExpiresAt              time.Time `json:"expiresAt"`
	InstallationID         string    `json:"installationId"`
	AccountID              string    `json:"accountId"`
	ProjectID              string    `json:"projectId"`
	ApplicationID          string    `json:"applicationId"`
	EnvironmentID          string    `json:"environmentId"`
	SlotTargetID           string    `json:"slotTargetId"`
	TargetID               string    `json:"targetId"`
	ComponentID            string    `json:"componentId"`
	AssignmentGeneration   int64     `json:"assignmentGeneration"`
	SpecRevision           int64     `json:"specRevision"`
	ProtectedTargetsDigest string    `json:"protectedTargetsDigest"`
}

func newNativeWindowNotice(window workloadobservation.SnapshotWindow, sampler *workloadobservation.SnapshotSampler) nativeWindowNotice {
	scope := window.Scope()
	return nativeWindowNotice{Version: 1, NotBefore: window.NotBefore(), ExpiresAt: window.ExpiresAt().UTC(),
		InstallationID: sampler.Key.InstallationID, AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID,
		ApplicationID: scope.Address.ApplicationID, EnvironmentID: scope.Address.EnvironmentID,
		SlotTargetID: sampler.Key.TargetID, TargetID: sampler.EvidenceTarget, ComponentID: sampler.ComponentID,
		AssignmentGeneration: scope.AssignmentGeneration, SpecRevision: scope.SpecRevision, ProtectedTargetsDigest: scope.ProtectedTargetsDigest}
}

func checkNativeWindowPipes() error {
	for _, file := range []*os.File{os.Stdin, os.Stdout} {
		info, err := file.Stat()
		if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
			return errors.New("native workload observation window requires private stdin and stdout streams")
		}
	}
	return nil
}

func exchangeNativeWindow(ctx context.Context, input io.Reader, output io.Writer, notice nativeWindowNotice,
	finish func(context.Context, time.Time) (workloadobservation.SnapshotReceipt, error),
) error {
	ctx, cancel := context.WithDeadline(ctx, notice.ExpiresAt)
	defer cancel()

	type selection struct {
		at  time.Time
		err error
	}
	selected := make(chan selection, 1)
	// This command handles one window in a disposable process. The caller
	// cannot keep the observer alive by leaving an inherited stream open.
	go func() {
		if err := json.NewEncoder(output).Encode(notice); err != nil {
			selected <- selection{err: fmt.Errorf("write native workload observation window: %w", err)}
			return
		}
		raw, err := io.ReadAll(io.LimitReader(input, int64(len(nativeWindowPointLayout)+1)))
		if err != nil {
			selected <- selection{err: fmt.Errorf("read native workload observation point: %w", err)}
			return
		}
		at, err := time.Parse(nativeWindowPointLayout, string(raw))
		if err != nil || at.Unix() <= 0 || at.Format(nativeWindowPointLayout) != string(raw) {
			selected <- selection{err: errors.New("expected one UTC millisecond followed by a newline and EOF")}
			return
		}
		selected <- selection{at: at}
	}()

	var at time.Time
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for native workload observation point: %w", ctx.Err())
	case request := <-selected:
		if request.err != nil {
			return request.err
		}
		at = request.at
	}
	if ctx.Err() != nil || at.Before(notice.NotBefore) || !at.Before(notice.ExpiresAt) || at.After(time.Now()) {
		return errors.New("native workload observation point is outside its active window")
	}
	receipt, err := finish(ctx, at)
	if err != nil {
		return err
	}
	written := make(chan error, 1)
	go func() { written <- json.NewEncoder(output).Encode(receipt) }()
	select {
	case <-ctx.Done():
		return fmt.Errorf("write native workload snapshot receipt: %w", ctx.Err())
	case err := <-written:
		if err != nil {
			return fmt.Errorf("write native workload snapshot receipt: %w", err)
		}
		return nil
	}
}
