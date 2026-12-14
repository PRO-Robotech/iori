// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedDeploymentGuardDriverReadbackOrder(t *testing.T) {
	for _, test := range []struct {
		name         string
		openErr      error
		readErr      error
		closeErr     error
		noApproval   bool
		moveTarget   bool
		wrongVersion bool
		newACL       bool
		cancelRead   bool
		expire       bool
		wantCalls    string
		wantVerdict  ScopedGuardVerdict
		wantErr      error
	}{
		{name: "confirmed", wantCalls: "open read close ", wantVerdict: ScopedGuardConfirmed},
		{name: "confirmed owner denial", readErr: ErrApprovalDenied, wantCalls: "open read ", wantVerdict: ScopedGuardDenied},
		{name: "uncertain owner decision", readErr: errors.Join(ErrApprovalDenied, ErrApprovalUnavailable), wantCalls: "open read ", wantErr: ErrApprovalUnavailable},
		{name: "missing positive owner result", noApproval: true, wantCalls: "open read ", wantErr: ErrApprovalUnavailable},
		{name: "cancellation overrides denial", cancelRead: true, readErr: ErrApprovalDenied, wantCalls: "open read ", wantErr: ErrApprovalUnavailable},
		{name: "expired proof", expire: true, wantErr: ErrApprovalUnavailable},
		{name: "opening CAS lost", openErr: walauthority.ErrObservationConflict, wantCalls: "open ", wantErr: ErrApprovalUnavailable},
		{name: "closing CAS lost despite mismatched ACL", closeErr: walauthority.ErrObservationConflict, newACL: true, wantCalls: "open read close ", wantErr: ErrApprovalUnavailable},
		{name: "closing target changed", moveTarget: true, wantCalls: "open read close ", wantVerdict: ScopedGuardDenied},
		{name: "same ACL digest at a different revision", newACL: true, wantCalls: "open read close ", wantVerdict: ScopedGuardDenied},
		{name: "same key at a different KV version", wrongVersion: true, wantCalls: "open read close ", wantVerdict: ScopedGuardDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, req := scopedGuardFixture()
			if test.expire {
				req.Deadline = req.StartedAt
			}
			proof := req.Approval.Query.MaterialDigest
			current := &DeliveryApproval{Approval: req.Approval, Bindings: []workloaddelivery.Binding{
				{Reference: req.Reference, Kind: "config", Key: req.Keys[0], FileName: "endpoint"},
			}}
			if test.wrongVersion {
				current.Bindings[0].Reference.Version = "18"
			}
			if test.newACL {
				current.Projection.Revision = "2"
			}
			if test.noApproval || test.readErr != nil {
				current = nil
			}
			outcomes := []workloadobservation.ObservationOutcome{{Receipt: "owner-receipt"}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls string
			coordinator := scopedDeploymentCoordinatorStub{
				begin: func(ctx context.Context, got workloadgrant.Request, digest string) (workloadobservation.GuardObservation, error) {
					calls += "open "
					deadline, ok := ctx.Deadline()
					if !reflect.DeepEqual(got, req) || digest != proof || !ok || !deadline.Equal(req.Deadline) {
						t.Fatal("opening request differs from the verified request or deadline")
					}
					return workloadobservation.GuardObservation{}, test.openErr
				},
				close: func(_ context.Context, got []workloadobservation.ObservationOutcome) (bool, error) {
					calls += "close "
					if !slices.Equal(got, outcomes) {
						t.Fatal("signed outcomes changed before closing")
					}
					return !test.moveTarget, test.closeErr
				},
			}
			observe := scopedDeploymentGuardDriver(coordinator,
				func(ctx context.Context, _ workloadobservation.GuardObservation, got workloadgrant.Request) (
					*DeliveryApproval, []workloadobservation.ObservationOutcome, error) {
					calls += "read "
					deadline, ok := ctx.Deadline()
					if !reflect.DeepEqual(got, req) || !ok || !deadline.Equal(req.Deadline) {
						t.Fatal("owner readback did not receive the verified request and deadline")
					}
					got.Keys[0] = "local-only"
					if test.cancelRead {
						cancel()
					}
					return current, outcomes, test.readErr
				})
			verdict, err := observe(ctx, req, proof)
			if verdict != test.wantVerdict || err != test.wantErr || calls != test.wantCalls || req.Keys[0] != "url" {
				t.Fatalf("unexpected verdict, calls or key mutation: verdict=%d, err=%v, calls=%q", verdict, err, calls)
			}
		})
	}
}

type scopedDeploymentCoordinatorStub struct {
	begin func(context.Context, workloadgrant.Request, string) (workloadobservation.GuardObservation, error)
	close func(context.Context, []workloadobservation.ObservationOutcome) (bool, error)
}

func (s scopedDeploymentCoordinatorStub) Begin(ctx context.Context, req workloadgrant.Request, proof string) (workloadobservation.GuardObservation, error) {
	return s.begin(ctx, req, proof)
}

func (s scopedDeploymentCoordinatorStub) SealAndCheckTarget(ctx context.Context, _ workloadobservation.GuardObservation, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
	return s.close(ctx, outcomes)
}
