// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestWorkloadProjectionMetadataRequiresItsWholeRequestWindow(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(*workloadMetadataFixture)
		want      []string
		wantErr   error
		confirmed bool
	}{
		{name: "both independent halves and stable ACL",
			want:      []string{"begin", "plan-1", "claim-acl", "iam", "journal", "native", "journal", "advance", "plan-5", "iam", "journal", "seal", "journal"},
			confirmed: true},
		{name: "missing independent physical profile", edit: func(f *workloadMetadataFixture) { f.live = nil },
			want: []string{"begin", "plan-1"}},
		{name: "projection reservation unavailable", edit: func(f *workloadMetadataFixture) { f.claimErr = ErrProjectionUnavailable },
			want: []string{"begin", "plan-1", "claim-acl"}, wantErr: ErrProjectionUnavailable},
		{name: "missing native policy", edit: func(f *workloadMetadataFixture) { f.native.policy = "" },
			want: []string{"begin", "plan-1", "claim-acl", "iam", "journal", "native"}, wantErr: ErrProjectionNotReady},
		{name: "ACL transition unavailable", edit: func(f *workloadMetadataFixture) { f.advanceErr = ErrProjectionUnavailable },
			want: []string{"begin", "plan-1", "claim-acl", "iam", "journal", "native", "journal", "advance"}, wantErr: ErrProjectionUnavailable},
		{name: "runtime access revoked after ACL", edit: func(f *workloadMetadataFixture) { f.denyIAMRead = 2 },
			want: []string{"begin", "plan-1", "claim-acl", "iam", "journal", "native", "journal", "advance", "plan-5", "iam"}},
		{name: "applied head changes during seal", edit: func(f *workloadMetadataFixture) {
			f.onSeal = func() { f.journal.revision.Number++ }
		}, want: []string{"begin", "plan-1", "claim-acl", "iam", "journal", "native", "journal", "advance", "plan-5", "iam", "journal", "seal", "journal"},
			wantErr: ErrProjectionNotReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkloadMetadataFixture(t)
			f.targetErr = errors.New("legacy target reader unavailable")
			if tc.edit != nil {
				tc.edit(f)
			}
			reader, err := NewWorkloadReaderWithProjectionMetadata(f.reader.slot, f.reader.applied, f, f, nil)
			if err != nil {
				t.Fatal(err)
			}
			projection, err := reader.ReadWorkloadProjection(t.Context(), f.query)
			if !errors.Is(err, tc.wantErr) || (projection != nil) != tc.confirmed || !slices.Equal(f.steps, tc.want) {
				t.Fatalf("metadata Projection confirmed=%t, err=%v, trace=%v, want %v", projection != nil, err, f.steps, tc.want)
			}
			wantProfiles := 1
			if slices.Contains(tc.want, "plan-5") {
				wantProfiles = 2
			}
			if len(f.plansRead) != 0 || len(f.profilesRead) != wantProfiles {
				t.Fatalf("legacy Plan reads=%d, independent Profile reads=%d", len(f.plansRead), len(f.profilesRead))
			}
			if projection != nil && (projection.Query != f.query || projection.Expected != projection.Applied ||
				projection.Applied.Revision != "5" || projection.Applied.Digest != f.journal.revision.Digest || len(f.fencesRead) != 2) {
				t.Fatalf("confirmed projection differed from the exact native result: %+v", projection)
			}
		})
	}
}

func TestProjectionMetadataProposalInventoryMismatchRequiresSignedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing bool
		planErr error
		want    error
	}{
		{name: "independently confirmed absence", missing: true},
		{name: "signed plan disagrees", want: ErrProjectionUnavailable},
		{name: "signed read incomplete", planErr: context.DeadlineExceeded, want: ErrProjectionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkloadMetadataFixture(t)
			f.missingOpeningPlan, f.openingPlanErr = tc.missing, tc.planErr
			proposal := projectionProfileProposalTestFunc(func(_ context.Context, query effectreadback.WorkloadProfileQuery, digest string) (*effectreadback.WorkloadPlan, error) {
				if digest != f.query.FenceInventoryDigest || query.Scope != f.approved.Scope || query.ProfileID != f.reader.slot.pin.ProfileID {
					t.Errorf("proposal escaped the signed Projection Metadata scope")
				}
				return nil, effectreadback.ErrWorkloadProfileProposalInventoryMismatch
			})
			reader, err := NewWorkloadReaderWithProjectionMetadata(f.reader.slot, f.reader.applied, f, f, proposal)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reader.ReadWorkloadProjection(t.Context(), f.query)
			if result != nil || !errors.Is(err, tc.want) || !slices.Equal(f.steps, []string{"begin", "plan-1"}) || len(f.profilesRead) != 0 {
				t.Fatalf("result=%+v error=%v steps=%v ordinary profiles=%d", result, err, f.steps, len(f.profilesRead))
			}
		})
	}
}

type projectionProfileProposalTestFunc func(context.Context, effectreadback.WorkloadProfileQuery, string) (*effectreadback.WorkloadPlan, error)

func (f projectionProfileProposalTestFunc) ReadWorkloadProfileProposal(ctx context.Context, q effectreadback.WorkloadProfileQuery, digest string) (*effectreadback.WorkloadPlan, error) {
	return f(ctx, q, digest)
}

func TestProjectionMetadataHalfTimingSeparatesPlanAndProfile(t *testing.T) {
	var output bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(prior) })
	f := newWorkloadMetadataFixture(t)
	f.closingPlanErr = errors.Join(context.DeadlineExceeded, errors.New("private-plan-upstream-error"))
	reader, err := NewWorkloadReaderWithProjectionMetadata(f.reader.slot, f.reader.applied, f, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := reader.ReadWorkloadProjection(t.Context(), f.query)
	if result != nil || !errors.Is(err, ErrProjectionUnavailable) || !slices.Equal(f.steps,
		[]string{"begin", "plan-1", "claim-acl", "iam", "journal", "native", "journal", "advance", "plan-5"}) {
		t.Fatal("timing changed the failed closing read")
	}
	if strings.Contains(output.String(), "private-plan-upstream-error") || strings.Contains(output.String(), f.query.MaterialDigest) ||
		strings.Contains(output.String(), "signed-close") {
		t.Fatal("diagnostic disclosed protected request or dependency detail")
	}
	var halves []map[string]any
	decoder := json.NewDecoder(&output)
	for decoder.More() {
		var row map[string]any
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row[slog.MessageKey] == "Iori projection metadata half timing" {
			halves = append(halves, row)
		}
	}
	if len(halves) != 2 || halves[0]["phase"] != "opening" || halves[0]["plan_outcome"] != "ok" || halves[0]["profile_outcome"] != "ok" ||
		halves[1]["phase"] != "closing" || halves[1]["plan_outcome"] != "deadline" ||
		(halves[1]["profile_outcome"] != "ok" && halves[1]["profile_outcome"] != "canceled") {
		t.Fatal("expected one bounded timing record for each Plan/Profile half")
	}
	for _, row := range halves {
		if len(row) != 12 {
			t.Fatal("unexpected diagnostic fields")
		}
		for _, field := range []string{"elapsed_ms", "remaining_at_start_ms", "remaining_ms", "plan_ms", "profile_ms"} {
			if ms, ok := row[field].(float64); !ok || ms < 0 || ms > 60_000 {
				t.Fatalf("invalid timing field %s", field)
			}
		}
	}
}

type workloadMetadataFixture struct {
	*workloadDeploymentFixture
	t                    *testing.T
	deadline             time.Time
	querySent            workloadobservation.ProjectionMetadataQuery
	applied              workloadobservation.ProjectionMetadataAppliedACL
	claimErr, advanceErr error
	closingPlanErr       error
	openingPlanErr       error
	missingOpeningPlan   bool
	onSeal               func()
	openingHeadObserved  bool
	openingHead          func(context.Context, ProjectionKey) (Revision, error)
}

func newWorkloadMetadataFixture(t *testing.T) *workloadMetadataFixture {
	return &workloadMetadataFixture{workloadDeploymentFixture: newWorkloadDeploymentFixture(t), t: t, deadline: time.Now().Add(time.Second)}
}

// The prefetched head is recorded separately so tests can require the order
// of the remaining steps without ordering the two independent reads.
func (f *workloadMetadataFixture) ReadAppliedWithoutLocalFlush(ctx context.Context, key ProjectionKey) (Revision, error) {
	f.openingHeadObserved = true
	if f.openingHead != nil {
		return f.openingHead(ctx, key)
	}
	return f.journal.ReadApplied(ctx, key)
}

func (f *workloadMetadataFixture) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	f.steps = append(f.steps, "journal")
	return f.journal.ReadApplied(ctx, key)
}

type openingBindingAuthorityFunc func(context.Context, vaultgrant.RuntimeBindingRequest) (bool, error)

func (f openingBindingAuthorityFunc) AuthorizeRuntimeBindings(ctx context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
	return f(ctx, request)
}

func TestProjectionMetadataOpeningJournalOverlapsAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		allowed, releasePassiveHead bool
	}{
		{name: "authorized", allowed: true, releasePassiveHead: true},
		{name: "authorized with passive read waiting for WAL", allowed: true},
		{name: "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWorkloadMetadataFixture(t)
				f.reader.applied.journal = f
				started, mayComplete, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
				f.openingHead = func(ctx context.Context, key ProjectionKey) (Revision, error) {
					defer close(finished)
					close(started)
					select {
					case <-mayComplete:
						return f.journal.revision, nil
					case <-ctx.Done():
						return Revision{}, ctx.Err()
					}
				}
				base := f.reader.slot.bindings
				f.reader.slot.bindings = openingBindingAuthorityFunc(func(ctx context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
					if len(f.requests) != 0 {
						return base.AuthorizeRuntimeBindings(ctx, request)
					}
					select {
					case <-started:
					case <-ctx.Done():
						return false, errors.New("opening head was not started concurrently")
					}
					if !tc.allowed {
						return false, nil
					}
					if tc.releasePassiveHead {
						close(mayComplete)
						synctest.Wait()
					}
					return base.AuthorizeRuntimeBindings(ctx, request)
				})
				reader, err := NewWorkloadReaderWithProjectionMetadata(f.reader.slot, f.reader.applied, f, f, nil)
				if err != nil {
					t.Fatal(err)
				}
				result, err := reader.ReadWorkloadProjection(t.Context(), f.query)
				if err != nil || (result != nil) != tc.allowed {
					t.Fatalf("projection present=%t, error=%v, allowed=%t", result != nil, err, tc.allowed)
				}
				select {
				case <-finished:
				default:
					t.Fatal("projection returned before the prefetched journal read stopped")
				}
				if !f.openingHeadObserved || slices.Contains(f.steps, "journal") != tc.allowed ||
					slices.Contains(f.steps, "native") != tc.allowed || slices.Contains(f.steps, "seal") != tc.allowed {
					t.Fatalf("denial or allowance reached incorrect stages: %v", f.steps)
				}
				if tc.allowed {
					ordinaryHead := slices.Contains(f.steps[:slices.Index(f.steps, "native")], "journal")
					if ordinaryHead == tc.releasePassiveHead {
						t.Fatalf("opening head did not follow the expected reuse or fallback: %v", f.steps)
					}
				}
			})
		})
	}
}

func (f *workloadMetadataFixture) Begin(_ context.Context, q workloadobservation.ProjectionMetadataQuery) (ProjectionMetadataWindow, error) {
	f.steps = append(f.steps, "begin")
	f.querySent = q
	want := f.query
	if q.Scope != want.Scope || q.Vault != workloadobservation.ProjectionMetadataVault(want.Vault) ||
		q.FenceTargetID != want.FenceTargetID || q.ProtectedTargetsDigest != want.ProtectedTargetsDigest ||
		q.FenceInventoryDigest != want.FenceInventoryDigest || q.MaterialDigest != want.MaterialDigest || q.ACLDigest != want.ACLDigest ||
		q.VaultAudience != want.VaultAudience || q.ServiceAccountID != want.ServiceAccountID || q.ClientID != want.ClientID {
		f.t.Error("Begin omitted fields from the legacy query")
	}
	return f, nil
}

func (f *workloadMetadataFixture) Deadline() time.Time { return f.deadline }

func (f *workloadMetadataFixture) Target() workloadobservation.ObservationTarget {
	pin := f.reader.slot.pin
	return workloadobservation.ObservationTarget{Scope: f.approved.Scope, ClusterID: pin.ClusterID, ComponentID: pin.ComponentID,
		WorkloadTargetID: pin.TargetID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest}
}

func (*workloadMetadataFixture) PlanOpenings() (string, workloadobservation.ProjectionMetadataOpenings) {
	return "challenge", workloadobservation.ProjectionMetadataOpenings{CloseHandle: "signed-close"}
}

func (f *workloadMetadataFixture) ReadProjectionMetadata(ctx context.Context, query workloadobservation.ProjectionMetadataQuery,
	challenge string, signed workloadobservation.ProjectionMetadataOpenings, start uint16, predecessors []workloadobservation.ObservationOutcome,
) (*scopedplan.Readback, error) {
	deadline, _ := ctx.Deadline()
	if query != f.querySent || challenge != "challenge" || signed.CloseHandle != "signed-close" || !deadline.Equal(f.deadline) {
		f.t.Error("Plan read escaped the request window")
	}
	switch start {
	case 1:
		f.steps = append(f.steps, "plan-1")
		if len(predecessors) != 0 {
			f.t.Error("first Plan unexpectedly has a predecessor")
		}
		if f.openingPlanErr != nil || f.missingOpeningPlan {
			return nil, f.openingPlanErr
		}
	case 5:
		f.steps = append(f.steps, "plan-5")
		if len(predecessors) != 1 || predecessors[0].Receipt != "accepted-acl" {
			f.t.Error("second Plan did not use the exact ACL confirmation")
		}
		if f.closingPlanErr != nil {
			return nil, f.closingPlanErr
		}
	default:
		return nil, ErrProjectionUnavailable
	}
	result := &scopedplan.Readback{Plan: f.approved}
	for step := start; step < start+3; step++ {
		result.Outcomes = append(result.Outcomes, workloadobservation.ObservationOutcome{Claim: walauthority.ObservationClaim{Step: step}})
	}
	return result, nil
}

func (f *workloadMetadataFixture) ClaimACL(_ context.Context, prior workloadobservation.ObservationOutcome) (ProjectionMetadataACLClaim, error) {
	f.steps = append(f.steps, "claim-acl")
	if prior.Claim.Step != 3 || len(f.profilesRead) != 1 || len(f.fencesRead) != 0 {
		f.t.Error("ACL claimed outside the opening Plan and physical Profile bracket")
	}
	return f, f.claimErr
}

func (f *workloadMetadataFixture) Advance(_ context.Context, applied workloadobservation.ProjectionMetadataAppliedACL) (workloadobservation.ObservationOutcome, error) {
	f.steps = append(f.steps, "advance")
	f.applied = applied
	if applied.Revision != "5" || applied.Digest != f.journal.revision.Digest || len(f.fencesRead) != 1 {
		f.t.Error("Advance omitted the exact applied ACL observation with opening active check")
	}
	return workloadobservation.ObservationOutcome{Receipt: "accepted-acl", Claim: walauthority.ObservationClaim{Step: 4}}, f.advanceErr
}

func (f *workloadMetadataFixture) Seal(_ context.Context, applied workloadobservation.ProjectionMetadataAppliedACL,
	outcomes []workloadobservation.ObservationOutcome,
) error {
	f.steps = append(f.steps, "seal")
	if applied != f.applied || len(outcomes) != 7 || len(f.fencesRead) != 2 || len(f.profilesRead) != 2 {
		f.t.Error("Seal omitted part of the rechecked Deployment")
	}
	for i, outcome := range outcomes {
		if outcome.Claim.Step != uint16(i+1) {
			f.t.Error("Seal changed receipt order")
		}
	}
	if f.onSeal != nil {
		f.onSeal()
	}
	return nil
}
