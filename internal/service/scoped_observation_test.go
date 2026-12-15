// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestScopedWorkloadObservationAndGetTargetPreserveTheQuotaBoundary(t *testing.T) {
	fixture, controller, expected, ctx := scopedControllerFixture(t)
	if err := controller.ConfirmScopedWorkloadObservation(ctx, expected); err != nil {
		t.Fatal(err)
	}
	scoped := []string{"check", "assignment", "project", "registration", "placement", "registration", "check", "project", "assignment"}
	if !slices.Equal(fixture.calls, scoped) {
		t.Fatalf("unexpected scoped admission: %v", fixture.calls)
	}
	fixture.calls = nil
	if target, err := controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: expected.Address.EnvironmentID}); err != nil ||
		target.GetPlanState() != "usable" || target.GetTarget().GetGeneration() != expected.AssignmentGeneration {
		t.Fatalf("ordinary GetTarget failed: %v", err)
	}
	ordinary := []string{"check", "environment", "assignment", "project", "registration", "check", "quota", "placement", "registration", "check", "project", "assignment"}
	if !slices.Equal(fixture.calls, ordinary) {
		t.Fatalf("ordinary admission or quota order changed: %v", fixture.calls)
	}
}

func TestGetTargetRequiresLiveProjectPermissionBeforePlanning(t *testing.T) {
	fixture, controller, expected, ctx := scopedControllerFixture(t)
	fixture.denyProject = true
	target, err := controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: expected.Address.EnvironmentID})
	if target != nil || status.Code(err) != codes.NotFound {
		t.Fatalf("Project denial disclosed a target or returned the wrong status: %v, %v", target, err)
	}
	want := []string{"check", "environment", "assignment", "project"}
	if !slices.Equal(fixture.calls, want) {
		t.Fatalf("Project denial did not stop discovery before planning: %v, want %v", fixture.calls, want)
	}
}

func TestControllerTargetRechecksLiveRegistrationPermissionAndAssignment(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		name := "GetTarget"
		opening := []string{"check", "environment", "assignment", "project", "registration", "check", "quota", "placement"}
		if scoped {
			name = "ConfirmScopedWorkloadObservation"
			opening = []string{"check", "assignment", "project", "registration", "placement"}
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				configure func(*scopedControllerTestFixture)
				closing   []string
				want      codes.Code
				source    apierror.DependencySource
			}{
				{"withdrawn registration during unavailable placement", func(f *scopedControllerTestFixture) {
					f.withdrawAfterPlan = true
					f.placementErr = errors.New("placement unavailable")
				}, []string{"registration"}, codes.NotFound, ""},
				{"uncertain registration", func(f *scopedControllerTestFixture) {
					f.lateRegistrationErr = apierror.DependencyFor(apierror.SourceKaname, access.ErrUnavailable)
				}, []string{"registration"}, codes.Unavailable, apierror.SourceKaname},
				{"permission withdrawn during unavailable placement", func(f *scopedControllerTestFixture) {
					f.denyAfterPlan = true
					f.placementErr = errors.New("placement unavailable")
				}, []string{"registration", "check"}, codes.NotFound, ""},
				{"Project permission withdrawn during available placement", func(f *scopedControllerTestFixture) {
					f.onPlan = func() { f.denyProject = true }
				}, []string{"registration", "check", "project"}, codes.NotFound, ""},
				{"credential revoked", func(f *scopedControllerTestFixture) {
					f.lateCheckErr = access.ErrUnauthenticated
				}, []string{"registration", "check"}, codes.Unauthenticated, ""},
				{"permission check unavailable", func(f *scopedControllerTestFixture) {
					f.lateCheckErr = access.ErrUnavailable
				}, []string{"registration", "check"}, codes.Unavailable, apierror.SourceKaname},
				{"uncertain placement after successful late authorization", func(f *scopedControllerTestFixture) {
					f.placementErr = errors.New("placement unavailable")
				}, []string{"registration", "check", "project"}, codes.Unavailable, ""},
				{"Environment or Application unconfirmed in trailing snapshot", func(f *scopedControllerTestFixture) {
					f.onPlan = func() { f.assignmentErr = store.ErrNotFound }
				}, []string{"registration", "check", "project", "assignment"}, codes.NotFound, ""},
				{"trailing WAL confirmation unavailable", func(f *scopedControllerTestFixture) {
					f.onPlan = func() { f.assignmentErr = store.ErrWALAuthorityUnavailable }
				}, []string{"registration", "check", "project", "assignment"}, codes.Unavailable, apierror.SourceWALAuthority},
				{"trailing snapshot returned another scope", func(f *scopedControllerTestFixture) {
					f.changeClosingState = func(state *store.AssignmentState) { state.Address.ProjectID = "sibling-project" }
				}, []string{"registration", "check", "project", "assignment"}, codes.NotFound, ""},
				{"active assignment missing in trailing snapshot", func(f *scopedControllerTestFixture) {
					f.changeClosingState = func(state *store.AssignmentState) { state.Active = nil }
				}, []string{"registration", "check", "project", "assignment"}, codes.NotFound, ""},
				{"new pending generation in trailing snapshot", func(f *scopedControllerTestFixture) {
					f.changeClosingState = func(state *store.AssignmentState) {
						pending := *state.Latest
						pending.Generation++
						pending.ActivatedAt = nil
						state.Latest = &pending
					}
				}, []string{"registration", "check", "project", "assignment"}, codes.Unavailable, ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fixture, controller, expected, ctx := scopedControllerFixture(t)
					tc.configure(fixture)
					var err error
					if scoped {
						err = controller.ConfirmScopedWorkloadObservation(ctx, expected)
					} else {
						var target *ioriv1.ControllerTarget
						target, err = controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: expected.Address.EnvironmentID})
						if target != nil {
							t.Fatal("GetTarget returned data after its closing checks failed")
						}
					}
					if status.Code(err) != tc.want || apierror.SourceOf(err) != tc.source {
						t.Fatalf("unexpected status or dependency source: %v (%s)", err, apierror.SourceOf(err))
					}
					if want := slices.Concat(opening, tc.closing); !slices.Equal(fixture.calls, want) {
						t.Fatalf("unexpected admission sequence: %v, want %v", fixture.calls, want)
					}
				})
			}
		})
	}
}

func TestScopedWorkloadObservationUsesOnlyTheAuthorizedExactAddressForItsFirstSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*scopedControllerTestFixture, *ScopedWorkloadObservationTarget)
		want      codes.Code
		wantCalls []string
	}{
		{"another Project in the same Account", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.Address.ProjectID = "sibling-project"
		}, codes.NotFound, []string{"check", "assignment"}},
		{"another Application in the same Project", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.Address.ApplicationID = "iap-00000000000000012"
		}, codes.NotFound, []string{"check", "assignment"}},
		{"unconfirmed Environment or Application", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.assignmentErr = store.ErrNotFound
		}, codes.NotFound, []string{"check", "assignment"}},
		{"WAL unavailable", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.assignmentErr = store.ErrWALUnavailable
		}, codes.Unavailable, []string{"check", "assignment"}},
		{"initial IAM denial", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.denyInitial = true
		}, codes.NotFound, []string{"check"}},
		{"initial Project denial", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.denyProject = true
		}, codes.NotFound, []string{"check", "assignment", "project"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, controller, expected, ctx := scopedControllerFixture(t)
			tc.configure(fixture, &expected)
			err := controller.ConfirmScopedWorkloadObservation(ctx, expected)
			if status.Code(err) != tc.want || !slices.Equal(fixture.calls, tc.wantCalls) {
				t.Fatalf("wrong scoped admission result: %v, %v", err, fixture.calls)
			}
			if len(tc.wantCalls) > 1 && !slices.Equal(fixture.assignmentReads, []store.Address{expected.Address}) {
				t.Fatalf("assignment used a different address: %v", fixture.assignmentReads)
			}
		})
	}
}

func TestScopedWorkloadObservationRejectsAnUnverifiedPrivateIdentity(t *testing.T) {
	fixture, controller, expected, _ := scopedControllerFixture(t)
	for _, tc := range []struct {
		name, surface, subject, account string
		want                            codes.Code
	}{
		{"missing subject", privateControllerAudience, "", expected.Address.AccountID, codes.Unauthenticated},
		{"public surface", store.PublicAudience, fixture.actor.SubjectID, expected.Address.AccountID, codes.NotFound},
		{"another controller", privateControllerAudience, "service_account:other", expected.Address.AccountID, codes.NotFound},
		{"another account", privateControllerAudience, fixture.actor.SubjectID, "foreign", codes.NotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := fixture.actor
			actor.SubjectID, actor.AccountID = tc.subject, tc.account
			ctx := WithAttempt(t.Context(), actor, "scoped-request", "", tc.surface)
			if err := controller.ConfirmScopedWorkloadObservation(ctx, expected); status.Code(err) != tc.want || len(fixture.calls) != 0 {
				t.Fatalf("incorrect identity reached the target: %v, %v", err, fixture.calls)
			}
		})
	}
}

func TestScopedWorkloadObservationRechecksPlacementIAMAndExactBasis(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*scopedControllerTestFixture, *ScopedWorkloadObservationTarget)
		want      codes.Code
	}{
		{"generation", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.AssignmentGeneration++
		}, codes.NotFound},
		{"spec revision", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.SpecRevision++
		}, codes.NotFound},
		{"spec digest", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.SpecDigest = testScopedObservationDigest("b")
		}, codes.NotFound},
		{"normalization", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.NormalizationVersion++
		}, codes.NotFound},
		{"inventory digest", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.ProtectedTargetsDigest = testScopedObservationDigest("b")
		}, codes.NotFound},
		{"missing workload target", func(_ *scopedControllerTestFixture, expected *ScopedWorkloadObservationTarget) {
			expected.WorkloadTargetID = "other"
		}, codes.NotFound},
		{"trusted policy", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.state.TrustedBuild.Mode = "base"
		}, codes.NotFound},
		{"pending controller", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.state.Latest.ActivatedAt = nil
		}, codes.NotFound},
		{"outdated placement", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) { f.outdated = true }, codes.NotFound},
		{"unavailable placement", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.placementErr = errors.New("unavailable")
		}, codes.Unavailable},
		{"registration withdrawn during placement", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) { f.withdrawAfterPlan = true }, codes.NotFound},
		{"IAM denied during unavailable placement", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.placementErr = errors.New("unavailable")
			f.denyAfterPlan = true
		}, codes.NotFound},
		{"assignment changed during placement", func(f *scopedControllerTestFixture, _ *ScopedWorkloadObservationTarget) {
			f.onPlan = func() {
				replacement := *f.state.Latest
				replacement.Generation++
				f.state.Latest, f.state.Active = &replacement, &replacement
			}
		}, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, controller, expected, ctx := scopedControllerFixture(t)
			tc.configure(fixture, &expected)
			if err := controller.ConfirmScopedWorkloadObservation(ctx, expected); status.Code(err) != tc.want ||
				!slices.Contains(fixture.calls, "placement") || slices.Contains(fixture.calls, "quota") {
				t.Fatalf("wrong scoped admission or quota activity: %v, %v", err, fixture.calls)
			}
		})
	}
}

func testScopedObservationDigest(nibble string) string { return "sha256:" + strings.Repeat(nibble, 64) }

type scopedControllerTestFixture struct {
	Repository
	AssignmentRepository
	access.Authority
	t                                                       *testing.T
	actor                                                   access.Actor
	state                                                   store.AssignmentState
	calls                                                   []string
	assignmentReads                                         []store.Address
	assignmentErr                                           error
	planCalls                                               int
	onPlan                                                  func()
	placementErr                                            error
	lateCheckErr, lateRegistrationErr                       error
	changeClosingState                                      func(*store.AssignmentState)
	outdated, denyInitial, denyAfterPlan, withdrawAfterPlan bool
	denyProject                                             bool
}

func scopedControllerFixture(t *testing.T) (*scopedControllerTestFixture, *Controller, ScopedWorkloadObservationTarget, context.Context) {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}
	actor := access.Actor{SubjectID: "service_account:controller", ClientID: "reader", AccountID: address.AccountID}
	now := time.Now().UTC()
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "slot"}})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	record := &store.AssignmentRecord{Generation: 2, ControllerSubjectID: "controller", ActivatedAt: &now, Targets: targets, TargetsDigest: digest}
	snapshot := &store.Snapshot{Revision: 3, CreatedAt: now, NormalizationVersion: 1, Digest: testScopedObservationDigest("a"), Spec: []byte("{}")}
	fixture := &scopedControllerTestFixture{t: t, actor: actor, state: store.AssignmentState{
		Address: address, Latest: record, Active: record, Current: snapshot,
	}}
	svc := &Service{repo: fixture, registration: fixture, assignments: &assignments{repo: fixture, plans: fixture}, requestQuota: fixture.charge}
	expected := ScopedWorkloadObservationTarget{Address: address, ControllerID: "controller", WorkloadTargetID: "slot",
		AssignmentGeneration: 2, SpecRevision: 3, NormalizationVersion: 1, SpecDigest: snapshot.Digest,
		ProtectedTargetsDigest: digest, TrustedBuildDigest: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	return fixture, svc.Controller(fixture), expected, WithAttempt(t.Context(), actor, "scoped-request", "", privateControllerAudience)
}

func (f *scopedControllerTestFixture) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor != f.actor {
		f.t.Fatal("incorrect controller IAM actor")
	}
	if object == "project:"+f.state.Address.ProjectID && relation == "v_get" {
		f.calls = append(f.calls, "project")
		return !f.denyProject, nil
	}
	f.calls = append(f.calls, "check")
	if object != "iori_environment:"+f.state.Address.EnvironmentID || relation != readControllerTarget {
		f.t.Fatal("incorrect controller IAM request")
	}
	if f.planCalls > 0 && f.lateCheckErr != nil {
		return false, f.lateCheckErr
	}
	return !f.denyInitial && (!f.denyAfterPlan || f.planCalls == 0), nil
}

func (f *scopedControllerTestFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	f.calls = append(f.calls, "environment")
	if id != f.state.Address.EnvironmentID {
		f.t.Fatal("another environment reached the repository")
	}
	return store.Environment{Address: f.state.Address, Confirmed: true}, nil
}

func (f *scopedControllerTestFixture) Confirmed(_ context.Context, address store.Address) (bool, error) {
	f.calls = append(f.calls, "registration")
	if address != f.state.Address {
		f.t.Fatal("another environment reached the registration authority")
	}
	if f.planCalls > 0 && f.lateRegistrationErr != nil {
		return false, f.lateRegistrationErr
	}
	return !f.withdrawAfterPlan || f.planCalls == 0, nil
}

func (f *scopedControllerTestFixture) ReadAssignment(_ context.Context, address store.Address) (store.AssignmentState, error) {
	f.calls = append(f.calls, "assignment")
	f.assignmentReads = append(f.assignmentReads, address)
	if address != f.state.Address {
		return store.AssignmentState{}, store.ErrNotFound
	}
	state := f.state
	if f.planCalls > 0 && f.changeClosingState != nil {
		f.changeClosingState(&state)
	}
	return state, f.assignmentErr
}

func (f *scopedControllerTestFixture) PlanAssignment(_ context.Context, query AssignmentPlanQuery) (AssignmentPlan, error) {
	f.calls = append(f.calls, "placement")
	f.planCalls++
	record := f.state.Latest
	if query.Address != f.state.Address || query.ControllerSubjectID != record.ControllerSubjectID ||
		query.Generation != record.Generation || query.PinnedTargetsDigest != record.TargetsDigest ||
		query.Revision != f.state.Current.Revision {
		f.t.Fatal("placement did not receive the live assignment basis")
	}
	if f.onPlan != nil {
		f.onPlan()
	}
	return AssignmentPlan{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation,
		Revision: query.Revision, Targets: record.Targets, Outdated: f.outdated}, f.placementErr
}

func (f *scopedControllerTestFixture) charge(_ context.Context, subject string, address store.Address, mutation bool) (time.Duration, error) {
	f.calls = append(f.calls, "quota")
	if subject != f.actor.SubjectID || address != (store.Address{AccountID: f.state.Address.AccountID, ProjectID: f.state.Address.ProjectID}) || mutation {
		f.t.Fatal("ordinary quota scope changed")
	}
	return 0, nil
}
