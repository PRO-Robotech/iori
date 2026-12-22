// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

const (
	resampleUser  = "user:usr0123456789abcdefg"
	resampleOther = "user:usr0123456789abcdefh"
)

func TestHumanCatalogResamplesAfterOtherSubjectsAndRevokesOldRules(t *testing.T) {
	for _, fenced := range []bool{false, true} {
		name := "pending snapshot changed"
		if fenced {
			name = "compiled projection changed behind fence"
		}
		t.Run(name, func(t *testing.T) {
			f := newHumanResampleFixture(t, resampleUser, resampleOther)
			key := f.catalog.Keys()[0]
			first := f.subjects[resampleUser]
			prior, err := f.writer.Reconcile(f.ctx, key)
			if err != nil || prior.Number != 1 || len(first.native.writes) != 1 {
				t.Fatalf("could not install prior policy: %+v, %v", prior, err)
			}
			oldPolicy := first.native.policy
			f.applies, f.fullReads = nil, nil
			first.pendingReads = 0

			wantApplies := []string{resampleOther, resampleUser}
			wantRevision := int64(2)
			if fenced {
				wantApplies = []string{resampleUser, resampleOther, resampleUser}
				wantRevision = 3
				first.pending = func(int) (bool, error) { return false, nil }
				f.beforeApply = func(got ProjectionKey) {
					if got != key {
						return
					}
					if !first.denied {
						first.denied = true
						return
					}
					if !first.journal.disabled || first.journal.pending || first.journal.revision.Number != 2 ||
						first.native.policy != oldPolicy || len(first.native.writes) != 1 {
						t.Fatal("first fence failed to disable the head without a native mutation")
					}
				}
			} else {
				first.pending = func(read int) (bool, error) {
					if read == 2 {
						first.denied = true
					}
					return read == 1, nil
				}
			}
			if err := f.writer.ReconcileCatalog(f.ctx, f.catalog); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.applies, wantApplies) {
				t.Fatalf("fence order = %v, want %v", f.applies, wantApplies)
			}
			wantReads := []string{resampleUser, resampleOther, resampleOther, resampleOther, resampleOther, resampleUser, resampleUser, resampleUser, resampleUser}
			if fenced {
				wantReads = append([]string{resampleUser}, wantReads...)
			}
			if !slices.Equal(f.fullReads, wantReads) || first.deniedPublishedReads < 9 {
				t.Fatalf("inventory and IAM were not rechecked: reads=%v, denied published candidates=%d", f.fullReads, first.deniedPublishedReads)
			}
			if first.journal.disabled || first.journal.pending || first.journal.revision.Number != wantRevision ||
				!slices.Equal(first.native.writes, []string{oldPolicy, "{\"path\":{}}"}) ||
				!slices.Equal(first.native.writeVersions, []int{-1, 1}) {
				t.Fatalf("unexpected WAL or ACL after retry: %+v, %v", first.journal, first.native.writes)
			}
		})
	}
}

func TestHumanCatalogDoesNotResampleUnprovenOutcomes(t *testing.T) {
	foreign := errors.New("pending_candidates_changed")
	for _, tc := range []struct {
		name      string
		configure func(*humanResampleFixture, *humanResampleSubject)
		wantErr   error
		wantStage string
		pending   bool
		disabled  bool
		fences    int
		writes    int
		reads     int
	}{
		{name: "repeated pending change", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.pending = func(read int) (bool, error) { return read%2 == 1, nil }
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=read_desired reason=pending_candidates_changed", reads: 4},
		{name: "repeated compiled change", configure: func(f *humanResampleFixture, s *humanResampleSubject) {
			f.beforeApply = func(ProjectionKey) { s.denied = !s.denied }
		}, wantErr: ErrProjectionUnchanged, wantStage: "stage=recheck_fenced_desired reason=compiled_projection_changed", fences: 2, reads: 8, disabled: true},
		{name: "fenced pending change", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.pending = func(read int) (bool, error) { return read < 4, nil }
		}, wantErr: ErrProjectionUnchanged, wantStage: "stage=recheck_fenced_desired reason=pending_candidates_changed", fences: 1, reads: 4, disabled: true},
		{name: "mismatched candidate binding", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.unboundAfter = 2
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=read_desired reason=pending_candidates_unbound", reads: 2},
		{name: "failed WAL settlement", configure: func(f *humanResampleFixture, s *humanResampleSubject) {
			f.beforeApply = func(ProjectionKey) { s.denied = true }
			s.journal.settlementErr = ErrProjectionUnavailable
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=recheck_fenced_desired: ", fences: 1, reads: 4, pending: true},
		{name: "joined unchanged error", configure: func(f *humanResampleFixture, s *humanResampleSubject) {
			f.beforeApply = func(ProjectionKey) { s.denied = true }
			s.journal.settlementErr = errors.Join(ErrProjectionUnchanged, ErrProjectionUnavailable)
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=recheck_fenced_desired: ", fences: 1, reads: 4, pending: true},
		{name: "settled native mutation", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.native.afterWrite = func() { s.denied = true }
		}, wantErr: ErrProjectionSettledWithoutProof, wantStage: "stage=recheck_desired_before_publish", fences: 1, writes: 1, reads: 8, disabled: true},
		{name: "uncertain native mutation", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.native.failWrite = true
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=write_policy", fences: 1, writes: 1, reads: 6, pending: true},
		{name: "published inventory changed", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.publishedChanged = true
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=read_desired reason=published_inventory_changed", reads: 2},
		{name: "missing published inventory", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.publishedMissing = true
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=read_desired: ", reads: 1},
		{name: "foreign error wrapping a reason", configure: func(_ *humanResampleFixture, s *humanResampleSubject) {
			s.candidateErr = errors.Join(foreign, pendingCandidatesChanged)
		}, wantErr: ErrProjectionUnavailable, wantStage: "stage=read_desired: ", reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHumanResampleFixture(t, resampleUser)
			s := f.subjects[resampleUser]
			tc.configure(f, s)
			err := f.writer.ReconcileCatalog(f.ctx, f.catalog)
			if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantStage) || errors.Is(err, foreign) ||
				len(f.applies) != tc.fences || len(s.native.writes) != tc.writes || s.pendingReads != tc.reads ||
				s.journal.pending != tc.pending || s.journal.disabled != tc.disabled {
				t.Fatalf("unexpected pass: err=%v, fences=%v, writes=%v, pending reads=%d, WAL=%+v",
					err, f.applies, s.native.writes, s.pendingReads, s.journal)
			}
		})
	}
}

func TestHumanCatalogSkipsDeferredResampleOnOtherFailureOrCancellation(t *testing.T) {
	for _, cancelPass := range []bool{false, true} {
		name := "another subject failed"
		if cancelPass {
			name = "context canceled"
		}
		t.Run(name, func(t *testing.T) {
			f := newHumanResampleFixture(t, resampleUser, resampleOther)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.ctx = ctx
			first, other := f.subjects[resampleUser], f.subjects[resampleOther]
			first.pending = func(read int) (bool, error) { return read == 1, nil }
			wantErr := error(ErrProjectionUnavailable)
			if cancelPass {
				wantErr = context.Canceled
				other.pending = func(int) (bool, error) {
					cancel()
					return true, nil
				}
			} else {
				other.candidateErr = errors.New("IAM unavailable")
			}
			err := f.writer.ReconcileCatalog(ctx, f.catalog)
			if !errors.Is(err, wantErr) || first.pendingReads != 2 || other.pendingReads != 1 || len(f.applies) != 0 ||
				len(first.native.writes) != 0 || len(other.native.writes) != 0 {
				t.Fatalf("context or hard failure did not stop the tail: %v, applies=%v, reads=%d,%d",
					err, f.applies, first.pendingReads, other.pendingReads)
			}
		})
	}
}

func TestHumanCatalogPendingSubjectDoesNotBlockAnotherSubjectsResample(t *testing.T) {
	f := newHumanResampleFixture(t, resampleUser, resampleOther)
	first, other := f.subjects[resampleUser], f.subjects[resampleOther]
	first.pending = func(read int) (bool, error) { return read == 1, nil }
	other.journal.pending = true
	err := f.writer.ReconcileCatalog(f.ctx, f.catalog)
	if !errors.Is(err, ErrProjectionPending) || !other.journal.pending || len(other.native.writes) != 0 ||
		!slices.Equal(f.applies, []string{resampleOther, resampleUser}) || len(first.native.writes) != 1 {
		t.Fatalf("unrelated pending attempt affected the resample: %v, applies=%v, writes=%d,%d",
			err, f.applies, len(first.native.writes), len(other.native.writes))
	}
}

func TestHumanCatalogSupersededCancellationDoesNotBlockAnotherSubjectsResample(t *testing.T) {
	f := newHumanResampleFixture(t, resampleUser, resampleOther)
	first, other := f.subjects[resampleUser], f.subjects[resampleOther]
	first.pending = func(read int) (bool, error) { return read == 1, nil }
	f.beforeApply = func(key ProjectionKey) {
		if key.SubjectID == resampleOther {
			other.denied = true
			other.journal.settlementErr = errReservationConflict
		}
	}
	err := f.writer.ReconcileCatalog(f.ctx, f.catalog)
	if !errors.Is(err, errReservationConflict) || !other.journal.pending || len(other.native.writes) != 0 ||
		!slices.Equal(f.applies, []string{resampleOther, resampleUser}) || len(first.native.writes) != 1 {
		t.Fatalf("superseded cancellation affected the resample: %v, applies=%v, writes=%d,%d",
			err, f.applies, len(first.native.writes), len(other.native.writes))
	}
}

func TestIndividualHumanReconcileDoesNotResample(t *testing.T) {
	f := newHumanResampleFixture(t, resampleUser)
	s := f.subjects[resampleUser]
	s.pending = func(read int) (bool, error) { return read == 1, nil }
	revision, err := f.writer.Reconcile(f.ctx, f.catalog.Keys()[0])
	want := "stage=read_desired reason=pending_candidates_changed: " + ErrProjectionUnavailable.Error()
	if revision != (Revision{}) || err == nil || err.Error() != want || s.pendingReads != 2 ||
		len(f.applies) != 0 || len(s.native.writes) != 0 {
		t.Fatalf("individual reconcile = %+v, %v, reads=%d, applies=%v", revision, err, s.pendingReads, f.applies)
	}
}

type humanResampleSubject struct {
	journal              reconcileTestJournal
	native               reconcileTestVault
	pending              func(int) (bool, error)
	pendingReads         int
	unboundAfter         int
	denied               bool
	deniedPublishedReads int
	candidateErr         error
	publishedMissing     bool
	publishedChanged     bool
}

type humanResampleFixture struct {
	t           *testing.T
	ctx         context.Context
	catalog     *CatalogSource
	writer      *Reconciler
	subjects    map[string]*humanResampleSubject
	policies    map[string]*reconcileTestVault
	beforeApply func(ProjectionKey)
	applies     []string
	fullReads   []string
}

func newHumanResampleFixture(t *testing.T, subjects ...string) *humanResampleFixture {
	t.Helper()
	config, project, _, environment := projectCatalogFixture()
	config.HumanPolicies = true
	f := &humanResampleFixture{t: t, ctx: t.Context(), subjects: make(map[string]*humanResampleSubject),
		policies: make(map[string]*reconcileTestVault)}
	var enrollments []vaultgrant.ProjectionIntentEnrollment
	for _, id := range subjects {
		state := &humanResampleSubject{native: reconcileTestVault{versioned: true}}
		f.subjects[id] = state
		f.policies[OpenBaoHumanPolicyName(config.InstallationID, id)] = &state.native
		enrollments = append(enrollments, vaultgrant.ProjectionIntentEnrollment{
			AccountID: project.AccountID, ProjectID: project.ProjectID, ApplicationID: environment.ApplicationID,
			EnvironmentID: environment.EnvironmentID, SubjectID: id, PrimaryClientID: project.PrimaryClientID,
		})
	}
	list := humanCatalogReader(func(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
		return &vaultgrant.HumanProjectionPage{Enrollments: enrollments}, nil
	})
	pending := pendingCatalogReader(func(ctx context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
		f.checkContext(ctx)
		state := f.subjects[q.Scope.SubjectID]
		state.pendingReads++
		result := projectTestPending(q.Scope)
		if state.unboundAfter != 0 && state.pendingReads >= state.unboundAfter {
			for i := range result {
				result[i].ClientID = "foreign-vault-client"
			}
		}
		if state.pending != nil {
			present, err := state.pending(state.pendingReads)
			if err != nil || !present {
				return result[:0], err
			}
		}
		return result, nil
	})
	published := publishedCatalogReader(func(ctx context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
		f.checkContext(ctx)
		state := f.subjects[q.Scope.SubjectID]
		if !q.EpochOnly {
			f.fullReads = append(f.fullReads, q.Scope.SubjectID)
		}
		if state.publishedMissing {
			return nil, nil
		}
		if q.EpochOnly && state.publishedChanged {
			return projectTestPublished("2", false), nil
		}
		return projectTestPublished("1", !q.EpochOnly), nil
	})
	attempts := make(map[string]bool)
	candidates := catalogCandidateReader(func(ctx context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		f.checkContext(ctx)
		if attempts[q.AttemptID] {
			t.Fatal("candidate authorization replayed a prior attempt ID")
		}
		attempts[q.AttemptID] = true
		state := f.subjects[q.Scope.SubjectID]
		if state.denied && q.Scope.Kind == "secret" {
			state.deniedPublishedReads++
		}
		if state.candidateErr != nil || state.denied {
			return nil, state.candidateErr
		}
		return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
	})
	var err error
	f.catalog, err = NewHumanCatalogSource(f.ctx, config, project.PrimaryClientID, "vault-client", list, candidates, pending, published)
	if err != nil {
		t.Fatal(err)
	}
	f.writer, err = NewReconciler(config, f, f, f.catalog)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *humanResampleFixture) checkContext(ctx context.Context) {
	f.t.Helper()
	if ctx != f.ctx {
		f.t.Fatal("human pass replaced the caller context")
	}
}

func (f *humanResampleFixture) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	f.checkContext(ctx)
	return f.subjects[key.SubjectID].journal.ReadApplied(ctx, key)
}

func (f *humanResampleFixture) Apply(ctx context.Context, key ProjectionKey, digest string, check func(context.Context) bool, mutate func(context.Context) (string, error)) (Revision, error) {
	f.checkContext(ctx)
	f.applies = append(f.applies, key.SubjectID)
	if f.beforeApply != nil {
		f.beforeApply(key)
	}
	return f.subjects[key.SubjectID].journal.Apply(ctx, key, digest, check, mutate)
}

func (*humanResampleFixture) VerifyProfile(context.Context) error                         { return nil }
func (*humanResampleFixture) VerifyHumanProjectionIdentity(context.Context, string) error { return nil }
func (*humanResampleFixture) ReadSubject(context.Context, string) (VaultSubject, bool, error) {
	return VaultSubject{}, false, ErrProjectionUnavailable
}

func (f *humanResampleFixture) ReadPolicy(ctx context.Context, name string) (NativePolicy, error) {
	f.checkContext(ctx)
	return f.policies[name].ReadPolicy(ctx, name)
}

func (f *humanResampleFixture) WritePolicy(ctx context.Context, previous NativePolicy, policy string) (NativePolicy, error) {
	f.checkContext(ctx)
	return f.policies[previous.Name].WritePolicy(ctx, previous, policy)
}
