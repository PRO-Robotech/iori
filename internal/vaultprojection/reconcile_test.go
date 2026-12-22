// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	projectionEntity = "5109bf52-d02b-4af5-be60-bf6cefe901b4"
	firstRulePath    = "secret/iori/data/acc-a/proj/ien-00000000000000000/secret/ise-00000000000000000/1"
	secondRulePath   = "secret/iori/data/acc-b/proj/ien-00000000000000000/config/icf-00000000000000000/2"
)

func TestReconcileProjectionUpdatesExactNativeRulesInOrder(t *testing.T) {
	ctx := context.Background()
	key, journal, vault, source, reconciler := projectionFixture(t)
	old := vaultgrant.ACLProfile{Path: firstRulePath, Capability: "read"}
	next := vaultgrant.ACLProfile{Path: secondRulePath, Capability: "create"}
	source.rules = []vaultgrant.ACLProfile{old}
	first, err := reconciler.Reconcile(ctx, key)
	if err != nil || first.Number != 1 || len(vault.writes) != 1 {
		t.Fatalf("initial projection = %+v, %v; writes=%d", first, err, len(vault.writes))
	}
	repeat, err := reconciler.Reconcile(ctx, key)
	if err != nil || repeat != first || len(vault.writes) != 1 {
		t.Fatalf("unchanged projection = %+v, %v; writes=%d", repeat, err, len(vault.writes))
	}
	source.rules = []vaultgrant.ACLProfile{next}
	vault.inWrite = func() {
		if _, err := reconciler.reader.ReadVerified(ctx, key, []vaultgrant.ACLProfile{old}); !errors.Is(err, ErrProjectionNotReady) {
			t.Fatalf("proof during pending Vault mutation returned %v", err)
		}
	}
	second, err := reconciler.Reconcile(ctx, key)
	if err != nil || second.Number != 2 || second.Digest == first.Digest || len(vault.writes) != 3 ||
		vault.writes[1] != `{"path":{}}` || !strings.Contains(vault.writes[2], secondRulePath) ||
		strings.Contains(vault.writes[2], firstRulePath) || journal.pending ||
		!slices.Equal(vault.writeVersions, []int{-1, 1, 2}) || !vault.casRequired {
		t.Fatalf("mixed projection = %+v, %v; writes=%q", second, err, vault.writes)
	}
	if _, err := reconciler.reader.ReadVerified(ctx, key, []vaultgrant.ACLProfile{old}); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("revoked rule returned %v", err)
	}
	proof, err := reconciler.reader.ReadAppliedCandidate(ctx, key.InstallationID, key.ProfileDigest, key.SubjectID, next)
	if err != nil || proof.Revision != "2" || proof.Digest != second.Digest {
		t.Fatalf("new rule proof = %+v, %v", proof, err)
	}
}

func TestReconcileFencedDesiredDiagnosesOnlyConfirmedChanges(t *testing.T) {
	dependencyErr := errors.New("private desired response from an owner")
	for _, tc := range []struct {
		name          string
		readErr       error
		settlementErr error
		reason        string
	}{
		{name: "compiled projection changed", reason: "compiled_projection_changed"},
		{name: "catalog observation changed", readErr: pendingCandidatesChanged, reason: "pending_candidates_changed"},
		{name: "desired source failed", readErr: dependencyErr},
		{name: "journal settlement failed", settlementErr: ErrProjectionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, journal, native, source, reconciler := projectionFixture(t)
			source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
			applied, err := reconciler.Reconcile(t.Context(), key)
			if err != nil {
				t.Fatal(err)
			}
			prior := native.snapshot(PolicyName(key))

			source.rules = []vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "read"}}
			journal.settlementErr = tc.settlementErr
			native.afterRead = func() {
				// Switch inputs after the first desired read. The next
				// desired read must be performed inside the pending fence.
				source.rules = nil
				source.err = tc.readErr
				native.afterRead = nil
			}
			got, err := reconciler.Reconcile(t.Context(), key)
			wantErr := ErrProjectionUnchanged
			if tc.settlementErr != nil {
				wantErr = tc.settlementErr
			}
			want := "stage=recheck_fenced_desired"
			if tc.reason != "" {
				want += " reason=" + tc.reason
			}
			want += ": " + wantErr.Error()
			if got != (Revision{}) || !errors.Is(err, wantErr) || errors.Unwrap(err) != wantErr ||
				errors.Is(err, dependencyErr) || err.Error() != want || len(native.writes) != 1 ||
				native.snapshot(PolicyName(key)) != prior {
				t.Fatalf("fenced refusal = %+v, %v, want %q, ACL writes=%d", got, err, want, len(native.writes))
			}
			if tc.settlementErr != nil {
				if !journal.pending || journal.disabled || journal.revision != applied {
					t.Fatalf("failed settlement did not retain the fence: %+v", journal)
				}
			} else if journal.pending || !journal.disabled || journal.revision.Number != applied.Number+1 {
				t.Fatalf("exact no-mutation outcome did not disable the next revision: %+v", journal)
			}
			if _, err := reconciler.reader.ReadVerified(t.Context(), key, nil); !errors.Is(err, ErrProjectionNotReady) {
				t.Fatalf("fenced refusal allowed a proof of the previous ACL: %v", err)
			}
		})
	}
}

func TestProtectedAppliedCandidateBracketsNativeReadAndFreshAuthorization(t *testing.T) {
	const opening, closing, flush, profile, alias, policy = "opening candidate", "fresh candidate", "journal", "profile", "alias", "policy"
	ready := []string{opening, profile, alias, policy, closing, flush}
	for _, tc := range []struct {
		name                         string
		waitsForWAL, deny            bool
		cancelOpening, cancelClosing bool
		missingCapability            bool
		beforeClosing, duringNative  func(*reconcileTestJournal)
		observeErr, confirmErr       error
		wantSteps                    []string
	}{
		{name: "passive opening head reused", wantSteps: ready},
		{name: "active opening fallback after authorization", waitsForWAL: true, wantSteps: []string{opening, flush, profile, alias, policy, closing, flush}},
		{name: "denied candidate", waitsForWAL: true, deny: true, observeErr: ErrProjectionUnavailable, wantSteps: []string{opening}},
		{name: "canceled during opening candidate", waitsForWAL: true, cancelOpening: true, observeErr: ErrProjectionUnavailable, wantSteps: []string{opening}},
		{name: "native ACL lacks exact capability", missingCapability: true, observeErr: ErrProjectionNotReady,
			wantSteps: []string{opening, profile, alias, policy}},
		{name: "new revision with the same digest during native read", duringNative: func(j *reconcileTestJournal) { j.revision.Number++ },
			confirmErr: ErrProjectionNotReady, wantSteps: ready},
		{name: "new revision with the same digest during fresh candidate", beforeClosing: func(j *reconcileTestJournal) { j.revision.Number++ },
			confirmErr: ErrProjectionNotReady, wantSteps: ready},
		{name: "different digest during fresh candidate", beforeClosing: func(j *reconcileTestJournal) { j.revision.Digest = journalTestDigest("b") },
			confirmErr: ErrProjectionNotReady, wantSteps: ready},
		{name: "pending during fresh candidate", beforeClosing: func(j *reconcileTestJournal) { j.pending = true },
			confirmErr: ErrProjectionNotReady, wantSteps: ready},
		{name: "disabled during fresh candidate", beforeClosing: func(j *reconcileTestJournal) { j.disabled = true },
			confirmErr: ErrProjectionNotReady, wantSteps: ready},
		{name: "canceled during closing journal confirmation", cancelClosing: true, confirmErr: ErrProjectionNotReady, wantSteps: ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				key, journal, native, source, reconciler := projectionFixture(t)
				rule := vaultgrant.ACLProfile{Path: firstRulePath, Capability: "read"}
				source.rules = []vaultgrant.ACLProfile{rule}
				initial, err := reconciler.Reconcile(ctx, key)
				if err != nil {
					t.Fatal(err)
				}
				started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
				steps := make([]string, 0, 7)
				reader := reconciler.reader
				reader.journal = protectedCandidateTestJournal{
					read: func(ctx context.Context, got ProjectionKey) (Revision, error) {
						if got != key {
							t.Errorf("active journal key = %+v, want %+v", got, key)
						}
						steps = append(steps, flush)
						if tc.cancelClosing {
							cancel()
						}
						return journal.ReadApplied(ctx, got)
					},
					prefetch: func(ctx context.Context, got ProjectionKey) (Revision, error) {
						defer close(finished)
						if got != key {
							t.Errorf("passive journal key = %+v, want %+v", got, key)
						}
						close(started)
						select {
						case <-release:
							return initial, nil
						case <-ctx.Done():
							return Revision{}, ctx.Err()
						}
					},
				}
				reader.native = protectedCandidateTestNative{NativeReader: native, onProfile: func() { steps = append(steps, profile) },
					onAlias: func() { steps = append(steps, alias) }}
				native.afterRead = func() {
					steps = append(steps, policy)
					if tc.duringNative != nil {
						tc.duringNative(journal)
					}
				}
				observed, err := reader.ObserveProtectedAppliedCandidate(ctx, key.InstallationID, key.ProfileDigest, key.SubjectID, func() (vaultgrant.ACLProfile, bool) {
					steps = append(steps, opening)
					select {
					case <-started:
					case <-ctx.Done():
						t.Error("passive journal read did not start during opening authorization")
						return vaultgrant.ACLProfile{}, false
					}
					if !tc.waitsForWAL {
						close(release)
						synctest.Wait()
					}
					if tc.cancelOpening {
						cancel()
					}
					if tc.missingCapability {
						rule.Capability = "update"
					}
					return rule, !tc.deny
				})
				if !errors.Is(err, tc.observeErr) {
					t.Fatalf("observation error = %v, want %v", err, tc.observeErr)
				}
				select {
				case <-finished:
				default:
					t.Fatal("observation returned before the passive journal read stopped")
				}
				if err == nil {
					want := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(initial.Number, 10), Digest: initial.Digest}
					if observed != want {
						t.Fatalf("observed = %+v, want %+v", observed, want)
					}
					steps = append(steps, closing)
					if tc.beforeClosing != nil {
						tc.beforeClosing(journal)
					}
					if err := reader.ConfirmAppliedCandidate(ctx, key.InstallationID, key.ProfileDigest, key.SubjectID, observed); !errors.Is(err, tc.confirmErr) {
						t.Fatalf("closing error = %v, want %v", err, tc.confirmErr)
					}
				} else if observed != (vaultgrant.AppliedProjection{}) {
					t.Fatalf("failed observation returned %+v", observed)
				}
				if !slices.Equal(steps, tc.wantSteps) {
					t.Fatalf("read order = %v, want %v", steps, tc.wantSteps)
				}
			})
		})
	}
}

type protectedCandidateTestJournal struct {
	read, prefetch func(context.Context, ProjectionKey) (Revision, error)
}

func (j protectedCandidateTestJournal) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	return j.read(ctx, key)
}

func (j protectedCandidateTestJournal) ReadAppliedWithoutLocalFlush(ctx context.Context, key ProjectionKey) (Revision, error) {
	return j.prefetch(ctx, key)
}

type protectedCandidateTestNative struct {
	NativeReader
	onProfile, onAlias func()
}

func (n protectedCandidateTestNative) VerifyProfile(ctx context.Context) error {
	n.onProfile()
	return n.NativeReader.VerifyProfile(ctx)
}

func (n protectedCandidateTestNative) ReadSubject(ctx context.Context, subject string) (VaultSubject, bool, error) {
	n.onAlias()
	return n.NativeReader.ReadSubject(ctx, subject)
}

func TestProtectedHumanProjectionRecordsFirstFailure(t *testing.T) {
	const private = "private-backend-error"
	backendErr := errors.New(private)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	for _, tc := range []struct {
		name, reason                                              string
		headErr, identityErr, policyErr, wantErr                  error
		invalidPolicy, wrongDigest, missingCapability, cancelOpen bool
		wantWaiting                                               bool
	}{
		{name: "journal unavailable", reason: "journal_unavailable", headErr: backendErr, wantErr: backendErr},
		{name: "no applied head", reason: "head_not_applied", headErr: ErrProjectionNotReady, wantErr: ErrProjectionNotReady},
		{name: "pending head", reason: "head_not_applied", headErr: ErrProjectionPending, wantErr: ErrProjectionPending, wantWaiting: true},
		{name: "identity drift before policy read", reason: "identity_mismatch", identityErr: fmt.Errorf("%s: %w", private, errVaultMetadataDrift),
			policyErr: backendErr, wantErr: ErrProjectionUnavailable},
		{name: "identity check failed", reason: "identity_check_failed", identityErr: backendErr, wantErr: ErrProjectionUnavailable},
		{name: "policy read failed", reason: "policy_read_failed", policyErr: backendErr, wantErr: ErrProjectionUnavailable},
		{name: "policy malformed", reason: "policy_invalid", invalidPolicy: true, wantErr: ErrProjectionNotReady},
		{name: "digest before capability", reason: "digest_mismatch", wrongDigest: true, missingCapability: true, wantErr: ErrProjectionNotReady},
		{name: "capability missing", reason: "capability_missing", missingCapability: true, wantErr: ErrProjectionNotReady, wantWaiting: true},
		{name: "canceled before active read", reason: "request_ended", cancelOpen: true, wantErr: ErrProjectionUnavailable},
		{name: "successful fallback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key, _, native, _, reconciler := projectionFixture(t)
				key.SubjectID = "user:usr0123456789abcdefg"
				config := reconciler.reader.config
				config.HumanPolicies = true
				rule := vaultgrant.ACLProfile{Path: firstRulePath, Capability: "read"}
				compiled, ok := compileProjection(Desired{Key: key, HumanPolicy: true, Rules: []vaultgrant.ACLProfile{rule}}, config.Endpoint.KVMount)
				if !ok {
					t.Fatal("invalid test projection")
				}
				head := Revision{Number: 1, Digest: compiled.digest}
				if tc.wrongDigest {
					head.Digest = journalTestDigest("b")
				}
				name := OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID)
				policy := NativePolicy{Name: name, Document: compiled.policy, Found: true, Version: 1, CASRequired: true}
				if tc.invalidPolicy {
					policy.Document = private
				}
				journal := protectedCandidateTestJournal{
					read: func(context.Context, ProjectionKey) (Revision, error) {
						if tc.cancelOpen {
							t.Error("canceled observation reached the active journal read")
						}
						return head, tc.headErr
					},
					prefetch: func(context.Context, ProjectionKey) (Revision, error) { return Revision{}, backendErr },
				}
				reader, err := NewReader(config, journal, humanACLDiagnosticNative{
					NativeReader: native, identityErr: tc.identityErr, policy: policy, policyErr: tc.policyErr,
				})
				if err != nil {
					t.Fatal(err)
				}
				if tc.missingCapability {
					rule.Capability = "update"
				}
				logs.Reset()
				ctx, cancel := context.WithCancel(guardtiming.WithOwnerACLReason(t.Context()))
				defer cancel()
				proof, err := reader.ObserveProtectedAppliedCandidate(ctx, key.InstallationID, key.ProfileDigest, key.SubjectID, func() (vaultgrant.ACLProfile, bool) {
					// Complete the passive read before falling back to the active read.
					synctest.Wait()
					if tc.cancelOpen {
						cancel()
					}
					return rule, true
				})
				if !errors.Is(err, tc.wantErr) || (err == nil) != proof.Valid() {
					t.Fatalf("unexpected projection result for %s: %v", tc.name, err)
				}
				if errors.Is(err, vaultkv.ErrConfigACLNotApplied) != tc.wantWaiting {
					t.Fatalf("unexpected waiting signal for %s: %v", tc.name, err)
				}
				if logs.Len() != 0 {
					t.Fatal("reader wrote a diagnostic directly")
				}
				if err == nil {
					return
				}
				guardtiming.ProtectedFailure(ctx, vaultkv.PurposeRead, guardtiming.OwnerACL, time.Now())
				var row struct{ Stage, Reason string }
				if err := json.Unmarshal(logs.Bytes(), &row); err != nil || row.Stage != "owner_acl" || row.Reason != tc.reason {
					t.Fatalf("owner ACL diagnostic = %+v, want reason %q (error %v)", row, tc.reason, err)
				}
				for _, value := range []string{private, key.SubjectID, key.InstallationID, key.ProfileDigest, name, rule.Path, compiled.digest} {
					if bytes.Contains(logs.Bytes(), []byte(value)) {
						t.Fatal("projection data reached the diagnostic")
					}
				}
			})
		})
	}
}

type humanACLDiagnosticNative struct {
	NativeReader
	identityErr, policyErr error
	policy                 NativePolicy
}

func (n humanACLDiagnosticNative) VerifyHumanProjectionIdentity(context.Context, string) error {
	return n.identityErr
}

func (n humanACLDiagnosticNative) ReadPolicy(context.Context, string) (NativePolicy, error) {
	return n.policy, n.policyErr
}

func TestReconcileOpenBaoEnablesCASOnMatchingPolicy(t *testing.T) {
	ctx := t.Context()
	key, journal, vault, _, reconciler := projectionFixture(t)
	installed, ok := compileProjection(Desired{Key: key, EntityID: projectionEntity}, reconciler.reader.config.Endpoint.KVMount)
	if !ok {
		t.Fatal("could not compile the installed empty policy")
	}
	journal.revision = Revision{Number: 1, Digest: installed.digest}
	vault.policy, vault.version = installed.policy, 7
	if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("policy without a CAS requirement was accepted: %v", err)
	}
	revision, err := reconciler.Reconcile(ctx, key)
	if err != nil || revision.Number != 2 || revision.Digest != installed.digest || !vault.casRequired ||
		!slices.Equal(vault.writeVersions, []int{7}) || vault.version != 8 {
		t.Fatalf("CAS installation returned %+v, %v; native version=%d, writes=%v", revision, err, vault.version, vault.writeVersions)
	}
}

func TestReconcileStopsOnChangedNativePolicyVersion(t *testing.T) {
	for _, tc := range []struct {
		name        string
		changeAfter int
	}{
		{"before extension", 2},
		{"before publication", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			key, journal, vault, source, reconciler := projectionFixture(t)
			source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
			if _, err := reconciler.Reconcile(ctx, key); err != nil {
				t.Fatal(err)
			}
			source.rules = []vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "create"}}
			vault.afterWrite = func() {
				if len(vault.writes) == tc.changeAfter {
					vault.version++
				}
			}
			if _, err := reconciler.Reconcile(ctx, key); !errors.Is(err, ErrProjectionSettledWithoutProof) ||
				journal.pending || !journal.disabled || len(vault.writes) != tc.changeAfter {
				t.Fatalf("native drift returned %v, journal=%+v, writes=%d", err, journal, len(vault.writes))
			}
			if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionNotReady) {
				t.Fatalf("drift left an applied proof: %v", err)
			}
		})
	}
}

func TestProjectionRejectsDriftAndRetainsUnknownWrite(t *testing.T) {
	ctx := context.Background()
	key, journal, vault, source, reconciler := projectionFixture(t)
	source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
	if _, err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	t.Run("inherited policy", func(t *testing.T) {
		vault.subject.EffectivePolicies = append(vault.subject.EffectivePolicies, "outside-role")
		if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionNotReady) {
			t.Fatalf("extra effective ACL returned %v", err)
		}
		vault.subject.EffectivePolicies = vault.subject.EffectivePolicies[:1]
	})
	t.Run("identity changed", func(t *testing.T) {
		vault.subject.EntityID = "c1625f01-dbbc-41b5-acbe-56ffca5673b5"
		if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionNotReady) {
			t.Fatalf("changed Vault identity returned %v", err)
		}
		vault.subject.EntityID = projectionEntity
	})
	t.Run("policy has unrecognized stanza", func(t *testing.T) {
		clean := vault.policy
		vault.policy = `{"path":{},"unknown":{}}`
		if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionNotReady) {
			t.Fatalf("unknown ACL stanza returned %v", err)
		}
		vault.policy = clean
	})
	t.Run("confirmed journal changes during native observation", func(t *testing.T) {
		vault.afterRead = func() { journal.revision.Number++ }
		if _, err := reconciler.reader.ReadVerified(ctx, key, nil); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("changing journal returned %v", err)
		}
		vault.afterRead = nil
	})
	t.Run("lost write response", func(t *testing.T) {
		vault.failWrite = true
		source.rules = nil
		if _, err := reconciler.Reconcile(ctx, key); !errors.Is(err, ErrProjectionUnavailable) || !journal.pending {
			t.Fatalf("unknown write returned %v; pending=%v", err, journal.pending)
		}
		vault.failWrite = false
		writes := len(vault.writes)
		if _, err := reconciler.Reconcile(ctx, key); !errors.Is(err, ErrProjectionPending) || len(vault.writes) != writes {
			t.Fatalf("unknown write replay returned %v; writes=%d", err, len(vault.writes))
		}
	})
}

func TestProjectionCompilerRejectsNonLiteralOrNonCanonicalTargets(t *testing.T) {
	key, _, _, _, _ := projectionFixture(t)
	mount := "secret/iori"
	rule := vaultgrant.ACLProfile{Path: firstRulePath, Capability: "read"}
	clean, valid := compileProjection(Desired{Key: key, EntityID: projectionEntity, Rules: []vaultgrant.ACLProfile{rule, rule}}, mount)
	if !valid || strings.Count(clean.policy, firstRulePath) != 1 {
		t.Fatalf("canonical compiler rejected/doubled legitimate rule: %s", clean.policy)
	}
	for _, mutant := range []vaultgrant.ACLProfile{
		{Path: firstRulePath + "*", Capability: "read"},
		{Path: strings.Replace(firstRulePath, "acc-a", "+", 1), Capability: "read"},
		{Path: strings.Replace(firstRulePath, "acc-a", "..", 1), Capability: "read"},
		{Path: firstRulePath + "/", Capability: "read"},
		{Path: strings.TrimSuffix(firstRulePath, "1") + "01", Capability: "read"},
		{Path: strings.Replace(firstRulePath, "/data/", "/metadata/", 1), Capability: "read"},
		{Path: strings.Replace(firstRulePath, "/data/", "/subkeys/", 1), Capability: "create"},
		{Path: firstRulePath, Capability: "delete"},
	} {
		if _, valid := compileProjection(Desired{Key: key, EntityID: projectionEntity, Rules: []vaultgrant.ACLProfile{mutant}}, mount); valid {
			t.Errorf("compiled invalid rule %+v", mutant)
		}
	}
	for _, raw := range []string{
		`{"path":{},"path":{}}`,
		`{"path":{},"name":"other"}`,
		`{"path":{"` + firstRulePath + `":{"capabilities":["read","read"]}}}`,
	} {
		if _, valid := decodeNativePolicy(raw, mount); valid {
			t.Errorf("decoded invalid native ACL %s", raw)
		}
	}
}

func TestProjectionRejectsOversizedDesiredBeforeFencing(t *testing.T) {
	key, journal, vault, source, reconciler := projectionFixture(t)
	for version := 1; version <= 3500; version++ {
		source.rules = append(source.rules, vaultgrant.ACLProfile{
			Path: strings.TrimSuffix(firstRulePath, "1") + strconv.Itoa(version), Capability: "read",
		})
	}
	if _, err := reconciler.Reconcile(context.Background(), key); !errors.Is(err, ErrProjectionUnavailable) ||
		journal.pending || journal.revision.Number != 0 || len(vault.writes) != 0 {
		t.Fatalf("oversized desired policy entered application: %v, %+v", err, journal)
	}
}

func TestProjectionCompilerPinsExactReadOnlyDatabaseMounts(t *testing.T) {
	key, _, _, _, reconciler := projectionFixture(t)
	endpoint := reconciler.reader.config.Endpoint
	const databaseMount = "provider/credentials"
	mounts := []string{databaseMount}
	if !workloaddelivery.ValidDatabaseMounts(endpoint, mounts) {
		t.Fatal("distinct external KV mount rejected")
	}
	for _, invalid := range [][]string{
		{endpoint.KVMount}, {endpoint.KVMount + "/other"}, {databaseMount, databaseMount + "/nested"},
		{"provider/data/other"}, {"provider/data"}, {"identity"}, {"cubbyhole/other"}, {"sys/other"},
	} {
		if workloaddelivery.ValidDatabaseMounts(endpoint, invalid) {
			t.Errorf("accepted invalid external KV mounts %v", invalid)
		}
	}
	const path = databaseMount + "/data/store/reader"
	confirm := func(rule vaultgrant.ACLProfile, mounts []string) bool {
		authorized := Desired{Key: key, EntityID: projectionEntity, Rules: []vaultgrant.ACLProfile{rule}}
		_, valid := compileProjection(authorized, endpoint.KVMount, mounts...)
		return valid
	}
	rule := vaultgrant.ACLProfile{Path: path, Capability: "read"}
	if !confirm(rule, mounts) || confirm(rule, nil) {
		t.Fatal("literal database read must require an installed mount")
	}
	for _, mutant := range []vaultgrant.ACLProfile{
		{Path: path, Capability: "create"}, {Path: databaseMount + "/metadata/store/reader", Capability: "read"},
		{Path: path + "*", Capability: "read"}, {Path: databaseMount + "/data/+/reader", Capability: "read"},
		{Path: databaseMount + "/data/../reader", Capability: "read"}, {Path: path + "?version=1", Capability: "read"},
	} {
		if confirm(mutant, mounts) {
			t.Errorf("compiled invalid database ACL %+v", mutant)
		}
	}
}

func projectionFixture(t *testing.T) (ProjectionKey, *reconcileTestJournal, *reconcileTestVault, *reconcileTestSource, *Reconciler) {
	t.Helper()
	key := ProjectionKey{InstallationID: "installation", ProfileDigest: "sha256:" + strings.Repeat("5", 64), SubjectID: "user:usr-123"}
	journal := &reconcileTestJournal{}
	native := &reconcileTestVault{versioned: true,
		subject: VaultSubject{EntityID: projectionEntity, EffectivePolicies: []string{PolicyName(key)}}}
	source := &reconcileTestSource{key: key}
	sync, err := NewReconciler(Config{InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest,
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "secret/iori", AuthMode: vaultkv.AuthProtectedOAuth}}, journal, native, source)
	if err != nil {
		t.Fatal(err)
	}
	return key, journal, native, source, sync
}

type reconcileTestJournal struct {
	revision      Revision
	pending       bool
	disabled      bool
	settlementErr error
}

func (j *reconcileTestJournal) ReadApplied(context.Context, ProjectionKey) (Revision, error) {
	if j.pending || j.disabled || j.revision.Number == 0 {
		return Revision{}, ErrProjectionNotReady
	}
	return j.revision, nil
}

func (j *reconcileTestJournal) Apply(ctx context.Context, _ ProjectionKey, expected string, check func(context.Context) bool, apply func(context.Context) (string, error)) (Revision, error) {
	if j.pending {
		return Revision{}, ErrProjectionPending
	}
	j.pending = true
	var actual string
	var err error
	if check(ctx) {
		actual, err = apply(ctx)
	} else {
		err = ErrProjectionUnchanged
	}
	switch err {
	case ErrProjectionUnchanged, ErrProjectionSettledWithoutProof:
		if j.settlementErr != nil {
			return Revision{}, j.settlementErr
		}
		j.pending = false
		j.disabled = true
		j.revision = Revision{Number: j.revision.Number + 1, Digest: expected}
	}
	if err != nil || actual != expected {
		return Revision{}, err
	}
	j.pending = false
	j.disabled = false
	j.revision = Revision{Number: j.revision.Number + 1, Digest: actual}
	return j.revision, nil
}

type reconcileTestVault struct {
	subject       VaultSubject
	policy        string
	writes        []string
	writeVersions []int
	versioned     bool
	version       int
	casRequired   bool
	inWrite       func()
	afterRead     func()
	afterWrite    func()
	failWrite     bool
}

func (*reconcileTestVault) VerifyProfile(context.Context) error { return nil }
func (v *reconcileTestVault) ReadSubject(context.Context, string) (VaultSubject, bool, error) {
	return v.subject, true, nil
}
func (v *reconcileTestVault) ReadPolicy(_ context.Context, name string) (NativePolicy, error) {
	if v.afterRead != nil {
		v.afterRead()
	}
	return v.snapshot(name), nil
}

func (v *reconcileTestVault) snapshot(name string) NativePolicy {
	state := NativePolicy{Name: name, Document: v.policy, Found: v.policy != ""}
	if v.versioned {
		if !state.Found {
			state.Version = -1
		} else {
			state.Version, state.CASRequired = v.version, v.casRequired
		}
	}
	return state
}

func (v *reconcileTestVault) WritePolicy(_ context.Context, previous NativePolicy, policy string) (NativePolicy, error) {
	if v.inWrite != nil {
		v.inWrite()
	}
	if v.versioned && previous != v.snapshot(previous.Name) {
		return NativePolicy{}, ErrProjectionUnavailable
	}
	v.writes = append(v.writes, policy)
	v.writeVersions = append(v.writeVersions, previous.Version)
	v.policy = policy
	if v.versioned {
		v.version++
		v.casRequired = true
	}
	expected := v.snapshot(previous.Name)
	if v.afterWrite != nil {
		v.afterWrite()
	}
	if v.failWrite {
		return NativePolicy{}, ErrProjectionUnavailable
	}
	return expected, nil
}

type reconcileTestSource struct {
	key   ProjectionKey
	rules []vaultgrant.ACLProfile
	err   error
}

func (s *reconcileTestSource) ReadDesired(context.Context, ProjectionKey) (Desired, error) {
	return Desired{Key: s.key, EntityID: projectionEntity, Rules: slices.Clone(s.rules)}, s.err
}
