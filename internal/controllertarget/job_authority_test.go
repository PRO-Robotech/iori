// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestJobAuthorityGateNeedsExactAssignmentAndCompleteBarrier(t *testing.T) {
	cfg, target, gate, _, _ := jobAuthorityFixture(t)
	source := cfg.Targets.(*targetFixture)
	barrier, checkpoint, expectedExpiry := jobBarrierFixture(t, &cfg, gate)
	calls := 0
	var changeDuringVerification func()
	cfg.ClosedFences = jobFenceFunc(func(_ context.Context, got jobledger.Gate) (jobledger.ClosedFence, error) {
		calls++
		if got != gate {
			t.Fatalf("checkpoint bounds = %+v, want %+v", got, gate)
		}
		if changeDuringVerification != nil {
			changeDuringVerification()
		}
		return checkpoint, nil
	})
	authority := installedJobAuthority(t, cfg)
	for _, mode := range []string{"pending_barrier", "active"} {
		target.Target.Mode = mode
		for _, action := range []jobledger.Action{jobledger.CloseGate, jobledger.SealRun} {
			if err := authority.AuthorizeGate(t.Context(), action, gate); err != nil {
				t.Fatalf("%s in %s: %v", action, mode, err)
			}
		}
	}
	target.PlanState = "outdated"
	if err := authority.AuthorizeGate(t.Context(), jobledger.CloseGate, gate); err != nil {
		t.Fatalf("outdated plan could not close its pinned gate: %v", err)
	}
	if _, err := authority.AuthorizeOpen(t.Context(), gate, barrier); !errors.Is(err, jobledger.ErrStale) || calls != 0 {
		t.Fatalf("outdated open = %v, barrier calls = %d", err, calls)
	}
	target.PlanState = ""
	if err := authority.AuthorizeGate(t.Context(), jobledger.SealRun, gate); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("seal with unknown plan state = %v", err)
	}
	target.PlanState = "usable"
	target.Target.Mode = "pending_barrier"
	if _, err := authority.AuthorizeOpen(t.Context(), gate, barrier); !errors.Is(err, jobledger.ErrDenied) || calls != 0 {
		t.Fatalf("pending open = %v, barrier calls = %d", err, calls)
	}
	if err := authority.AuthorizeGate(t.Context(), jobledger.ReadOpenGate, gate); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("pending assignment could read an accepted opening: %v", err)
	}
	target.Target.Mode = "active"
	withoutBarrier := cfg
	withoutBarrier.Barrier = nil
	if _, err := installedJobAuthority(t, withoutBarrier).AuthorizeOpen(t.Context(), gate, barrier); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("open with no verifier = %v", err)
	}
	withMissing := barrier
	withMissing.Proofs = barrier.Proofs[:1]
	if _, err := authority.AuthorizeOpen(t.Context(), gate, withMissing); !errors.Is(err, jobledger.ErrDenied) || calls != 0 {
		t.Fatalf("open with missing target proof = %v, checkpoint calls = %d", err, calls)
	}
	for _, tc := range []struct {
		name   string
		change func(*jobledger.BarrierSubmission, *jobledger.ClosedFence)
	}{
		{"changed signed signature", func(b *jobledger.BarrierSubmission, _ *jobledger.ClosedFence) {
			b.Proofs[0].Attestation = "forged"
		}},
		{"same proof used for both targets", func(b *jobledger.BarrierSubmission, _ *jobledger.ClosedFence) {
			b.Proofs[1] = b.Proofs[0]
		}},
		{"wrong local evidence reference", func(_ *jobledger.BarrierSubmission, c *jobledger.ClosedFence) {
			c.EvidenceRef = "fence-" + strings.Repeat("2", 64)
		}},
		{"stale local epoch", func(_ *jobledger.BarrierSubmission, c *jobledger.ClosedFence) {
			c.Gate.Pair.Generation++
		}},
		{"observation before drain", func(b *jobledger.BarrierSubmission, c *jobledger.ClosedFence) {
			c.ReadyAt = b.ObservedAt.Add(time.Millisecond)
		}},
		{"observation after measured window", func(b *jobledger.BarrierSubmission, c *jobledger.ClosedFence) {
			c.MeasuredAt = b.ObservedAt.Add(-time.Millisecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := checkpoint
			t.Cleanup(func() { checkpoint = original })
			changed := barrier
			changed.Proofs = slices.Clone(barrier.Proofs)
			tc.change(&changed, &checkpoint)
			if _, err := authority.AuthorizeOpen(t.Context(), gate, changed); !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("changed barrier was authorized: %v", err)
			}
		})
	}
	permit, err := authority.AuthorizeOpen(t.Context(), gate, barrier)
	if err != nil || !permit.ExpiresAt.Equal(expectedExpiry) || !digestPattern.MatchString(permit.BarrierDigest) {
		t.Fatalf("complete barrier permit = %+v, %v", permit, err)
	}
	slices.Reverse(barrier.Proofs)
	reordered, err := authority.AuthorizeOpen(t.Context(), gate, barrier)
	if err != nil || reordered != permit {
		t.Fatalf("proof order changed permit: %+v, %v", reordered, err)
	}
	changeDuringVerification = func() { target.Target.Generation++ }
	if _, err := authority.AuthorizeOpen(t.Context(), gate, barrier); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("open after supersession during verification = %v", err)
	}
	target.Target.Generation--
	source.err = status.Error(codes.PermissionDenied, "revoked")
	if err := authority.AuthorizeGate(t.Context(), jobledger.CloseGate, gate); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("close with revoked authority = %v", err)
	}
	source.err = nil
	source.Account = "different-account"
	if err := authority.AuthorizeGate(t.Context(), jobledger.SealRun, gate); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("seal with mismatched credentials = %v", err)
	}
}

func TestJobAuthorityRunChecksWholeSavedSpecAndFullJobInventory(t *testing.T) {
	cfg, target, gate, key, definition := jobAuthorityFixture(t)
	gate.Open = true
	source := cfg.Targets.(*targetFixture)
	authority := installedJobAuthority(t, cfg)
	if err := authority.AuthorizeRun(t.Context(), gate, key, definition); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*ioriv1.ControllerTarget, *jobledger.Gate, *jobledger.Key, *string)
		want   error
	}{
		{"foreign controller", func(_ *ioriv1.ControllerTarget, g *jobledger.Gate, _ *jobledger.Key, _ *string) {
			g.ControllerID = "another-controller"
		}, jobledger.ErrDenied},
		{"foreign owner", func(_ *ioriv1.ControllerTarget, g *jobledger.Gate, _ *jobledger.Key, _ *string) {
			g.Scope.OwnerID = "another-owner"
		}, jobledger.ErrDenied},
		{"foreign application", func(_ *ioriv1.ControllerTarget, _ *jobledger.Gate, k *jobledger.Key, _ *string) {
			k.Address.ApplicationID = "another-app"
		}, jobledger.ErrDenied},
		{"closed gate", func(_ *ioriv1.ControllerTarget, g *jobledger.Gate, _ *jobledger.Key, _ *string) { g.Open = false }, jobledger.ErrDenied},
		{"pending assignment", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Target.Mode = "pending_barrier"
		}, jobledger.ErrDenied},
		{"outdated plan", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.PlanState = "outdated"
		}, jobledger.ErrStale},
		{"wrong generation", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Target.Generation++
		}, jobledger.ErrStale},
		{"wrong revision", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Target.Revision = proto.Int64(12)
		}, jobledger.ErrStale},
		{"wrong address", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Target.Address.ProjectId = "foreign"
		}, jobledger.ErrUnavailable},
		{"missing peer owner", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.ProtectedTargets = r.ProtectedTargets[:1]
		}, jobledger.ErrUnavailable},
		{"noncanonical inventory", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			slices.Reverse(r.ProtectedTargets)
		}, jobledger.ErrUnavailable},
		{"wrong owner kind with valid digest", func(r *ioriv1.ControllerTarget, g *jobledger.Gate, _ *jobledger.Key, _ *string) {
			setJobAuthorityInventory(t, r, g, []store.FenceTarget{{Kind: "workloads", TargetID: g.Scope.TargetID}})
		}, jobledger.ErrUnavailable},
		{"missing spec snapshot", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) { r.Current = nil }, jobledger.ErrUnavailable},
		{"noncanonical saved spec", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			slices.Reverse(r.Current.Spec.Components)
		}, jobledger.ErrUnavailable},
		{"incorrect whole spec digest", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Current.SpecDigest = jobAuthorityDigest
		}, jobledger.ErrUnavailable},
		{"incorrect peer component fingerprint", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, _ *string) {
			r.Current.ComponentFingerprints[1].Fingerprint = jobAuthorityDigest
		}, jobledger.ErrUnavailable},
		{"wrong run key case", func(_ *ioriv1.ControllerTarget, _ *jobledger.Gate, k *jobledger.Key, _ *string) {
			k.RunKey = strings.ToLower(k.RunKey)
		}, jobledger.ErrDenied},
		{"different definition", func(_ *ioriv1.ControllerTarget, _ *jobledger.Gate, _ *jobledger.Key, d *string) {
			*d = jobAuthorityDigest
		}, jobledger.ErrConflict},
		{"wrong component kind", func(r *ioriv1.ControllerTarget, _ *jobledger.Gate, k *jobledger.Key, d *string) {
			k.ComponentID = "worker"
			*d = r.Current.ComponentFingerprints[1].Fingerprint
		}, jobledger.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(target)
			g, k, d := gate, key, definition
			tc.change(source.reply, &g, &k, &d)
			if err := authority.AuthorizeRun(t.Context(), g, k, d); !errors.Is(err, tc.want) {
				t.Fatalf("run authorization = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestJobAuthorityPlanChecksExactApprovedRender(t *testing.T) {
	cfg, target, gate, key, definition := jobAuthorityFixture(t)
	gate.Open = true
	expected := jobledger.Plan{
		Slot: jobledger.Slot{ClusterID: cfg.ClusterID, Namespace: cfg.Scope.Address.AccountID,
			NamespaceUID: cfg.NamespaceUID, Name: jobledger.JobName(key)},
		ImageDigest: jobAuthorityDigest,
		PodTemplate: json.RawMessage(`{"spec":{}}`),
	}
	calls := 0
	mutatePlan := func(*ApprovedJobPlan) {}
	cfg.Plans = jobPlanFunc(func(_ context.Context, query JobPlanQuery) (*ApprovedJobPlan, error) {
		calls++
		if query.Gate != gate || query.Key != key || query.DefinitionDigest != definition ||
			!proto.Equal(query.Current, target.Current) || !slices.Equal(query.ProtectedTargets,
			[]store.FenceTarget{{Kind: "jobs", TargetID: cfg.Scope.TargetID}, {Kind: "workloads", TargetID: "pods"}}) {
			t.Fatalf("incorrect approved-plan query: %+v", query)
		}
		approved := &ApprovedJobPlan{Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest, Plan: expected}
		mutatePlan(approved)
		return approved, nil
	})
	authority := installedJobAuthority(t, cfg)
	got, admission, err := authority.Plan(t.Context(), gate, key, definition)
	if err != nil || admission != (jobledger.PolicyAdmission{Gate: gate}) || got.Slot != expected.Slot || got.ImageDigest != expected.ImageDigest || !slices.Equal(got.PodTemplate, expected.PodTemplate) {
		t.Fatalf("approved plan = %+v, %v", got, err)
	}
	for name, alter := range map[string]func(*ApprovedJobPlan){
		"other generation":      func(p *ApprovedJobPlan) { p.Gate.Pair.Generation++ },
		"other run":             func(p *ApprovedJobPlan) { p.Key.RunKey = "another-run" },
		"other definition":      func(p *ApprovedJobPlan) { p.DefinitionDigest = jobAuthorityDigest },
		"other cluster":         func(p *ApprovedJobPlan) { p.Plan.Slot.ClusterID = "other-cluster" },
		"other namespace":       func(p *ApprovedJobPlan) { p.Plan.Slot.Namespace = "other-namespace" },
		"replacement namespace": func(p *ApprovedJobPlan) { p.Plan.Slot.NamespaceUID = "other-uid" },
		"other slot name":       func(p *ApprovedJobPlan) { p.Plan.Slot.Name = "other-name" },
		"other image":           func(p *ApprovedJobPlan) { p.Plan.ImageDigest = definition },
		"empty template":        func(p *ApprovedJobPlan) { p.Plan.PodTemplate = nil },
	} {
		t.Run(name, func(t *testing.T) {
			mutatePlan = alter
			if _, _, err := authority.Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrUnavailable) {
				t.Fatalf("inexact approved plan = %v", err)
			}
		})
	}
	mutatePlan = func(*ApprovedJobPlan) { target.Target.Revision = proto.Int64(gate.Pair.Revision + 1) }
	if _, _, err := authority.Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("plan after supersession during rendering = %v", err)
	}
	target.Target.Revision = proto.Int64(gate.Pair.Revision)
	mutatePlan = func(*ApprovedJobPlan) { target.TrustedBuildState.Mode = "closed" }
	if _, _, err := authority.Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("plan after policy closed during rendering = %v", err)
	}
	target.TrustedBuildState.Mode = "base"
	mutatePlan = func(*ApprovedJobPlan) { target.TrustedBuildState.Generation++ }
	if _, _, err := authority.Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("plan after policy generation changed during rendering = %v", err)
	}
	target.TrustedBuildState.Generation--
	before := calls
	if _, _, err := authority.Plan(t.Context(), gate, key, jobAuthorityDigest); !errors.Is(err, jobledger.ErrConflict) || calls != before {
		t.Fatalf("unapproved definition reached renderer: %v, calls %d -> %d", err, before, calls)
	}
	cfg.Plans = nil
	if _, _, err := installedJobAuthority(t, cfg).Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("plan with no renderer = %v", err)
	}
}

func TestJobAuthorityInstallationRequiresFederationAndProtectedPlan(t *testing.T) {
	cfg, target, gate, key, _ := jobAuthorityFixture(t)
	source := cfg.Targets.(*targetFixture)
	const home = "installation-home"
	cfg.ControllerHomeAccountID, cfg.InitialJobComponent = home, key.ComponentID
	source.Account = home
	gate.Open, gate.Pair.Generation = true, 1
	target.Target.Generation, target.TrustedBuildState.AssignmentGeneration = 1, 1
	declaration := target.Current.Spec
	declaration.Components = slices.DeleteFunc(declaration.Components, func(c *ioriv1.ComponentSpec) bool { return c.GetKind() != "job" })
	normalized, err := spec.NormalizeV1(declaration, target.Current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[key.ComponentID]
	target.Current.Spec, target.Current.SpecDigest = normalized.Spec, normalized.Digest
	target.Current.ComponentFingerprints = []*ioriv1.ComponentFingerprint{{ComponentId: key.ComponentID, Fingerprint: definition}}
	setJobAuthorityInventory(t, target, &gate, []store.FenceTarget{{Kind: "jobs", TargetID: cfg.Scope.TargetID}})
	cfg.Plans = jobPlanFunc(func(_ context.Context, q JobPlanQuery) (*ApprovedJobPlan, error) {
		return &ApprovedJobPlan{Gate: q.Gate, Key: q.Key, DefinitionDigest: q.DefinitionDigest, Plan: jobledger.Plan{
			Slot:        jobledger.Slot{ClusterID: cfg.ClusterID, Namespace: key.Address.AccountID, NamespaceUID: cfg.NamespaceUID, Name: jobledger.JobName(key)},
			ImageDigest: jobAuthorityDigest, PodTemplate: json.RawMessage(`{}`),
		}}, nil
	})
	authority := installedJobAuthority(t, cfg)
	admission := jobledger.PolicyAdmission{Gate: gate}
	if err := authority.VerifyJobActivation(t.Context(), admission); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("native admission accepted a missing federation enrollment: %v", err)
	}
	target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{ClusterId: cfg.ClusterID, Audience: "urn:iori:workload",
		ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))}
	query, err := InstalledJobDefinition(target, cfg.Scope, cfg.ControllerID, cfg.ClusterID, "urn:iori:workload")
	if err != nil || query.Gate != gate || query.Key != key || query.DefinitionDigest != definition ||
		!proto.Equal(query.Federation, target.LiveWorkloadIdentity) {
		t.Fatalf("reader disagrees with the installed Job authority: %v", err)
	}
	for _, mutate := range []func(*ioriv1.ControllerTarget){
		func(x *ioriv1.ControllerTarget) { x.LiveWorkloadIdentity.Audience = "different" },
		func(x *ioriv1.ControllerTarget) { x.LiveWorkloadIdentity.ClusterId = "foreign" },
		func(x *ioriv1.ControllerTarget) {
			x.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		},
		func(x *ioriv1.ControllerTarget) { x.Target.Generation++ },
		func(x *ioriv1.ControllerTarget) { x.Target.Address.EnvironmentId = "foreign" },
		func(x *ioriv1.ControllerTarget) { x.Current.Spec.Components[0].RunKey = proto.String("other") },
		func(x *ioriv1.ControllerTarget) { x.PlanState = "outdated" },
	} {
		stale := proto.CloneOf(target)
		mutate(stale)
		if _, err := InstalledJobDefinition(stale, cfg.Scope, cfg.ControllerID, cfg.ClusterID, "urn:iori:workload"); err == nil {
			t.Fatal("changed assignment or federation produced a Job definition")
		}
	}

	if err := authority.AuthorizeRun(t.Context(), gate, key, definition); err != nil {
		t.Fatal(err)
	}
	if err := authority.VerifyJobActivation(t.Context(), admission); err != nil {
		t.Fatal(err)
	}
	if _, _, err := authority.Plan(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("native Job accepted a template without the protected launcher: %v", err)
	}
	source.Account = cfg.Scope.Address.AccountID
	if err := authority.AuthorizeRun(t.Context(), gate, key, definition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("native Job accepted credentials for another controller home: %v", err)
	}
}

func TestJobAuthorityRequiresExplicitBaseForOpeningAndNewDispatch(t *testing.T) {
	cfg, target, closed, key, definition := jobAuthorityFixture(t)
	open := closed
	open.Open = true
	original := target.TrustedBuildState
	barrier, checkpoint, _ := jobBarrierFixture(t, &cfg, closed)
	checkpointCalls, planCalls := 0, 0
	cfg.ClosedFences = jobFenceFunc(func(context.Context, jobledger.Gate) (jobledger.ClosedFence, error) {
		checkpointCalls++
		return checkpoint, nil
	})
	cfg.Plans = jobPlanFunc(func(context.Context, JobPlanQuery) (*ApprovedJobPlan, error) {
		planCalls++
		return nil, jobledger.ErrUnavailable
	})
	authority := installedJobAuthority(t, cfg)
	returnToBase := jobTransitionMessage(closed)
	returnToBase.PreviousPolicy, returnToBase.NextPolicy = returnToBase.NextPolicy, &ioriv1.TrustedBuildPolicyEpoch{Generation: 2}
	for _, tc := range []struct {
		name  string
		state *ioriv1.TrustedBuildState
		want  error
	}{
		{"pre-upgrade target response", nil, jobledger.ErrUnavailable},
		{"unknown mode", &ioriv1.TrustedBuildState{Mode: "unknown"}, jobledger.ErrUnavailable},
		{"base mode with open transition", &ioriv1.TrustedBuildState{
			Mode: "base", AssignmentGeneration: closed.Pair.Generation, TransitionOpen: proto.Bool(true),
		}, jobledger.ErrDenied},
		{"pending policy", &ioriv1.TrustedBuildState{Mode: "closed", AssignmentGeneration: closed.Pair.Generation}, jobledger.ErrDenied},
		{"published trusted policy", &ioriv1.TrustedBuildState{Mode: "trusted", PolicyId: "production", PolicyRevision: "v1",
			Generation: 1, PolicyDigest: jobAuthorityDigest, AssignmentGeneration: closed.Pair.Generation}, jobledger.ErrDenied},
		{"published base with a bound transition", &ioriv1.TrustedBuildState{Mode: "base", Generation: 2,
			AssignmentGeneration: closed.Pair.Generation, Transition: returnToBase}, jobledger.ErrDenied},
		{"wrong assignment generation", &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: closed.Pair.Generation + 1}, jobledger.ErrUnavailable},
		{"negative policy generation", &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: closed.Pair.Generation, Generation: -1}, jobledger.ErrUnavailable},
		{"unexpected policy identity", &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: closed.Pair.Generation, PolicyId: "production"}, jobledger.ErrUnavailable},
		{"unexpected policy revision", &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: closed.Pair.Generation, PolicyRevision: "v1"}, jobledger.ErrUnavailable},
		{"unexpected policy digest", &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: closed.Pair.Generation, PolicyDigest: jobAuthorityDigest}, jobledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target.TrustedBuildState = tc.state
			if _, err := authority.AuthorizeOpen(t.Context(), closed, barrier); !errors.Is(err, tc.want) {
				t.Fatalf("open = %v, want %v", err, tc.want)
			}
			if _, _, err := authority.Plan(t.Context(), open, key, definition); !errors.Is(err, tc.want) {
				t.Fatalf("plan = %v, want %v", err, tc.want)
			}
			if err := authority.AuthorizeDispatch(t.Context(), jobledger.PolicyAdmission{Gate: open}, key, definition); !errors.Is(err, tc.want) {
				t.Fatalf("dispatch = %v, want %v", err, tc.want)
			}
			if checkpointCalls != 0 || planCalls != 0 {
				t.Fatalf("inadmissible target reached checkpoint %d or plan reader %d", checkpointCalls, planCalls)
			}
			if err := authority.AuthorizeRun(t.Context(), open, key, definition); err != nil {
				t.Fatalf("historical Job authorization = %v", err)
			}
			for _, action := range []jobledger.Action{jobledger.CloseGate, jobledger.SealRun, jobledger.ReadOpenGate} {
				if err := authority.AuthorizeGate(t.Context(), action, closed); err != nil {
					t.Fatalf("%s authorization = %v", action, err)
				}
			}
		})
	}
	target.TrustedBuildState = original
	original.Generation = 2
	permit, err := authority.AuthorizeOpen(t.Context(), closed, barrier)
	if err != nil || permit.Admission != (jobledger.PolicyAdmission{Gate: closed, PolicyGeneration: 2}) {
		t.Fatalf("explicit base after policy transition: %+v, %v", permit, err)
	}
	if err := authority.AuthorizeDispatch(t.Context(), jobledger.PolicyAdmission{Gate: open}, key, definition); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("old base admission reached dispatch: %v", err)
	}
}

func TestJobAuthorityVerifiesTrustedNativeManifestAndRechecksEpoch(t *testing.T) {
	cfg, target, gate, key, definition := jobAuthorityFixture(t)
	gate.Open = true
	state := target.TrustedBuildState
	state.Mode, state.PolicyId, state.PolicyRevision, state.PolicyDigest = "trusted", "builder", "p2", jobAuthorityDigest
	state.Generation, state.TransitionOpen, state.RequiredPlatforms = 3, proto.Bool(false), []string{"linux/amd64"}
	manifest := "sha256:" + strings.Repeat("b", 64)
	actual, err := spec.ParseImage("registry.example/team/task@" + manifest)
	if err != nil {
		t.Fatal(err)
	}
	admission := jobledger.PolicyAdmission{Gate: gate, PolicyGeneration: 3, PolicyID: "builder", PolicyRevision: "p2",
		PolicyDigest: jobAuthorityDigest, ManifestDigest: manifest, UsableUntil: time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)}
	var calls int
	var duringCheck func()
	var proofErr error
	cfg.TrustedImages = jobTrustedCheckFunc(func(_ context.Context, address store.Address, policy *ioriv1.TrustedBuildState,
		declared *ioriv1.ComponentSpec, native spec.Image) (time.Time, error) {
		calls++
		if address != key.Address || policy.GetGeneration() != admission.PolicyGeneration || policy.GetPolicyDigest() != admission.PolicyDigest ||
			declared.GetComponentId() != key.ComponentID || declared.GetImage() != "registry.example/team/task@"+jobAuthorityDigest || native != actual {
			t.Fatalf("unchecked OCI decision request for %v, %v, %v, %v", address, policy, declared, native)
		}
		if duringCheck != nil {
			duringCheck()
		}
		return time.Now().Add(time.Minute), proofErr
	})
	authority := installedJobAuthority(t, cfg)
	verify := func(reservation jobledger.PolicyAdmission, image spec.Image) error {
		return authority.VerifyTrustedJobAdmission(t.Context(), reservation, key, definition, image)
	}
	old := admission
	old.PolicyGeneration--
	if err := verify(old, actual); !errors.Is(err, jobledger.ErrStale) || calls != 0 {
		t.Fatalf("old activation reached registry = %v, calls %d", err, calls)
	}
	foreign := actual
	foreign.Digest = jobAuthorityDigest
	if err := verify(admission, foreign); !errors.Is(err, jobledger.ErrDenied) || calls != 0 {
		t.Fatalf("foreign native manifest reached registry = %v, calls %d", err, calls)
	}
	proofErr = trustedimage.ErrDenied
	if err := verify(admission, actual); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("denied OCI approval = %v", err)
	}
	proofErr = nil
	duringCheck = func() { state.TransitionOpen = proto.Bool(true) }
	if err := verify(admission, actual); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("policy staged during proof = %v", err)
	}
	state.TransitionOpen, duringCheck = proto.Bool(false), nil
	if err := verify(admission, actual); err != nil || calls != 3 {
		t.Fatalf("fresh exact native approval = %v, calls %d", err, calls)
	}
}

func TestJobAuthorityOpensPublishedReturnToBaseWithAcceptedProofs(t *testing.T) {
	cfg, target, gate, key, definition := jobAuthorityFixture(t)
	journal, checkpoint, _ := jobBarrierFixture(t, &cfg, gate)
	state := target.TrustedBuildState
	state.Generation, state.TransitionOpen = 2, proto.Bool(false)
	state.Transition = jobTransitionMessage(gate)
	state.Transition.PreviousPolicy, state.Transition.NextPolicy = state.Transition.NextPolicy,
		&ioriv1.TrustedBuildPolicyEpoch{Generation: 2}
	intent, err := publishedTransition(target, gate.Scope.InstallationID, gate.Scope.Address, gate.ControllerID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	transition := jobledger.BarrierSubmission{ObservedAt: journal.ObservedAt, Proofs: slices.Clone(journal.Proofs)}
	var keys []fenceproof.TrustedKey
	for i := range transition.Proofs {
		proof := &transition.Proofs[i]
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		scopes := []fenceproof.Scope{{Kind: proof.Target.Kind, TargetID: proof.Target.TargetID, Mechanism: proof.Mechanism}}
		key := fenceproof.TrustedKey{Issuer: proof.Target.Kind, KeyID: "transition", PublicKey: public, Scopes: scopes}
		keys = append(keys, key)
		signer, err := fenceproof.NewTransitionSigner(intent.InstallationID, "job-barrier-test", key.Issuer, key.KeyID, private, scopes)
		if err != nil {
			t.Fatal(err)
		}
		proof.Attestation, err = signer.Sign(now, *intent, fenceproof.Attempt{
			Address: intent.Address, Generation: gate.Pair.Generation, Revision: gate.Pair.Revision, TargetsDigest: gate.Pair.TargetsDigest,
			RequestedAt: checkpoint.ReadyAt, ObservedAt: transition.ObservedAt, Kind: proof.Target.Kind, TargetID: proof.Target.TargetID,
			Mechanism: proof.Mechanism, EvidenceRef: proof.EvidenceRef,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg.TransitionBarrier, err = fenceproof.NewTransitionVerifier(intent.InstallationID, "job-barrier-test", keys)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ClosedFences = jobFenceFunc(func(context.Context, jobledger.Gate) (jobledger.ClosedFence, error) { return checkpoint, nil })
	const operation = "ior-00000000000000003"
	bundle, err := fenceproof.ActivationBundleDigest(*intent, operation, transition.ObservedAt, transition.Proofs)
	if err != nil {
		t.Fatal(err)
	}
	target.ActiveTrustedBuildBarrier = &ioriv1.TrustedBuildBarrierActivation{OperationId: operation, BundleDigest: bundle,
		ExpiresAt: timestamppb.New(now.Add(5 * time.Minute))}
	authority := installedJobAuthority(t, cfg)
	if _, err := authority.AuthorizeOpen(t.Context(), gate, journal); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("ordinary proofs allowed exact return-to-base opening = %v", err)
	}
	permit, err := authority.AuthorizeOpen(t.Context(), gate, transition)
	if err != nil || permit.BarrierDigest != bundle || permit.Admission != (jobledger.PolicyAdmission{Gate: gate, PolicyGeneration: 2, ActivationBundleDigest: bundle}) {
		t.Fatalf("accepted transition proofs did not open exact base epoch: %+v, %v", permit, err)
	}
	target.ActiveTrustedBuildBarrier.ExpiresAt = timestamppb.New(now.Add(4 * time.Minute))
	if _, err := authority.AuthorizeOpen(t.Context(), gate, transition); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("different accepted expiry opened the gate = %v", err)
	}
	admission := permit.Admission
	admission.Gate.Open = true
	target.ActiveTrustedBuildBarrier.ExpiresAt = timestamppb.New(now.Add(-time.Minute))
	if pin, err := authority.ReadOpenActivation(t.Context(), admission.Gate); err != nil || pin != bundle {
		t.Fatalf("durable activation not readable after proof expiry = %q, %v", pin, err)
	}
	if err := authority.AuthorizeDispatch(t.Context(), admission, key, definition); err != nil {
		t.Fatalf("active base dispatch with exact accepted digest = %v", err)
	}
	target.ActiveTrustedBuildBarrier.BundleDigest = jobAuthorityDigest
	if err := authority.AuthorizeDispatch(t.Context(), admission, key, definition); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("changed accepted digest authorized dispatch = %v", err)
	}
	if err := authority.VerifyJobActivation(t.Context(), admission); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("changed accepted digest authorized webhook = %v", err)
	}
}

type jobTrustedCheckFunc func(context.Context, store.Address, *ioriv1.TrustedBuildState, *ioriv1.ComponentSpec, spec.Image) (time.Time, error)

func (f jobTrustedCheckFunc) CheckTrustedImage(ctx context.Context, address store.Address, policy *ioriv1.TrustedBuildState,
	declared *ioriv1.ComponentSpec, actual spec.Image) (time.Time, error) {
	return f(ctx, address, policy, declared, actual)
}

func TestJobAuthorityReadsOnlyExactPendingFenceTransition(t *testing.T) {
	cfg, target, gate, _, _ := jobAuthorityFixture(t)
	authority := installedJobAuthority(t, cfg)
	if intent, err := authority.ReadFenceTransition(t.Context(), gate); err != nil || intent != nil {
		t.Fatalf("ordinary assignment = %+v, %v", intent, err)
	}
	target.Target.Mode = "pending_barrier"
	target.TrustedBuildState.Mode = "closed"
	target.TrustedBuildState.Transition = jobTransitionMessage(gate)
	want := fenceproof.TransitionIntent{
		InstallationID: gate.Scope.InstallationID, Address: fenceproof.Address(gate.Scope.Address),
		NextPolicy:                   fenceproof.TransitionPolicy{ID: "builder", Revision: "v1", Digest: jobAuthorityDigest, Generation: 1},
		PreviousAssignmentGeneration: gate.Pair.Generation - 1, SuccessorGeneration: gate.Pair.Generation,
		DesiredRevision: gate.Pair.Revision, TargetsDigest: gate.Pair.TargetsDigest,
		ControllerSubjectID: gate.ControllerID, AssignmentOperationID: "ior-binding",
	}
	if intent, err := authority.ReadFenceTransition(t.Context(), gate); err != nil || intent == nil || *intent != want {
		t.Fatalf("pending assignment = %+v, %v", intent, err)
	}
	source := cfg.Targets.(*targetFixture)
	for _, tc := range []struct {
		name   string
		change func(*ioriv1.ControllerTarget)
	}{
		{"foreign scope", func(c *ioriv1.ControllerTarget) { c.Target.Address.ProjectId = "another-project" }},
		{"foreign inventory", func(c *ioriv1.ControllerTarget) { c.ProtectedTargets[0].TargetId = "different-target" }},
		{"foreign controller", func(c *ioriv1.ControllerTarget) {
			c.TrustedBuildState.Transition.ControllerSubjectId = "another-controller"
		}},
		{"foreign policy epoch", func(c *ioriv1.ControllerTarget) { c.TrustedBuildState.Transition.PreviousPolicy.Generation++ }},
		{"foreign revision", func(c *ioriv1.ControllerTarget) { c.TrustedBuildState.Transition.Revision++ }},
		{"missing transition", func(c *ioriv1.ControllerTarget) { c.TrustedBuildState.Transition = nil }},
		{"already published base", func(c *ioriv1.ControllerTarget) {
			c.Target.Mode, c.TrustedBuildState.Mode = "active", "base"
			c.TrustedBuildState.Generation = 2
			transition := c.TrustedBuildState.Transition
			transition.PreviousPolicy, transition.NextPolicy = transition.NextPolicy, &ioriv1.TrustedBuildPolicyEpoch{Generation: 2}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(target)
			tc.change(source.reply)
			if intent, err := authority.ReadFenceTransition(t.Context(), gate); err == nil || intent != nil {
				t.Fatalf("altered target = %+v, %v", intent, err)
			}
		})
	}
	if err := authority.AuthorizeGate(t.Context(), jobledger.SealRun, gate); err != nil {
		t.Fatalf("active transition blocked drain/read authority: %v", err)
	}
}

func jobTransitionMessage(gate jobledger.Gate) *ioriv1.TrustedBuildTransition {
	return &ioriv1.TrustedBuildTransition{
		PreviousPolicy: &ioriv1.TrustedBuildPolicyEpoch{},
		NextPolicy: &ioriv1.TrustedBuildPolicyEpoch{PolicyId: "builder", PolicyRevision: "v1",
			PolicyDigest: jobAuthorityDigest, Generation: 1},
		PredecessorAssignmentGeneration: gate.Pair.Generation - 1, SuccessorAssignmentGeneration: gate.Pair.Generation,
		Revision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest,
		ControllerSubjectId: gate.ControllerID, AssignmentOperationId: "ior-binding",
	}
}

const jobAuthorityDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func jobAuthorityFixture(t *testing.T) (JobAuthorityConfig, *ioriv1.ControllerTarget, jobledger.Gate, jobledger.Key, string) {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	cfg := JobAuthorityConfig{Scope: jobledger.Scope{InstallationID: "installation", OwnerID: "job-owner",
		TargetID: "job-slots", Address: address}, ControllerID: "sa-controller", ClusterID: "cluster", NamespaceUID: "ns-uid"}
	gate := jobledger.Gate{Scope: cfg.Scope, ControllerID: cfg.ControllerID, Pair: jobledger.Pair{Generation: 7, Revision: 11}}
	key := jobledger.Key{InstallationID: cfg.Scope.InstallationID, Address: address, ComponentID: "task", RunKey: "Run-1"}
	image := "registry.example/team/task@" + jobAuthorityDigest
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "worker", Kind: "worker", Image: image},
		{ComponentId: key.ComponentID, Kind: "job", RunKey: proto.String(key.RunKey), Image: image},
	}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	target := &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{
		Generation: gate.Pair.Generation, Revision: proto.Int64(gate.Pair.Revision), Mode: "active",
		Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: gate.Pair.Generation},
		Current: &ioriv1.SpecSnapshot{Revision: gate.Pair.Revision, SpecDigest: normalized.Digest,
			NormalizationVersion: spec.Version3, Spec: normalized.Spec},
	}
	for _, component := range normalized.Spec.Components {
		id := component.GetComponentId()
		target.Current.ComponentFingerprints = append(target.Current.ComponentFingerprints,
			&ioriv1.ComponentFingerprint{ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id]})
	}
	setJobAuthorityInventory(t, target, &gate, []store.FenceTarget{
		{Kind: "jobs", TargetID: cfg.Scope.TargetID}, {Kind: "workloads", TargetID: "pods"},
	})
	cfg.Targets = &targetFixture{Controller: cfg.ControllerID, Account: address.AccountID, reply: target}
	return cfg, target, gate, key, normalized.ComponentFingerprints[key.ComponentID]
}

func setJobAuthorityInventory(t *testing.T, target *ioriv1.ControllerTarget, gate *jobledger.Gate, inventory []store.FenceTarget) {
	t.Helper()
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	target.ProtectedTargets = nil
	for _, item := range canonical {
		target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
	target.ProtectedTargetsDigest, gate.Pair.TargetsDigest = digest, digest
}

func installedJobAuthority(t *testing.T, cfg JobAuthorityConfig) *JobAuthority {
	t.Helper()
	authority, err := NewJobAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

type jobFenceFunc func(context.Context, jobledger.Gate) (jobledger.ClosedFence, error)

func (f jobFenceFunc) ReadClosedFence(ctx context.Context, gate jobledger.Gate) (jobledger.ClosedFence, error) {
	return f(ctx, gate)
}

func jobBarrierFixture(t *testing.T, cfg *JobAuthorityConfig, gate jobledger.Gate) (jobledger.BarrierSubmission, jobledger.ClosedFence, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	observed := now.Add(-3 * time.Second)
	ref := "fence-" + strings.Repeat("1", 64)
	checkpoint := jobledger.ClosedFence{Gate: gate, ReadyAt: observed.Add(-time.Second), MeasuredAt: now, EvidenceRef: ref}
	var keys []fenceproof.TrustedKey
	submission := jobledger.BarrierSubmission{ObservedAt: observed}
	for _, scope := range []fenceproof.Scope{
		{Kind: "jobs", TargetID: cfg.Scope.TargetID, Mechanism: jobledger.FenceMechanism},
		{Kind: "workloads", TargetID: "pods", Mechanism: jobledger.FenceMechanism},
	} {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := fenceproof.NewSigner("job-barrier-test", scope.Kind, "v1", private, []fenceproof.Scope{scope})
		if err != nil {
			t.Fatal(err)
		}
		issued := now
		evidence := "deployment-fence"
		if scope.Kind == "jobs" {
			issued = observed
			evidence = ref
		}
		attempt := fenceproof.Attempt{
			Address: fenceproof.Address(gate.Scope.Address), Generation: gate.Pair.Generation, Revision: gate.Pair.Revision,
			TargetsDigest: gate.Pair.TargetsDigest, RequestedAt: checkpoint.ReadyAt, ObservedAt: observed,
			Kind: scope.Kind, TargetID: scope.TargetID, Mechanism: scope.Mechanism, EvidenceRef: evidence,
		}
		encoded, err := signer.Sign(issued, attempt)
		if err != nil {
			t.Fatal(err)
		}
		submission.Proofs = append(submission.Proofs, fenceproof.Proof{
			Target:    store.FenceTarget{Kind: scope.Kind, TargetID: scope.TargetID},
			Mechanism: scope.Mechanism, EvidenceRef: evidence, Attestation: encoded,
		})
		keys = append(keys, fenceproof.TrustedKey{Issuer: scope.Kind, KeyID: "v1", PublicKey: public, Scopes: []fenceproof.Scope{scope}})
	}
	verifier, err := fenceproof.NewVerifier("job-barrier-test", keys)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Barrier = verifier
	return submission, checkpoint, observed.Add(5 * time.Minute)
}

type jobPlanFunc func(context.Context, JobPlanQuery) (*ApprovedJobPlan, error)

func (f jobPlanFunc) ReadJobPlan(ctx context.Context, query JobPlanQuery) (*ApprovedJobPlan, error) {
	return f(ctx, query)
}
