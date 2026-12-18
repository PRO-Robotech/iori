// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGQualificationStateBindsCurrentTargetAndJournal(t *testing.T) {
	plan, _ := nativePlanFixture(t)
	_, bridge := newBridgeFixture(t)
	profile := plan.CNPG.Profile
	orders, err := projectTarget(bridge.target, bridge.scope, "service_account:"+bridge.controller, nil)
	if err != nil || len(orders) != 1 {
		t.Fatalf("fixture target: %v", err)
	}
	source := orders[0]
	order := dborderowner.EffectOrder{Key: source.Key, AttemptID: bridgeAttempt, DecisionID: bridgeDecision}
	accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
		Key: source.Key, Class: source.Class, AttemptID: order.AttemptID, DecisionID: order.DecisionID,
		ControllerSubjectID: source.ControllerSubjectID, AssignmentGeneration: source.AssignmentGeneration,
		SpecRevision: source.SpecRevision, SpecDigest: source.SpecDigest, ProtectedTargetsDigest: source.ProtectedTargetsDigest,
	}, EvidenceDigest: bridgeDigest, AcceptedAt: time.Now().UTC()}
	for _, test := range []struct {
		name          string
		change        func(*bridgeFixture, *dbordereffect.CNPGOrderPlanProfile, *dborderowner.QualificationOrder)
		duringProfile bool
		want          error
	}{
		{"exact", nil, false, nil},
		{"closed", func(_ *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, state *dborderowner.QualificationOrder) {
			state.Closed = true
		}, false, nil},
		{"frozen", func(_ *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, state *dborderowner.QualificationOrder) {
			state.Frozen = true
		}, false, nil},
		{"stale generation", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.target.Target.Generation++
		}, false, dborderowner.ErrDenied},
		{"reassignment during profile read", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.target.Target.Generation++
		}, true, dborderowner.ErrDenied},
		{"stale revision", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.target.Current.Revision++
			b.target.Target.Revision = proto.Int64(b.target.Current.Revision)
		}, false, dborderowner.ErrDenied},
		{"foreign project", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.target.Target.Address.ProjectId = "different-project"
		}, false, dborderowner.ErrUnavailable},
		{"wrong controller", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.controller = "other-controller"
		}, false, dborderowner.ErrDenied},
		{"nonactive assignment", func(b *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			b.target.Target.Mode = "preparing"
		}, false, dborderowner.ErrDenied},
		{"replacement namespace", func(_ *bridgeFixture, p *dbordereffect.CNPGOrderPlanProfile, _ *dborderowner.QualificationOrder) {
			p.Namespace.NamespaceUID = nativePlanUID(40)
		}, false, dborderowner.ErrDenied},
		{"different admitted decision", func(_ *bridgeFixture, _ *dbordereffect.CNPGOrderPlanProfile, state *dborderowner.QualificationOrder) {
			state.Accepted.DecisionID = nativePlanUID(40)
		}, false, dborderowner.ErrDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := *bridge
			b.target = proto.CloneOf(bridge.target)
			observed := profile
			journal := dborderowner.QualificationOrder{Accepted: accepted}
			cfg := CNPGQualificationStateConfig{
				Namespace: profile.Namespace, ControllerID: bridge.controller, Targets: &b,
				ReadProfile: func(context.Context) (dbordereffect.CNPGOrderPlanProfile, error) {
					if test.duringProfile {
						test.change(&b, &observed, &journal)
					}
					return observed, nil
				},
			}
			target, err := cfg.bindTarget()
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil && !test.duringProfile {
				test.change(&b, &observed, &journal)
			}
			reader := &CNPGQualificationStateReader{config: cfg, target: target,
				readOrder: func(_ context.Context, query dborderowner.EffectOrder) (dborderowner.QualificationOrder, error) {
					if query != order {
						t.Fatal("registry selector changed")
					}
					return journal, nil
				}}
			state, err := reader.Read(t.Context(), order)
			if !errors.Is(err, test.want) {
				t.Fatalf("want %v, got %v", test.want, err)
			}
			if test.want != nil {
				if state != (dbordereffect.CNPGQualificationState{}) {
					t.Fatalf("failed read leaked state: %+v", state)
				}
				return
			}
			digest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
			if err != nil || state.Accepted != accepted || state.Current != accepted.Admission ||
				state.Namespace != profile.Namespace || state.ProfileDigest != digest ||
				state.Frozen != journal.Frozen || state.Closed != journal.Closed {
				t.Fatalf("incorrect qualification state: %+v", state)
			}
		})
	}
}
