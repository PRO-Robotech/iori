// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"strings"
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
	t.Run("material grant reads the live order without asking for the protected Secret", func(t *testing.T) {
		scoped := profile
		scoped.AccountCA = dbordereffect.CNPGAccountCAEnrollment{
			AccountID: scoped.Namespace.Scope.Address.AccountID, RootDERSHA256: "sha256:" + strings.Repeat("d", 64),
			CASecret:        dbordereffect.CNPGMaterialItem{Name: "account-server-ca", UID: nativePlanUID(60)},
			CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:pki:root-publisher", UID: nativePlanUID(64)},
			TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:cert-manager:issuer", UID: nativePlanUID(65)},
		}
		cfg := CNPGQualificationStateConfig{
			Namespace: scoped.Namespace, ControllerID: bridge.controller, Targets: bridge,
			ReadProfile: func(context.Context) (dbordereffect.CNPGOrderPlanProfile, error) { return scoped, nil },
		}
		target, err := cfg.bindTarget()
		if err != nil {
			t.Fatal(err)
		}
		journal := dborderowner.QualificationOrder{Accepted: accepted, Frozen: true}
		reader := &CNPGQualificationStateReader{config: cfg, target: target,
			readOrder: func(_ context.Context, got dborderowner.EffectOrder) (dborderowner.QualificationOrder, error) {
				if got != order {
					t.Fatalf("wanted the exact order, got %+v", got)
				}
				return journal, nil
			}}
		state, selected, err := reader.ReadForMaterialGrant(t.Context(), order)
		if err != nil || selected != scoped || state.Namespace != cfg.Namespace || state.Accepted != accepted || !state.Frozen || state.TLSSecretUID != "" {
			t.Fatalf("incorrect material grant basis %+v (%v)", state, err)
		}
		if _, err := reader.Read(t.Context(), order); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("qualification can skip the required TLS Secret UID: %v", err)
		}
		journal.Accepted.AssignmentGeneration++
		if _, stale, err := reader.ReadForMaterialGrant(t.Context(), order); !errors.Is(err, dborderowner.ErrDenied) || stale != (dbordereffect.CNPGOrderPlanProfile{}) {
			t.Fatalf("stale target reached the material grant: %v", err)
		}
	})
	t.Run("confirmed enrollment bounds WAL state", func(t *testing.T) {
		until := time.Now().Add(time.Minute)
		var checks, reads int
		cfg := CNPGQualificationStateConfig{
			Namespace: profile.Namespace, ControllerID: bridge.controller, Targets: bridge,
			ReadProfile: func(context.Context) (dbordereffect.CNPGOrderPlanProfile, error) { return profile, nil },
			ValidUntil:  until,
			ConfirmAssignment: func(ctx context.Context) error {
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(until) {
					t.Fatal("qualification read exceeded the assignment lease")
				}
				checks++
				if checks == 2 {
					return dborderowner.ErrDenied
				}
				return nil
			},
		}
		target, err := cfg.bindTarget()
		if err != nil {
			t.Fatal(err)
		}
		reader := &CNPGQualificationStateReader{config: cfg, target: target,
			readOrder: func(context.Context, dborderowner.EffectOrder) (dborderowner.QualificationOrder, error) {
				reads++
				return dborderowner.QualificationOrder{Accepted: accepted}, nil
			}}
		if state, err := reader.Read(t.Context(), order); !errors.Is(err, dborderowner.ErrUnavailable) ||
			state != (dbordereffect.CNPGQualificationState{}) || checks != 2 || reads != 1 {
			t.Fatalf("assignment withdrawal after the WAL read released state: %+v (%v)", state, err)
		}
		reader.config.ValidUntil = time.Now().Add(-time.Second)
		if state, err := reader.Read(t.Context(), order); !errors.Is(err, dborderowner.ErrUnavailable) ||
			state != (dbordereffect.CNPGQualificationState{}) || checks != 2 || reads != 1 {
			t.Fatalf("an expired lease opened the WAL reader: %+v (%v)", state, err)
		}
	})
}
