// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	bridgeAttempt  = "00000000-0000-4000-8000-000000000001"
	bridgeDecision = "00000000-0000-4000-8000-000000000002"
	bridgeNS       = "00000000-0000-4000-8000-000000000003"
)

var bridgeDigest = "sha256:" + strings.Repeat("a", 64)

func TestDiscoverDatabaseOrders(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*bridgeFixture)
		want  error
	}{
		{"exact declaration", func(*bridgeFixture) {}, nil},
		{"foreign target", func(f *bridgeFixture) { f.target.Target.Address.AccountId = "other-account" }, dborderowner.ErrUnavailable},
		{"denied by installed controller reader", func(f *bridgeFixture) { f.targetErr = status.Error(codes.NotFound, "private") }, dborderowner.ErrDenied},
		{"pending barrier", func(f *bridgeFixture) { f.target.Target.Mode = "pending_barrier" }, dborderowner.ErrDenied},
		{"outdated assignment", func(f *bridgeFixture) { f.target.PlanState = "outdated" }, dborderowner.ErrDenied},
		{"wrong revision", func(f *bridgeFixture) { f.target.Current.Revision++ }, dborderowner.ErrUnavailable},
		{"wrong inventory", func(f *bridgeFixture) { f.target.ProtectedTargets[0].TargetId = "other-workload" }, dborderowner.ErrUnavailable},
		{"changed class without digest", func(f *bridgeFixture) { f.target.Current.Spec.DatabaseRequests[0].Class = "postgres-large" }, dborderowner.ErrUnavailable},
		{"changed order without digest", func(f *bridgeFixture) { f.target.Current.Spec.DatabaseRequests[0].Id = "foreign" }, dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			tc.alter(f)
			orders, err := bridge.Discover(t.Context())
			if !errors.Is(err, tc.want) {
				t.Fatalf("discover error: %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if len(orders) != 0 {
					t.Fatalf("failed discovery returned orders: %+v", orders)
				}
			} else if len(orders) != 1 || orders[0].Key.RequestID != "primary" || orders[0].Key.Scope != f.scope ||
				orders[0].Class != spec.DatabaseClassPostgresSmall || orders[0].SpecDigest != f.target.Current.SpecDigest {
				t.Fatalf("unexpected discovered order: %+v", orders)
			}
			f.assertCalls(t, "target")
		})
	}
}

func TestDatabaseOrderRequiresCurrentExactAdmission(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*bridgeFixture)
		want  error
		calls []string
	}{
		{"scope denial", func(f *bridgeFixture) { f.admissionErr = dborderowner.ErrDenied }, dborderowner.ErrDenied, []string{"target", "find", "admit"}},
		{"foreign signed decision", func(f *bridgeFixture) {
			f.alterAdmission = func(admission *dborderowner.Admission) { admission.Key.Scope.Address.ProjectID = "other-project" }
		}, dborderowner.ErrDenied, []string{"target", "find", "admit"}},
		{"source changes after admission", func(f *bridgeFixture) {
			f.alterAdmission = func(*dborderowner.Admission) { f.target.Target.Generation++ }
		}, dborderowner.ErrConflict, []string{"target", "find", "admit", "target"}},
		{"ownership lost after admission", func(f *bridgeFixture) {
			f.alterAdmission = func(*dborderowner.Admission) { f.targetErr = status.Error(codes.PermissionDenied, "private") }
		}, dborderowner.ErrDenied, []string{"target", "find", "admit", "target"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			tc.alter(f)
			f.reconcile(t, bridge, tc.want)
			f.assertCalls(t, tc.calls...)
		})
	}
	bridge, f := newBridgeFixture(t)
	config := bridge.config
	config.Effects = nil
	if _, err := NewAdmittedOrderCoordinator(config); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("accepted a missing physical authority: %v", err)
	}
	config = bridge.config
	f.controller = "foreign-controller"
	if _, err := NewAdmittedOrderCoordinator(config); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("accepted a foreign controller client: %v", err)
	}
}

func TestAdmitOrderReturnsConfirmedAdmissionWithoutEffects(t *testing.T) {
	for _, scenario := range []string{"confirmed", "lost WAL confirmation", "revoked before confirmation"} {
		t.Run(scenario, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			cfg, reader := nativeAdmissionFixture(bridge, f)
			signer, err := NewNativeAdmissionAuthority(cfg)
			if err != nil {
				t.Fatal(err)
			}
			checks := dborderproof.Checks{Admission: func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
				return scenario != "revoked before confirmation", time.Now().Add(15 * time.Second), nil
			}}
			verifier, err := dborderproof.NewVerifier(cfg.Settings, map[dborderproof.Role]dborderproof.VerificationKey{
				dborderproof.AdmissionRole: {Issuer: cfg.Key.Issuer, KeyID: cfg.Key.KeyID, PublicKey: cfg.Key.PrivateKey.Public().(ed25519.PublicKey)},
			}, checks)
			if err != nil {
				t.Fatal(err)
			}
			bridge.config.Admission, f.admissionVerifier = signer, verifier
			switch scenario {
			case "lost WAL confirmation":
				f.loseWrite = "accept"
				f.admitOrder(t, bridge, dborderowner.ErrUnavailable)
			case "revoked before confirmation":
				f.admitOrder(t, bridge, dborderowner.ErrDenied)
				if f.order != (dborderowner.Order{}) {
					t.Fatalf("revoked admission reached the durable registry: %+v", f.order)
				}
				f.assertCalls(t, "target", "find", "target", "accept")
				reader.assertCalls(t, "target")
				return
			default:
				if accepted := f.admitOrder(t, bridge, nil); accepted != f.order.Accepted ||
					accepted.DecisionID == "" || accepted.AttemptID == "" || accepted.AttemptID == accepted.DecisionID {
					t.Fatalf("unexpected confirmed admission: %+v", accepted)
				}
			}
			f.assertCalls(t, "target", "find", "target", "accept")
			reader.assertCalls(t, "target")

			f.findErr = dborderowner.ErrUnavailable
			f.admitOrder(t, bridge, dborderowner.ErrUnavailable)
			f.assertCalls(t, "target", "find")
			f.findErr = nil
			if replay := f.admitOrder(t, bridge, nil); replay != f.order.Accepted {
				t.Fatalf("replay did not return the original WAL-confirmed admission: %+v", replay)
			}
			f.assertCalls(t, "target", "find")
			reader.assertCalls(t)
		})
	}
}

func nativeAdmissionFixture(bridge *Coordinator, writer *bridgeFixture) (NativeAdmissionConfig, *bridgeFixture) {
	reader := *writer
	reader.target = proto.CloneOf(writer.target)
	reader.calls = nil
	return NativeAdmissionConfig{
		Targets: &reader,
		Settings: dborderproof.Settings{Scope: writer.scope, Audience: "database-owner", ControllerSubjectID: "service_account:" + writer.controller,
			CNPGWriter:    dborderproof.Principal{Name: "system:serviceaccount:db-infra:writer", UID: writer.resources.DatabaseUID},
			BindingWriter: dborderproof.Principal{Name: "broker", UID: writer.resources.RuntimeRoleUID},
			ClusterID:     bridge.config.ClusterID, NamespaceUID: bridge.config.NamespaceUID, Vault: bridge.config.Vault},
		Key: dborderproof.SigningKey{Issuer: "provider", KeyID: "admission", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))},
		Authorize: func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
			return true, time.Now().Add(15 * time.Second), nil
		},
	}, &reader
}

func TestNativeAdmissionRejectsUnapprovedOrStaleOrder(t *testing.T) {
	cases := []struct {
		name  string
		alter func(*NativeAdmissionConfig, *bridgeFixture, *SourceOrder)
		want  error
	}{
		{name: "foreign scope", alter: func(_ *NativeAdmissionConfig, _ *bridgeFixture, s *SourceOrder) {
			s.Key.Scope.Address.ProjectID = "foreign-project"
		}, want: dborderowner.ErrDenied},
		{name: "foreign controller", alter: func(_ *NativeAdmissionConfig, _ *bridgeFixture, s *SourceOrder) {
			s.ControllerSubjectID = "service_account:foreign"
		}, want: dborderowner.ErrDenied},
		{name: "stale assignment", alter: func(_ *NativeAdmissionConfig, reader *bridgeFixture, _ *SourceOrder) {
			reader.target.Target.Generation++
		}, want: dborderowner.ErrDenied},
		{name: "different declaration digest", alter: func(_ *NativeAdmissionConfig, _ *bridgeFixture, s *SourceOrder) {
			s.SpecDigest = bridgeDigest
		}, want: dborderowner.ErrDenied},
		{name: "target withheld", alter: func(_ *NativeAdmissionConfig, reader *bridgeFixture, _ *SourceOrder) {
			reader.targetErr = status.Error(codes.PermissionDenied, "fixture")
		}, want: dborderowner.ErrDenied},
		{name: "target unavailable", alter: func(_ *NativeAdmissionConfig, reader *bridgeFixture, _ *SourceOrder) {
			reader.targetErr = status.Error(codes.Unavailable, "fixture")
		}, want: dborderowner.ErrUnavailable},
		{name: "provider policy denies", alter: func(cfg *NativeAdmissionConfig, _ *bridgeFixture, _ *SourceOrder) {
			cfg.Authorize = func(context.Context, dborderowner.Admission) (bool, time.Time, error) { return false, time.Time{}, nil }
		}, want: dborderowner.ErrDenied},
		{name: "provider decision expired", alter: func(cfg *NativeAdmissionConfig, _ *bridgeFixture, _ *SourceOrder) {
			cfg.Authorize = func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
				return true, time.Now().Add(-time.Second), nil
			}
		}, want: dborderowner.ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bridge, writer := newBridgeFixture(t)
			source, err := bridge.target.readOrderSource(t.Context(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			cfg, reader := nativeAdmissionFixture(bridge, writer)
			tc.alter(&cfg, reader, &source)
			authority, err := NewNativeAdmissionAuthority(cfg)
			if err != nil {
				t.Fatal(err)
			}
			fact, proof, err := authority.Admit(t.Context(), source)
			if !errors.Is(err, tc.want) || fact != (dborderowner.Admission{}) || len(proof) != 0 {
				t.Fatalf("unexpected admission result: %+v, proof bytes %d, error %v", fact, len(proof), err)
			}
		})
	}
	bridge, writer := newBridgeFixture(t)
	cfg, _ := nativeAdmissionFixture(bridge, writer)
	cfg.Authorize = nil
	if _, err := NewNativeAdmissionAuthority(cfg); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("constructed a signer without independent provider policy: %v", err)
	}
}

func TestAdmitOrderRejectsSpecChangeDuringDecision(t *testing.T) {
	bridge, f := newBridgeFixture(t)
	f.alterAdmission = func(*dborderowner.Admission) {
		current := f.target.Current
		current.Spec.Components[0].ReadinessProbe.Path = "/changed"
		normalized, err := spec.NormalizeV1(current.Spec, current.NormalizationVersion)
		if err != nil {
			t.Fatal(err)
		}
		current.Spec, current.SpecDigest = normalized.Spec, normalized.Digest
		current.Revision++
		f.target.Target.Revision = proto.Int64(current.Revision)
	}
	f.admitOrder(t, bridge, dborderowner.ErrConflict)
	f.assertCalls(t, "target", "find", "admit", "target")
}

func TestDatabaseOrderReplaysAcrossTargetUpdates(t *testing.T) {
	bridge, f := newBridgeFixture(t)
	f.pending = "resources"
	if result := f.reconcile(t, bridge, nil); result.Stage != AcceptedStage {
		t.Fatalf("unexpected pending stage: %+v", result)
	}
	accepted := f.order.Accepted
	f.assertCalls(t, "target", "find", "admit", "target", "accept", "expected", "resources")
	f.target.Target.Generation++
	f.pending = "binding"
	if result := f.reconcile(t, bridge, nil); result.Stage != ResourcesPinnedStage {
		t.Fatalf("unexpected resources stage: %+v", result)
	}
	f.assertCalls(t, "target", "find", "expected", "resources", "pin", "binding")
	f.pending = ""
	published := f.reconcile(t, bridge, nil)
	f.assertCalls(t, "target", "find", "expected", "binding", "publish")
	if published.Stage != PublishedStage || published.Publication == nil || f.order.Accepted != accepted {
		t.Fatalf("admission or publication changed: %+v", published)
	}
	f.target.Target.Generation++
	replay := f.reconcile(t, bridge, nil)
	f.assertCalls(t, "target", "find", "expected")
	if replay.Stage != PublishedStage || replay.Publication == nil || *replay.Publication != *published.Publication {
		t.Fatalf("replay returned different immutable binding: %+v", replay)
	}
}

func TestDatabaseOrderRecoversPartialRegistryWrites(t *testing.T) {
	for _, tc := range []struct {
		phase      string
		first      []string
		retryCalls []string
	}{
		{"accept", []string{"target", "find", "admit", "target", "accept"}, []string{"target", "find", "expected", "resources", "pin", "binding", "publish"}},
		{"pin", []string{"target", "find", "admit", "target", "accept", "expected", "resources", "pin"}, []string{"target", "find", "expected", "binding", "publish"}},
		{"publish", []string{"target", "find", "admit", "target", "accept", "expected", "resources", "pin", "binding", "publish"}, []string{"target", "find", "expected"}},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			f.loseWrite = tc.phase
			f.reconcile(t, bridge, dborderowner.ErrUnavailable)
			f.assertCalls(t, tc.first...)
			result := f.reconcile(t, bridge, nil)
			f.assertCalls(t, tc.retryCalls...)
			if result.Stage != PublishedStage || result.Publication == nil || result.Publication.AttemptID != bridgeAttempt {
				t.Fatalf("finally expected a recorded publication for the original admission: %+v", result)
			}
		})
	}
}

func TestDatabaseOrderResumesAfterUnknownPhysicalOutcome(t *testing.T) {
	for _, phase := range []string{"resources", "binding"} {
		t.Run(phase, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			f.loseEffect = phase
			f.reconcile(t, bridge, dborderowner.ErrUnavailable)
			if f.calls[len(f.calls)-1] != phase || f.order.Publication != nil {
				t.Fatalf("unknown physical outcome advanced the registry: %v", f.calls)
			}
			result := f.reconcile(t, bridge, nil)
			if result.Stage != PublishedStage || result.Publication == nil || result.Publication.AttemptID != bridgeAttempt ||
				f.physicalCreates != 1 || f.physicalPublications != 1 {
				t.Fatalf("effect authority did not recover the original order: %+v", result)
			}
		})
	}
}

func TestDatabaseOrderRejectsForeignPhysicalReports(t *testing.T) {
	for _, tc := range []struct {
		name     string
		alter    func(*bridgeFixture)
		lastCall string
	}{
		{"wrong resource attempt", func(f *bridgeFixture) {
			f.alterResource = func(report *ResourceReport) { report.Attestation.AttemptID = bridgeDecision }
		}, "resources"},
		{"foreign namespace", func(f *bridgeFixture) {
			f.alterResource = func(report *ResourceReport) { report.Attestation.Resources.NamespaceUID = bridgeDecision }
		}, "resources"},
		{"missing resource proof", func(f *bridgeFixture) {
			f.alterResource = func(report *ResourceReport) { report.Proof = nil }
		}, "resources"},
		{"wrong pinned database UID", func(f *bridgeFixture) {
			f.alterBinding = func(report *PublicationReport) { report.Attestation.Resources.DatabaseUID = bridgeDecision }
		}, "binding"},
		{"wrong KV version", func(f *bridgeFixture) {
			f.alterBinding = func(report *PublicationReport) { report.Attestation.Binding.Reference.Version = "2" }
		}, "binding"},
		{"foreign Vault origin", func(f *bridgeFixture) {
			f.alterBinding = func(report *PublicationReport) { report.Attestation.Vault.Origin = "https://foreign.example" }
		}, "binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			tc.alter(f)
			f.reconcile(t, bridge, dborderowner.ErrDenied)
			if f.calls[len(f.calls)-1] != tc.lastCall || f.order.Publication != nil || (tc.lastCall == "resources" && f.order.Resources != nil) {
				t.Fatalf("invalid report reached persistence: %v", f.calls)
			}
		})
	}
}

func TestCoordinatorRequiresTheScopedPinFromSignedAndStoredPublication(t *testing.T) {
	pin := databaseidentity.OpenBaoEnrollment{Generation: bridgeAttempt, NamespaceID: "native-namespace", MountAccessor: "kv_binding"}
	replaced := pin
	replaced.NamespaceID = "new-namespace"
	for _, tc := range []struct {
		name    string
		live    databaseidentity.OpenBaoEnrollment
		stored  databaseidentity.OpenBaoEnrollment
		expired bool
		want    error
	}{
		{name: "exact", live: pin, stored: pin},
		{name: "missing signed pin", stored: pin, want: dborderowner.ErrDenied},
		{name: "expired readback", live: pin, stored: pin, expired: true, want: dborderowner.ErrUnavailable},
		{name: "replaced stored pin", live: pin, stored: replaced, want: dborderowner.ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			cfg := bridge.config
			cfg.EnvironmentScoped = true
			if _, err := NewAdmittedOrderCoordinator(cfg); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatal("scoped coordinator accepted the legacy vault namespace")
			}
			a := cfg.Scope.Address
			cfg.Vault.Namespace = databaseidentity.OpenBaoNamespace(cfg.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
			f.vault, f.storedEnrollment = cfg.Vault, tc.stored
			f.alterBinding = func(report *PublicationReport) {
				report.Attestation.Enrollment = tc.live
				if !tc.expired {
					report.ValidUntil = time.Now().Add(time.Second)
				}
			}
			bridge, err := NewAdmittedOrderCoordinator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result := f.reconcile(t, bridge, tc.want)
			if tc.want == nil {
				if result.Stage != PublishedStage || result.Publication == nil || result.Publication.Enrollment != pin {
					t.Fatal("scoped publication did not carry its confirmed pin")
				}
				f.alterBinding = func(*PublicationReport) { t.Fatal("historical read tried to sign a publication again") }
				if replay := f.reconcile(t, bridge, nil); replay.Stage != PublishedStage || replay.Publication == nil || replay.Publication.Enrollment != pin {
					t.Fatal("replaying the confirmed publication lost its pin")
				}
			} else if tc.want != dborderowner.ErrConflict && slices.Contains(f.calls, "publish") {
				t.Fatal("publication without a valid readback reached the registry")
			}
		})
	}
}

type bridgeFixture struct {
	target               *ioriv1.ControllerTarget
	targetErr            error
	controller           string
	scope                dborderowner.Scope
	order                dborderowner.Order
	binding              dborderowner.Binding
	resources            dborderowner.Resources
	vault                vaultkv.Endpoint
	storedEnrollment     databaseidentity.OpenBaoEnrollment
	calls                []string
	pending              string
	loseWrite            string
	loseEffect           string
	physicalCreates      int
	physicalPublications int
	admissionErr         error
	findErr              error
	admissionVerifier    *dborderproof.Verifier
	alterAdmission       func(*dborderowner.Admission)
	alterResource        func(*ResourceReport)
	alterBinding         func(*PublicationReport)
}

func newBridgeFixture(t *testing.T) (*Coordinator, *bridgeFixture) {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	f := &bridgeFixture{
		controller: "installed-controller", scope: dborderowner.Scope{InstallationID: "installation", Address: address},
		vault: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		binding: dborderowner.Binding{SourceID: "db-primary", LogicalVersion: "initial", Reference: workloaddelivery.Reference{
			Path: "database/data/account/staging/db-primary", Version: "1",
		}},
		resources: dborderowner.Resources{ClusterID: "cluster", NamespaceUID: bridgeNS,
			DatabaseClusterUID: "00000000-0000-4000-8000-000000000004", DatabaseUID: "00000000-0000-4000-8000-000000000005",
			RuntimeRoleUID: "00000000-0000-4000-8000-000000000006"},
	}
	desired := &ioriv1.ApplicationSpec{SchemaVersion: "2", DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "primary", Class: spec.DatabaseClassPostgresSmall}},
		Components: []*ioriv1.ComponentSpec{{ComponentId: "web", Kind: "web", Image: "registry.example/catalog@" + bridgeDigest,
			ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}}}}
	normalized, err := spec.NormalizeV1(desired, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	_, inventory, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "workload"}})
	f.target = &ioriv1.ControllerTarget{PlanState: "usable", ProtectedTargetsDigest: inventory,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: "workload"}},
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 2, Revision: proto.Int64(3), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		}},
		Current: &ioriv1.SpecSnapshot{Revision: 3, Spec: normalized.Spec, NormalizationVersion: spec.Version4, SpecDigest: normalized.Digest},
	}
	bridge, err := NewAdmittedOrderCoordinator(Config{Scope: f.scope, ControllerID: f.controller, ClusterID: f.resources.ClusterID, NamespaceUID: bridgeNS,
		Vault:   f.vault,
		Targets: f, Registry: f, Admission: f, Effects: f,
	})
	if err != nil {
		t.Fatal(err)
	}
	return bridge, f
}

func (f *bridgeFixture) BoundController() (string, string) {
	return f.controller, f.scope.Address.AccountID
}

func (f *bridgeFixture) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	f.calls = append(f.calls, "target")
	return proto.CloneOf(f.target), f.targetErr
}

func (f *bridgeFixture) Admit(ctx context.Context, source SourceOrder) (dborderowner.Admission, []byte, error) {
	f.calls = append(f.calls, "admit")
	admission := dborderowner.Admission{Key: source.Key, Class: source.Class, ControllerSubjectID: source.ControllerSubjectID,
		AssignmentGeneration: source.AssignmentGeneration, SpecRevision: source.SpecRevision, SpecDigest: source.SpecDigest,
		ProtectedTargetsDigest: source.ProtectedTargetsDigest, AttemptID: bridgeAttempt, DecisionID: bridgeDecision}
	if f.alterAdmission != nil {
		f.alterAdmission(&admission)
	}
	return admission, []byte("signed order"), f.admissionErr
}

func (f *bridgeFixture) Find(context.Context, dborderowner.Key) (dborderowner.Order, error) {
	f.calls = append(f.calls, "find")
	if f.findErr != nil {
		return dborderowner.Order{}, f.findErr
	}
	if f.order.Accepted.AttemptID == "" {
		return dborderowner.Order{}, dborderowner.ErrNotFound
	}
	return f.order, nil
}

func (f *bridgeFixture) ExpectedBinding(dborderowner.Key) (dborderowner.Binding, error) {
	f.calls = append(f.calls, "expected")
	return f.binding, nil
}

func (f *bridgeFixture) Accept(ctx context.Context, admission dborderowner.Admission, proof []byte) (dborderowner.AcceptedOrder, error) {
	f.calls = append(f.calls, "accept")
	if f.admissionVerifier != nil {
		verified, err := f.admissionVerifier.VerifyAdmission(ctx, admission, proof)
		if err != nil || !time.Now().Before(verified.ValidUntil) {
			return dborderowner.AcceptedOrder{}, dborderowner.ErrDenied
		}
	}
	f.order.Accepted = dborderowner.AcceptedOrder{Admission: admission, AcceptedAt: time.Unix(1, 0), EvidenceDigest: bridgeDigest}
	if f.loseWrite == "accept" {
		return dborderowner.AcceptedOrder{}, dborderowner.ErrUnavailable
	}
	return f.order.Accepted, nil
}

func (f *bridgeFixture) PinResources(_ context.Context, _ dborderowner.Key, _ string, resources dborderowner.Resources, _ []byte) (dborderowner.Resources, error) {
	f.calls = append(f.calls, "pin")
	f.order.Resources, f.order.ResourceEvidenceDigest = &resources, bridgeDigest
	if f.loseWrite == "pin" {
		return dborderowner.Resources{}, dborderowner.ErrUnavailable
	}
	return resources, nil
}

func (f *bridgeFixture) Publish(_ context.Context, key dborderowner.Key, attempt string, resources dborderowner.Resources,
	binding dborderowner.Binding, _ []byte,
) (dborderowner.Publication, error) {
	f.calls = append(f.calls, "publish")
	published := dborderowner.Publication{Key: key, AttemptID: attempt, Resources: resources, Binding: binding,
		Vault: f.vault, Enrollment: f.storedEnrollment,
		SourceRevision: "1", SourceDigest: bridgeDigest, EvidenceDigest: bridgeDigest, PublishedAt: time.Unix(2, 0)}
	f.order.Publication = &published
	if f.loseWrite == "publish" {
		return dborderowner.Publication{}, dborderowner.ErrUnavailable
	}
	return published, nil
}

func (f *bridgeFixture) ReconcileResources(_ context.Context, accepted dborderowner.AcceptedOrder) (*ResourceReport, error) {
	f.calls = append(f.calls, "resources")
	if f.pending == "resources" {
		return nil, nil
	}
	if f.physicalCreates == 0 {
		f.physicalCreates++
		if f.loseEffect == "resources" {
			return nil, dborderowner.ErrUnavailable
		}
	}
	report := &ResourceReport{Attestation: dborderowner.ResourceAttestation{Key: accepted.Key, AttemptID: accepted.AttemptID, Resources: f.resources},
		Proof: []byte("independent resource observation")}
	if f.alterResource != nil {
		f.alterResource(report)
	}
	return report, nil
}

func (f *bridgeFixture) ReconcileBinding(_ context.Context, request BindingRequest) (*PublicationReport, error) {
	f.calls = append(f.calls, "binding")
	if f.pending == "binding" {
		return nil, nil
	}
	if f.physicalPublications == 0 {
		f.physicalPublications++
		if f.loseEffect == "binding" {
			return nil, dborderowner.ErrUnavailable
		}
	}
	report := &PublicationReport{Attestation: dborderowner.PublicationAttestation{
		ResourceAttestation: dborderowner.ResourceAttestation{Key: request.Accepted.Key, AttemptID: request.Accepted.AttemptID, Resources: request.Resources},
		Binding:             request.Binding, Vault: request.Vault,
	}, Proof: []byte("independent exact Vault read-back")}
	if f.alterBinding != nil {
		f.alterBinding(report)
	}
	return report, nil
}

func (f *bridgeFixture) reconcile(t *testing.T, bridge *Coordinator, want error) Result {
	t.Helper()
	result, err := bridge.Reconcile(t.Context(), "primary")
	if !errors.Is(err, want) || (want != nil && result != (Result{})) {
		t.Fatalf("reconciliation got %+v and %v, want error %v", result, err, want)
	}
	return result
}

func (f *bridgeFixture) admitOrder(t *testing.T, bridge *Coordinator, want error) dborderowner.AcceptedOrder {
	t.Helper()
	accepted, err := bridge.AdmitOrder(t.Context(), "primary")
	if !errors.Is(err, want) || (want != nil && accepted != (dborderowner.AcceptedOrder{})) {
		t.Fatalf("admission got %+v and %v, want error %v", accepted, err, want)
	}
	return accepted
}

func (f *bridgeFixture) assertCalls(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
	f.calls = nil
}
