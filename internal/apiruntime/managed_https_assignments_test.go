// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const managedTestUID = "81f43f15-559f-48ea-82ee-75623f9faa1f"

type managedTestRepository struct {
	current         *store.ManagedIssuerRecord
	deletion        *store.EnvironmentDeletionIntent
	deletionErr     error
	writes, reports int
	onRead          func()
	onSlotRead      func()
}

func (r *managedTestRepository) ReadManagedIssuer(_ context.Context, slot store.ManagedIssuerSlot) (*store.ManagedIssuerRecord, error) {
	if r.current == nil || slot != r.current.Slot {
		return nil, nil
	}
	copy := *r.current
	if r.onSlotRead != nil {
		r.onSlotRead()
	}
	return &copy, nil
}
func (r *managedTestRepository) ReadManagedIssuerRef(ctx context.Context, installation, id, digest string) (*store.ManagedIssuerRecord, error) {
	if r.onRead != nil {
		r.onRead()
	}
	if r.current == nil || r.current.ID != id || r.current.Digest != digest || r.current.Slot.InstallationID != installation {
		return nil, nil
	}
	return r.ReadManagedIssuer(ctx, r.current.Slot)
}
func (r *managedTestRepository) ListManagedIssuers(_ context.Context, installation, after string, limit int) ([]store.ManagedIssuerRecord, error) {
	if r.current == nil || r.current.Slot.InstallationID != installation || r.current.ID <= after || limit <= 0 ||
		r.current.Action == "retire" && r.current.Completed {
		return nil, nil
	}
	return []store.ManagedIssuerRecord{*r.current}, nil
}
func (r *managedTestRepository) CompareManagedIssuer(_ context.Context, current *store.ManagedIssuerRecord, next store.ManagedIssuerRecord) error {
	if !reflect.DeepEqual(r.current, current) {
		return store.ErrManagedIssuerConflict
	}
	r.current = &next
	r.writes++
	return nil
}
func (r *managedTestRepository) ReportManagedIssuer(_ context.Context, record store.ManagedIssuerRecord, uid string) error {
	if !reflect.DeepEqual(*r.current, record) {
		return store.ErrManagedIssuerConflict
	}
	r.current.IssuerUID = uid
	r.current.Completed = true
	r.reports++
	return nil
}
func (r *managedTestRepository) ReadEnvironmentDeletionIntent(context.Context, store.Address) (*store.EnvironmentDeletionIntent, error) {
	return r.deletion, r.deletionErr
}

type managedTestTargets struct {
	nativeAssignmentFixture
	target          *ioriv1.ControllerTarget
	kube            workloadfence.WorkloadIdentity
	allowed, hidden bool
	afterRead       func()
}

func (f *managedTestTargets) ReadInstallationManagedHTTPSTarget(_ context.Context, pin service.VaultWorkloadInstallation, address store.Address, component string) (*ioriv1.ControllerTarget, error) {
	if f.pin != pin || address != f.candidate.Address || component != "app" {
		return nil, errors.New("wrong assignment scope")
	}
	if f.hidden {
		return nil, nil
	}
	current := proto.CloneOf(f.target)
	if f.afterRead != nil {
		f.afterRead()
	}
	return current, nil
}
func (f *managedTestTargets) ListVaultWorkloadCandidates(ctx context.Context, pin service.VaultWorkloadInstallation, after string) (service.VaultWorkloadCandidatePage, error) {
	if f.hidden {
		return service.VaultWorkloadCandidatePage{}, nil
	}
	return f.nativeAssignmentFixture.ListVaultWorkloadCandidates(ctx, pin, after)
}
func (f *managedTestTargets) declare(t *testing.T, revision int64, kind string) {
	t.Helper()
	component := &ioriv1.ComponentSpec{ComponentId: "app", Kind: kind, Image: "registry.fixture.test/app@sha256:" + strings.Repeat("c", 64)}
	if kind == "web" {
		component.ContainerPort = proto.Int32(8080)
		component.ReadinessProbe = &ioriv1.Probe{Port: 8080, Path: "/ready"}
	}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{component}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	f.target.Current = &ioriv1.SpecSnapshot{Spec: normalized.Spec, SpecDigest: normalized.Digest, NormalizationVersion: spec.Version3, Revision: revision,
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "app", Fingerprint: normalized.ComponentFingerprints["app"]}}}
	f.target.Target.Revision = proto.Int64(revision)
	f.candidate.Revision = revision
}

func (f *managedTestTargets) assignmentState() store.AssignmentState {
	activated := time.Now().UTC()
	record := &store.AssignmentRecord{
		Generation: f.target.GetTarget().GetGeneration(), ActivatedAt: &activated,
		ControllerSubjectID: f.pin.ControllerSubjectID, ControllerHomeAccountID: f.pin.ControllerHomeAccountID,
		Targets: []store.FenceTarget{{Kind: "workloads", TargetID: f.pin.TargetID}}, TargetsDigest: f.candidate.TargetsDigest,
	}
	current := f.target.GetCurrent()
	return store.AssignmentState{
		Address: f.candidate.Address, Active: record, Latest: record,
		Current: &store.Snapshot{Revision: current.GetRevision(), Digest: current.GetSpecDigest()},
	}
}

func newManagedTestAuthority(t *testing.T) (*managedIssuerAuthority, *managedTestTargets, *managedTestRepository) {
	t.Helper()
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	pin := service.VaultWorkloadInstallation{ControllerSubjectID: "sva00000000000000002", ControllerHomeAccountID: "acc00000000000000002", TargetID: "assigned-workloads"}
	_, digest, valid := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: pin.TargetID}})
	if !valid {
		t.Fatal("invalid targets")
	}
	now := time.Now().UTC().Truncate(time.Second)
	identity := &ioriv1.LiveWorkloadIdentity{ClusterId: "kind", Audience: "urn:iori:vault:workload",
		ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(now.Add(time.Hour))}
	enrollment := store.WorkloadEnrollment{Address: address, ClusterID: identity.ClusterId, Audience: identity.Audience,
		ServiceAccountID: identity.ServiceAccountId, ClientID: identity.ClientId, NativeSourceVersion: now, ExpiresAt: identity.ExpiresAt.AsTime()}
	enrollment.Address.EnvironmentID = ""
	f := &managedTestTargets{nativeAssignmentFixture: nativeAssignmentFixture{t: t, pin: pin, candidate: service.VaultWorkloadCandidate{
		Address: address, Generation: 1, TargetsDigest: digest}}, allowed: true,
		kube: workloadfence.WorkloadIdentity{ClusterID: "kind", NamespaceUID: "68f4a635-5506-4d6f-84d9-7d0f290638f4", ServiceAccountUID: "404baf6e-f2dc-4da7-afaf-762059235fab", DeploymentUID: "dc82d9d7-7284-4e25-8888-14193a610339"},
		target: &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
			LiveWorkloadIdentity: identity, PlanState: "usable", ProtectedTargetsDigest: digest,
			ProtectedTargets:  []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: pin.TargetID}},
			TrustedBuildState: &ioriv1.TrustedBuildState{AssignmentGeneration: 1, Mode: "base", RequiredPlatforms: []string{"linux/amd64"}},
		},
	}
	f.declare(t, 4, "web")
	repo := &managedTestRepository{}
	a := &managedIssuerAuthority{repo: repo, projection: nativeWorkloadProjection{
		installationID: "iori-mvp", cluster: "kind", audience: identity.Audience, assignments: f,
		enrollments: nativeEnrollmentReader(func(_ context.Context, app store.Address, cluster string) (*store.WorkloadEnrollment, error) {
			if app != enrollment.Address || cluster != enrollment.ClusterID {
				return nil, errors.New("wrong enrollment")
			}
			return &enrollment, nil
		}),
		subjects: nativeSubjectChecker(func(_ context.Context, subject, resource, action string) (bool, error) {
			return f.allowed && subject == "service_account:"+pin.ControllerSubjectID && resource == "iori_environment:"+address.EnvironmentID && action == "v_readcontrollertarget", nil
		}),
		config: NativeWorkloadProjectionConfig{Installation: pin, ComponentID: "app", Fence: nativeFenceReader(func(_ context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
			if q.Scope.Address != address || q.Target.TargetID != pin.TargetID || q.Scope.SpecRevision != f.candidate.Revision || q.Scope.ProtectedTargetsDigest != digest {
				return effectreadback.WorkloadFenceObservation{}, errors.New("wrong fence")
			}
			return effectreadback.WorkloadFenceObservation{WorkloadIdentity: f.kube}, nil
		})},
	}}
	return a, f, repo
}

func pullManaged(t *testing.T, a *managedIssuerAuthority) issuercontrol.AssignmentIntent {
	t.Helper()
	intents, err := a.Pull(t.Context())
	if err != nil || len(intents) != 1 {
		t.Fatalf("pull returned %d intents, error %v", len(intents), err)
	}
	return intents[0]
}

func TestManagedIssuerUsesDurableIntentForEachEffect(t *testing.T) {
	a, f, repo := newManagedTestAuthority(t)
	ctx := t.Context()
	item := pullManaged(t, a)
	state := f.assignmentState()
	if status, err := a.lookup(ctx, state); status != nil || err != nil {
		t.Fatal("unreported status leaked")
	}
	if item.Target.Deployment.UID != f.kube.DeploymentUID || item.Target.ProbePath != "/ready" || item.Ref != pullManaged(t, a).Ref || repo.writes != 1 {
		t.Fatal("unstable work after lost reply")
	}
	permit, err := a.Recheck(ctx, item.Ref)
	if err != nil || permit.Validate(item.Ref, time.Now()) != nil {
		t.Fatalf("missing permit %v", err)
	}
	result := issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}
	if a.Report(ctx, result) != nil || a.Report(ctx, result) != nil || repo.reports != 1 {
		t.Fatal("report replay")
	}
	status, err := a.lookup(ctx, state)
	if err != nil || status == nil || status.Status.GetIssuerUid() != managedTestUID || status.Status.GetDeploymentUid() != f.kube.DeploymentUID ||
		status.AssignmentID != item.Ref.ID || status.AssignmentDigest != item.Ref.Digest || status.InstallationID != item.InstallationID {
		t.Fatal("missing exact status")
	}
	state.Current.Revision++
	if status, _ := a.lookup(ctx, state); status != nil {
		t.Fatal("stale status exposed")
	}
	wrong := result
	wrong.IssuerUID = "b7439345-96b5-44d7-b934-14c533d4a3c3"
	if a.Report(ctx, wrong) == nil {
		t.Fatal("overwrote prior UID")
	}
	f.declare(t, 5, "web")
	if _, err := a.Recheck(ctx, item.Ref); err == nil {
		t.Fatal("authorized stale revision before pulling supersession")
	}
	next := pullManaged(t, a)
	if next.Ref == item.Ref || repo.current.IssuerUID != managedTestUID || repo.current.Completed || a.Report(ctx, result) == nil {
		t.Fatal("wrong supersession")
	}
	result.Ref = next.Ref
	if a.Report(ctx, result) != nil {
		t.Fatal("new report")
	}
	f.declare(t, 6, "worker")
	retired := pullManaged(t, a)
	if retired.Action != issuercontrol.AssignmentRetire || retired.Retirement.OldIssuerUID != managedTestUID || retired.Revision != next.Revision {
		t.Fatal("wrong retirement binding")
	}
	if _, err := a.Recheck(ctx, retired.Ref); err != nil {
		t.Fatal(err)
	}
	result.Ref, result.Action = retired.Ref, retired.Action
	if a.Report(ctx, result) != nil || a.Report(ctx, result) != nil {
		t.Fatal("retirement replay")
	}
	if _, err := a.Recheck(ctx, retired.Ref); err == nil {
		t.Fatal("completed retirement authorized new action")
	}
	f.declare(t, 7, "web")
	if pullManaged(t, a).Action != issuercontrol.AssignmentEnsure || repo.current.IssuerUID != "" {
		t.Fatal("carried retired UID into new lifetime")
	}
}

func TestManagedIssuerRefusesStaleOrUnprovedEffects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*managedTestTargets, *managedTestRepository)
	}{
		{"revoked", func(f *managedTestTargets, _ *managedTestRepository) { f.allowed = false }},
		{"enrollment changed", func(f *managedTestTargets, _ *managedTestRepository) {
			f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000003"
		}},
		{"expires before permit", func(f *managedTestTargets, _ *managedTestRepository) {
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(time.Second))
		}},
		{"wrong UID", func(f *managedTestTargets, _ *managedTestRepository) { f.kube.NamespaceUID = managedTestUID }},
		{"unavailable", func(f *managedTestTargets, _ *managedTestRepository) { f.hidden = true }},
		{"policy transition", func(f *managedTestTargets, _ *managedTestRepository) {
			f.target.TrustedBuildState.TransitionOpen = proto.Bool(true)
		}},
		{"bad digest", func(f *managedTestTargets, _ *managedTestRepository) {
			f.target.Current.SpecDigest = "sha256:" + strings.Repeat("1", 64)
		}},
		{"record corruption", func(_ *managedTestTargets, r *managedTestRepository) {
			r.current.Payload = append(r.current.Payload, ' ')
		}},
		{"changed during read", func(f *managedTestTargets, _ *managedTestRepository) {
			f.afterRead = func() { f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000003" }
		}},
		{"overtaken", func(_ *managedTestTargets, r *managedTestRepository) {
			reads := 0
			r.onRead = func() {
				reads++
				if reads == 2 {
					r.current.ID = managedTestUID
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f, repo := newManagedTestAuthority(t)
			item := pullManaged(t, a)
			tc.change(f, repo)
			if _, err := a.Recheck(t.Context(), item.Ref); err == nil {
				t.Fatal("granted stale effect")
			}
			if a.Report(t.Context(), issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}) == nil || repo.reports != 0 {
				t.Fatal("accepted stale report")
			}
		})
	}
}

func TestManagedIssuerRequiresPositiveWithdrawal(t *testing.T) {
	a, f, repo := newManagedTestAuthority(t)
	item := pullManaged(t, a)
	if a.Report(t.Context(), issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}) != nil {
		t.Fatal("report")
	}
	f.hidden = true
	if batch, err := a.Pull(t.Context()); err != nil || len(batch) != 0 || repo.writes != 1 {
		t.Fatal("absence authorized retirement")
	}
	now := time.Now().UTC()
	repo.deletion = &store.EnvironmentDeletionIntent{Address: f.candidate.Address, OperationID: "ior00000000000000001", Revision: 5, Generation: 1, SourceVersion: now, PreparedAt: now}
	retired := pullManaged(t, a)
	if retired.Retirement == nil || retired.Retirement.ID != repo.deletion.OperationID || retired.Retirement.OldIssuerUID != managedTestUID {
		t.Fatal("wrong withdrawal")
	}
}

func TestManagedIssuerLookupRequiresCurrentActiveAssignment(t *testing.T) {
	a, f, _ := newManagedTestAuthority(t)
	ctx := t.Context()
	item := pullManaged(t, a)
	if err := a.Report(ctx, issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*store.AssignmentState)
	}{
		{"no active assignment", func(state *store.AssignmentState) { state.Active = nil }},
		{"latest awaiting activation", func(state *store.AssignmentState) { state.Latest.ActivatedAt = nil }},
		{"superseded generation", func(state *store.AssignmentState) { state.Latest.Generation++ }},
		{"receipt from previous generation", func(state *store.AssignmentState) {
			state.Active.Generation++
			state.Latest.Generation++
		}},
		{"changed controller", func(state *store.AssignmentState) {
			state.Active.ControllerSubjectID = "sva00000000000000003"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := f.assignmentState()
			latest := *state.Latest
			state.Latest = &latest
			tc.change(&state)
			if status, err := a.lookup(t.Context(), state); status != nil || err != nil {
				t.Fatalf("lookup returned %v, %v", status, err)
			}
		})
	}
}

func TestManagedIssuerLookupStopsBeforeWithdrawalReconciliation(t *testing.T) {
	a, f, repo := newManagedTestAuthority(t)
	ctx := t.Context()
	item := pullManaged(t, a)
	if err := a.Report(ctx, issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}); err != nil {
		t.Fatal(err)
	}
	state := f.assignmentState()
	if status, err := a.lookup(ctx, state); err != nil || status == nil || status.Status.GetIssuerUid() != managedTestUID {
		t.Fatalf("lookup before withdrawal returned %v, %v", status, err)
	}
	repo.onSlotRead = func() {
		now := time.Now().UTC()
		repo.deletion = &store.EnvironmentDeletionIntent{Address: state.Address, OperationID: "ior00000000000000001",
			Revision: item.Revision.Revision, Generation: item.Revision.Generation, SourceVersion: now, PreparedAt: now}
		repo.onSlotRead = nil
	}
	if status, err := a.lookup(ctx, state); status != nil || err != nil {
		t.Fatalf("lookup during withdrawal returned %v, %v", status, err)
	}
	if repo.current.Action != string(issuercontrol.AssignmentEnsure) || !repo.current.Completed {
		t.Fatal("lookup changed the current issuer receipt")
	}
	retired := pullManaged(t, a)
	if retired.Action != issuercontrol.AssignmentRetire || retired.Retirement == nil || retired.Retirement.OldIssuerUID != managedTestUID {
		t.Fatalf("incorrect retirement assignment %v", retired)
	}
	if _, err := a.Recheck(ctx, retired.Ref); err != nil {
		t.Fatal(err)
	}
	if err := a.Report(ctx, issuercontrol.AssignmentResult{Ref: retired.Ref, Action: retired.Action, IssuerUID: managedTestUID}); err != nil {
		t.Fatal(err)
	}
	if status, err := a.lookup(ctx, state); status != nil || err != nil {
		t.Fatalf("lookup after withdrawal returned %v, %v", status, err)
	}
}

func TestManagedIssuerLookupRequiresConfirmedDeletionIntentRead(t *testing.T) {
	a, f, repo := newManagedTestAuthority(t)
	ctx := t.Context()
	item := pullManaged(t, a)
	if err := a.Report(ctx, issuercontrol.AssignmentResult{Ref: item.Ref, Action: item.Action, IssuerUID: managedTestUID}); err != nil {
		t.Fatal(err)
	}
	repo.deletionErr = errors.New("deletion intent read unavailable")
	state := f.assignmentState()
	if status, err := a.lookup(ctx, state); status != nil || !errors.Is(err, repo.deletionErr) {
		t.Fatalf("lookup during dependency error returned %v, %v", status, err)
	}
	repo.deletionErr = nil
	if status, err := a.lookup(ctx, state); err != nil || status == nil || status.Status.GetIssuerUid() != managedTestUID {
		t.Fatalf("lookup after dependency recovery returned %v, %v", status, err)
	}
}
