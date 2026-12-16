//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationWorkloadFactoryCreatesBeforeOwnerReadAndResumes(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.setRevision(0)
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("event at g1/r0: %+v", event) })
	if f.provisions != 0 || f.builds != 0 || f.posts.Load() != 0 || f.ownerReads != 0 {
		t.Fatal("assignment without a revision reached the factory or its native slot")
	}

	f.setRevision(1)
	f.ownerUID = "wrong-deployment"
	f.poll(errOwnerResponse)
	if f.provisions != 1 || f.builds != 1 || f.releases != 1 || f.posts.Load() != 1 || f.ownerReads != 1 || len(f.reports) != 0 {
		t.Fatalf("first dispatch: provisions=%d builds=%d closes=%d creates=%d reads=%d reports=%d",
			f.provisions, f.builds, f.releases, f.posts.Load(), f.ownerReads, len(f.reports))
	}
	if err := f.lastAuthorize(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("setup authority survived its invocation: %v", err)
	}
	f.ownerUID = "deployment-a"
	f.restart()
	f.open()
	f.poll(nil)
	receipt := f.record()
	if receipt.Object == nil || receipt.Object.UID != "deployment-a" || f.posts.Load() != 1 || len(f.reports) != 1 ||
		f.releases != 2 || !f.owners[0].open {
		t.Fatalf("restart did not recover the original UID and open: %+v", receipt)
	}

	if _, err := ReadPreparedWorkloadCreate(t.Context(), f.directory, receipt.Prepared.Key); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("committed native UID left a usable CREATE receipt: %v", err)
	}
	f.restart()
	f.template.ActiveRevision = func(_ context.Context, _ *ioriv1.ControllerTarget, enrollment Enrollment) error {
		if enrollment.Binding != receipt.Basis.Binding || enrollment.Address != f.enrollment.Address {
			t.Fatalf("active binding drifted from the first native creation: %+v", enrollment)
		}
		f.activeEffects++
		return nil
	}
	f.open()
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected replay event: %+v", event) })
	if f.provisions != 2 || f.builds != 3 || f.releases != 3 || f.activeEffects != 1 || f.posts.Load() != 1 || len(f.reports) != 1 {
		t.Fatalf("active receipt replay: provisions=%d builds=%d closes=%d effects=%d creates=%d reports=%d",
			f.provisions, f.builds, f.releases, f.activeEffects, f.posts.Load(), len(f.reports))
	}
}

func TestInstallationWorkloadFactoryRefusesStaleSetupAndMismatchedBinding(t *testing.T) {
	denied := status.Error(codes.NotFound, "Project grant revoked")
	for _, test := range []struct {
		name                       string
		change                     func(*installationWorkloadFixture)
		want                       error
		provisions, builds, closes int
	}{
		{name: "other installed controller", change: func(f *installationWorkloadFixture) {
			f.reader.controller = "other-controller"
		}, want: errInstallationEnrollment},
		{name: "revoked before initial setup", change: func(f *installationWorkloadFixture) {
			f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
		}, want: denied},
		{name: "different normalized declaration", change: func(f *installationWorkloadFixture) {
			f.live.Current.SpecDigest = testWorkloadDigest("e")
		}, want: errTargetChanged},
		{name: "active without initial slot receipt", change: func(f *installationWorkloadFixture) {
			f.live.Target.Mode = activeMode
		}, want: workloadfence.ErrUnavailable},
		{name: "grant lost between authorized setup writes", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() {
				f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
			}
		}, want: denied, provisions: 1},
		{name: "revision advanced before next setup write", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() { f.setRevision(2) }
		}, want: errTargetChanged, provisions: 1},
		{name: "retirements appeared before setup write", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() { f.live.MoreWorkloadRetirements = true }
		}, want: errTargetChanged, provisions: 1},
		{name: "different owner ControllerID", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) { prepared.Owner.ControllerID = "other-controller" }
		}, want: errInstallationEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "different protected slot target", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) { prepared.Slot.TargetID = "other-target" }
		}, want: errInitialSlotEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "different ServiceAccount lifetime", change: func(f *installationWorkloadFixture) {
			f.identity.ServiceAccountUID = "foreign-sa"
		}, want: errInitialSlotEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "revoked while building exact owner", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(*InstallationWorkloadEnrollment) {
				f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
			}
		}, want: denied, provisions: 1, builds: 1, closes: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			f.open()
			test.change(f)
			f.poll(test.want)
			f.noEffects()
			if f.provisions != test.provisions || f.builds != test.builds || f.releases != test.closes || f.posts.Load() != 0 || f.ownerReads != 0 {
				t.Fatalf("provisions=%d builds=%d closes=%d deployments=%d owner reads=%d",
					f.provisions, f.builds, f.releases, f.posts.Load(), f.ownerReads)
			}
		})
	}
}

func TestInstallationWorkloadFactoryUnconfirmedCreateStaysClosedAfterRestart(t *testing.T) {
	f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{loseResponse: true, installationName: true}))
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	original := f.record()
	f.restart()
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	record := f.record()
	if record.Object != nil || !record.Dispatched || record.Intent != original.Intent ||
		f.posts.Load() != 1 || f.ownerReads != 0 || f.releases != 2 {
		t.Fatalf("unconfirmed outcome crossed the owner boundary: %+v", record)
	}
	f.noEffects()
}

func TestInstallationWorkloadFactoryRecoversLostDeploymentThroughWitness(t *testing.T) {
	f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{loseResponse: true, installationName: true}))
	var admitted kubeobserve.UID
	f.editEnrollment = func(enrollment *InstallationWorkloadEnrollment) {
		enrollment.Slot.Witness = func(_ context.Context, prepared kubeobserve.PreparedWorkloadCreate) (kubeobserve.UID, error) {
			if record := f.record(); prepared != record.Prepared || !prepared.Valid() {
				t.Fatal("recovery did not use the exact prepared Deployment")
			}
			return admitted, nil
		}
	}
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	original := f.record()
	f.restart()
	f.open()
	f.poll(errRecoveryRequired)
	admitted = "different-lifetime"
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	if f.record().Object != nil || f.posts.Load() != 1 || f.ownerReads != 0 {
		t.Fatal("unconfirmed recovery advanced the owner or repeated the CREATE")
	}
	admitted = "deployment-a"
	f.poll(nil)
	record := f.record()
	if record.Object == nil || record.Object.UID != "deployment-a" || record.Intent != original.Intent ||
		f.posts.Load() != 1 || len(f.reports) != 1 {
		t.Fatal("readback of the witnessed Deployment did not resume the original assignment")
	}
}

func TestInstallationWorkloadFactoryReleasesOnCanceledPoll(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.controller.PollWithDiscovery(ctx,
		func(event Event) { t.Fatalf("unexpected event: %+v", event) },
		func(err error) {
			if err != nil {
				t.Fatal(err)
			}
			cancel()
		})
	if f.provisions != 1 || f.builds != 1 || f.releases != 1 || f.posts.Load() != 0 || f.ownerReads != 0 {
		t.Fatal("canceled poll retained a local owner or reached Deployment effects")
	}
}

type installationWorkloadFixture struct {
	*slotControllerFixture
	reader           *installationDiscoveryFixture
	template         Enrollment
	factory          InstallationWorkloadFactory
	identity         kubeobserve.ProfileIdentityQuery
	provisions       int
	builds           int
	releases         int
	activeEffects    int
	lastAuthorize    func(context.Context) error
	beforeSetupCheck func()
	editEnrollment   func(*InstallationWorkloadEnrollment)
}

func newInstallationWorkloadFixture(t *testing.T) *installationWorkloadFixture {
	t.Helper()
	return installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{installationName: true}))
}

func installationWorkloadForSlot(slot *slotControllerFixture) *installationWorkloadFixture {
	_, reader, template := installationControllerForSlot(slot)
	template.Owners[0].Transport = nil
	f := &installationWorkloadFixture{
		slotControllerFixture: slot, reader: reader, template: template,
		identity: kubeobserve.ProfileIdentityQuery{
			ClusterID: "cluster", AccountID: slot.enrollment.Address.AccountID, ApplicationID: slot.enrollment.Address.ApplicationID,
			NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a",
		},
	}
	f.factory = InstallationWorkloadFactory{ProvisionIdentity: f.provision, Build: f.build}
	return f
}

func (f *installationWorkloadFixture) open() {
	f.t.Helper()
	controller, err := NewForInstallation(f.reader, f.slotControllerFixture, f.journal, f.verifier, f.template, f.factory)
	if err != nil {
		f.t.Fatal(err)
	}
	f.controller = controller
}

func (f *installationWorkloadFixture) provision(ctx context.Context, query kubeobserve.WorkloadIdentityQuery,
	authorize func(context.Context) error,
) (kubeobserve.ProfileIdentityQuery, error) {
	f.provisions++
	f.lastAuthorize = authorize
	if query.AccountID != f.identity.AccountID || query.ApplicationID != f.identity.ApplicationID || f.live.GetTarget().GetMode() != pendingMode {
		f.t.Fatalf("provisioning for an unaccepted target: %+v", query)
	}
	if err := authorize(ctx); err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	if f.beforeSetupCheck != nil {
		f.beforeSetupCheck()
	}
	if err := authorize(ctx); err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	return f.identity, nil
}

func (f *installationWorkloadFixture) build(_ context.Context, scope ownercontrol.Scope, component string,
	identity kubeobserve.ProfileIdentityQuery,
) (InstallationWorkloadEnrollment, error) {
	f.builds++
	owner := f.enrollment.Owners[0]
	if scope != owner.Scope || component != owner.OrdinaryWorkloadComponentID || identity != f.identity {
		f.t.Fatalf("builder received a different protected target/identity: %+v, %q, %+v", scope, component, identity)
	}
	slot := *f.enrollment.InitialWorkloadSlot
	transport := owner.Transport
	owner.Transport = installationOwnerTestTransport(func(ctx context.Context, wire []byte) ([]byte, int, error) {
		body, err := ownercontrol.Unwrap(wire, scope)
		if err != nil {
			return nil, 0, err
		}
		var request ownerRequest
		if err := json.Unmarshal(body, &request); err != nil {
			return nil, 0, err
		}
		if request.Action == "read-slot" {
			p := request.Pair
			receipt, err := ReadInitialSlotReceipt(f.directory, scope, component,
				workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest})
			if err != nil || receipt.Object.UID != "deployment-a" || f.posts.Load() != 1 {
				f.t.Fatalf("owner read before the exact durable Deployment receipt: %+v %v", receipt, err)
			}
		}
		return transport.PostStatus(ctx, wire)
	})
	prepared := InstallationWorkloadEnrollment{
		Slot: slot, Owner: owner, OwnerBinding: testWorkloadDigest("e"), Release: func() { f.releases++ },
	}
	if f.editEnrollment != nil {
		f.editEnrollment(&prepared)
	}
	return prepared, nil
}
