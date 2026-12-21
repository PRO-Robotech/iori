// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

func TestProtectedPlanOwnerBindsTemplateToCurrentDeclarationOverMTLS(t *testing.T) {
	query, _ := testQuery(t)
	ticket, sealed, native := protectedNativeTemplateFixture(t)
	input, _, ok := makePlanInput(query)
	if !ok {
		t.Fatal("invalid declaration fixture")
	}
	approved := workloadplans.ApprovedJobPlan{
		Selection:      workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key},
		Plan:           jobledger.Plan{Slot: ticket.Slot, ImageDigest: jobDigest, PodTemplate: sealed},
		ManifestDigest: testManifest, DefinitionDigest: input.DefinitionDigest,
		SnapshotDigest: input.Snapshot.SnapshotDigest, ChangeDigest: ticket.ChangeDigest,
	}
	var changed, versionMismatch atomic.Bool
	var versionChecks atomic.Int64
	var observations atomic.Int64
	var trustedCalls atomic.Int64
	const acceptedActivation = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	requested := jobledger.PolicyAdmission{Gate: query.Gate, PolicyGeneration: 2, PolicyID: "builders",
		PolicyRevision: "r1", PolicyDigest: jobDigest, ManifestDigest: testManifest,
		UsableUntil: time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)}
	readDefinition := planDefinitionFunc(func(_ context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (controllertarget.JobPlanQuery, error) {
		if gate != query.Gate || key != query.Key || definition != query.DefinitionDigest {
			t.Error("read wrong Job definition")
		}
		observations.Add(1)
		current := query
		if changed.Load() {
			current.Current = proto.CloneOf(query.Current)
			current.Current.Spec.Components[0].Command.Values = []string{"different snapshot"}
		}
		return current, nil
	})
	const readerURI = "spiffe://test.example/jobs/read"
	const publisherURI = "spiffe://test.example/jobs/publish"
	reader, publisher, err := NewProtectedPlanOwner(ProtectedPlanOwnerConfig{
		Scope: query.Gate.Scope, ControllerID: query.Gate.ControllerID, ComponentID: query.Key.ComponentID,
		ReaderURI: readerURI, PublisherURI: publisherURI, KubernetesVersion: ProtectedJobTemplateKubernetesVersion,
		VerifyKubernetesVersion: func(context.Context) error {
			versionChecks.Add(1)
			if versionMismatch.Load() {
				return jobledger.ErrDenied
			}
			return nil
		},
		Timeout: time.Second,
		Definitions: activatedPlanDefinition{planDefinitionFunc: readDefinition, verify: func(_ context.Context, admission jobledger.PolicyAdmission) error {
			if admission.ActivationBundleDigest != "" && (admission.ActivationBundleDigest != acceptedActivation || admission.PolicyGeneration != 3) {
				return jobledger.ErrStale
			}
			return nil
		}},
		Plans: planOwnerTestStore{record: &approved}, Renderer: &deploymentrender.JobRenderer{},
		TrustedAdmission: trustedJobVerificationFunc(func(_ context.Context, admission jobledger.PolicyAdmission,
			key jobledger.Key, definition string, actual spec.Image) error {
			trustedCalls.Add(1)
			if admission != requested || key != ticket.Key || definition != ticket.DefinitionDigest || actual.Digest != testManifest {
				return jobledger.ErrDenied
			}
			return nil
		}),
		Material: func(context.Context, *effectreadback.WorkloadPlan) (bool, error) {
			t.Error("unexpected publication")
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if versionChecks.Load() != 0 {
		t.Fatal("opening the plan owner contacted Kubernetes")
	}
	client := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPath, true, reader)
	if result, err := client.ReadJobPlan(t.Context(), query); err != nil || result == nil || result.Plan.Slot != ticket.Slot {
		t.Fatalf("read sealed Job plan = %+v, %v", result, err)
	}
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); err != nil || versionChecks.Load() != 2 {
		t.Fatalf("verify full Job template = %v, version checks = %d", err, versionChecks.Load())
	}
	if observations.Load() != 4 {
		t.Fatalf("read and exact verification did not re-read the declaration, got %v", observations.Load())
	}
	entry := jobledger.Entry{Ticket: ticket, Admission: requested, State: jobledger.Reserved}
	if err := client.VerifyTrustedRunTemplate(t.Context(), entry, native); err != nil || trustedCalls.Load() != 1 {
		t.Fatalf("exact trusted native template = %v; registry checks %d", err, trustedCalls.Load())
	}
	entry.Admission.ManifestDigest = jobDigest
	if err := client.VerifyTrustedRunTemplate(t.Context(), entry, native); !errors.Is(err, jobledger.ErrDenied) || trustedCalls.Load() != 1 {
		t.Fatalf("different reserved manifest verified = %v; registry checks %d", err, trustedCalls.Load())
	}
	entry.Admission = jobledger.PolicyAdmission{Gate: query.Gate, PolicyGeneration: 3, ActivationBundleDigest: acceptedActivation}
	if err := client.VerifyActivatedRunTemplate(t.Context(), entry, native); err != nil || trustedCalls.Load() != 1 {
		t.Fatalf("activated base template = %v; registry checks %d", err, trustedCalls.Load())
	}
	entry.Admission.ActivationBundleDigest = jobDigest
	if err := client.VerifyActivatedRunTemplate(t.Context(), entry, native); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("different accepted bundle verified = %v", err)
	}
	modified := bytes.ReplaceAll(native, []byte("literal"), []byte("changed"))
	if err := client.VerifyRunTemplate(t.Context(), ticket, modified); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("admitted modified argv = %v", err)
	}
	checked := versionChecks.Load()
	wrongReader := authorityHandlerClient(t, ownerPeer, publisherURI, ProtectedPlanPath, true, reader)
	if _, err := wrongReader.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("publisher could read a plan = %v", err)
	}
	wrongPublisher := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPublishPath, true, publisher)
	if err := wrongPublisher.PublishProtectedPlan(t.Context(), query, []byte(`{}`)); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("reader could submit a plan = %v", err)
	}
	if versionChecks.Load() != checked {
		t.Fatal("an unauthorized request contacted Kubernetes")
	}
	versionMismatch.Store(true)
	observed := observations.Load()
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); !errors.Is(err, jobledger.ErrDenied) || observations.Load() != observed {
		t.Fatalf("different Kubernetes version reached template authorization: %v", err)
	}
	versionMismatch.Store(false)
	changed.Store(true)
	if _, err := client.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("did not deny changed snapshot = %v", err)
	}
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("verified with changed snapshot = %v", err)
	}
}

type activatedPlanDefinition struct {
	planDefinitionFunc
	verify func(context.Context, jobledger.PolicyAdmission) error
}

func (d activatedPlanDefinition) VerifyJobActivation(ctx context.Context, admission jobledger.PolicyAdmission) error {
	return d.verify(ctx, admission)
}

type trustedJobVerificationFunc func(context.Context, jobledger.PolicyAdmission, jobledger.Key, string, spec.Image) error

func (f trustedJobVerificationFunc) VerifyTrustedJobAdmission(ctx context.Context, admission jobledger.PolicyAdmission,
	key jobledger.Key, definition string, actual spec.Image) error {
	return f(ctx, admission, key, definition, actual)
}

type planDefinitionFunc func(context.Context, jobledger.Gate, jobledger.Key, string) (controllertarget.JobPlanQuery, error)

func (f planDefinitionFunc) ReadJobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (controllertarget.JobPlanQuery, error) {
	return f(ctx, gate, key, definition)
}

func (f planDefinitionFunc) ReadCurrentJobDefinition(context.Context, string) (controllertarget.JobPlanQuery, error) {
	return controllertarget.JobPlanQuery{}, jobledger.ErrUnavailable
}

type planOwnerTestStore struct {
	record *workloadplans.ApprovedJobPlan
}

func (s planOwnerTestStore) FindApprovedJobPlan(_ context.Context, selection workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error) {
	if selection != s.record.Selection {
		return nil, nil
	}
	return s.record, nil
}

func (planOwnerTestStore) PutApprovedJobPlan(context.Context, workloadplans.ApprovedJobPlan) (workloadplans.ApprovedJobPlan, error) {
	return workloadplans.ApprovedJobPlan{}, jobledger.ErrUnavailable
}
