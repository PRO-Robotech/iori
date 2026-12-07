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
	var changed atomic.Bool
	var observations atomic.Int64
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
		Timeout: time.Second, Definitions: readDefinition, Plans: planOwnerTestStore{record: &approved}, Renderer: &deploymentrender.JobRenderer{},
		Material: func(context.Context, *effectreadback.WorkloadPlan) (bool, error) {
			t.Error("unexpected publication")
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPath, true, reader)
	if result, err := client.ReadJobPlan(t.Context(), query); err != nil || result == nil || result.Plan.Slot != ticket.Slot {
		t.Fatalf("read sealed Job plan = %+v, %v", result, err)
	}
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); err != nil {
		t.Fatalf("verify full Job template = %v", err)
	}
	if observations.Load() != 4 {
		t.Fatalf("read and exact verification did not re-read the declaration, got %v", observations.Load())
	}
	modified := bytes.ReplaceAll(native, []byte("literal"), []byte("changed"))
	if err := client.VerifyRunTemplate(t.Context(), ticket, modified); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("admitted modified argv = %v", err)
	}
	wrongReader := authorityHandlerClient(t, ownerPeer, publisherURI, ProtectedPlanPath, true, reader)
	if _, err := wrongReader.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("publisher could read a plan = %v", err)
	}
	wrongPublisher := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPublishPath, true, publisher)
	if err := wrongPublisher.PublishProtectedPlan(t.Context(), query, []byte(`{}`)); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("reader could submit a plan = %v", err)
	}
	changed.Store(true)
	if _, err := client.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("did not deny changed snapshot = %v", err)
	}
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("verified with changed snapshot = %v", err)
	}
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
