// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPrepareNativeJobChecksRunMaterialAndPolicyBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"accepted", "wrong run", "changed federation", "withdrawal at admission", "wrong material", "withdrawal after publication", "ACL drift"} {
		t.Run(mode, func(t *testing.T) {
			kube, material, renderer, query := jobMaterialFixture(t)
			var reads, policyReads, writes, publishes int
			var publishedDigest string
			preparer, err := NewJobPreparer(JobPreparationConfig{
				Material: material,
				Definitions: testJobDefinitions(func(_ context.Context, gate jobledger.Gate, key jobledger.Key, digest string) (controllertarget.JobPlanQuery, error) {
					reads++
					if gate != query.Gate || key != query.Key || digest != query.DefinitionDigest {
						t.Fatal("preparation read another scope")
					}
					current := query
					if mode == "wrong run" || mode == "withdrawal at admission" && reads == 3 {
						current.Key.RunKey = "Run.other"
					}
					if mode == "changed federation" {
						current.Federation = proto.CloneOf(current.Federation)
						current.Federation.ClientId = "different-client"
					}
					if mode == "withdrawal after publication" && publishes != 0 {
						return current, jobledger.ErrUnavailable
					}
					return current, nil
				}),
				Policy: testJobPolicy(func(_ context.Context, plan *effectreadback.WorkloadPlan) (string, error) {
					policyReads++
					if plan.Target.Kind != "jobs" || len(plan.Render) != 2 {
						t.Fatal("policy scope differs from the accepted Job")
					}
					if mode == "ACL drift" && publishes != 0 {
						return materialDigest("8"), nil
					}
					return materialDigest("7"), nil
				}),
				Write: func(ctx context.Context, selected controllertarget.JobPlanQuery, digest string, object DeliveryConfigMap, authorize func(context.Context) error) error {
					if err := authorize(ctx); err != nil {
						return err
					}
					writes++
					if selected.Key != query.Key || !object.Immutable || object.Metadata.Namespace != query.Key.Address.AccountID ||
						workloaddelivery.ProtectedMaterialDigest([]byte(object.Data[workloaddelivery.ConfigFileName]),
							[]byte(object.Data[workloaddelivery.OwnerCAFileName])) != digest {
						t.Fatal("writer received different Job material")
					}
					publishedDigest = digest
					kube.install(object)
					if mode == "wrong material" {
						kube.mode("different-data")
					}
					return nil
				},
				Plans: testJobPlans(func(ctx context.Context, selected controllertarget.JobPlanQuery, raw json.RawMessage) error {
					publishes++
					plan, _, err := material.PrepareJob(ctx, query)
					if err != nil {
						t.Fatal(err)
					}
					decoded, err := effectreadback.DecodeProtectedJobProfile(raw, plan.Scope, plan.Target, plan.ComponentID)
					if err != nil || selected.Key != query.Key || decoded.DirectDelivery.MaterialDigest != publishedDigest || decoded.ACLDigest != materialDigest("7") {
						t.Fatalf("protected approval did not preserve authority: %v", err)
					}
					launch, err := renderer.Prepare(ctx, selected, &deploymentrender.ProtectedJobPlan{Workload: decoded,
						RunKey: selected.Key.RunKey, DefinitionDigest: selected.DefinitionDigest})
					if err != nil || launch.Plan.Slot.Name != jobledger.JobName(query.Key) {
						t.Fatalf("material did not yield the sealed Job: %v", err)
					}
					return nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			err = preparer.Prepare(t.Context(), query)
			switch mode {
			case "accepted":
				if err != nil || reads != 5 || policyReads != 2 || writes != 1 || publishes != 1 {
					t.Fatalf("Job preparation was not bracketed: reads=%d policy=%d writes=%d plans=%d err=%v", reads, policyReads, writes, publishes, err)
				}
			case "wrong run", "changed federation", "withdrawal at admission":
				if !errors.Is(err, jobledger.ErrStale) || writes != 0 || publishes != 0 {
					t.Fatalf("withheld Job escaped its admission: %d %d %v", writes, publishes, err)
				}
			case "wrong material":
				if err == nil || writes != 1 || publishes != 0 {
					t.Fatalf("wrong material was published: %d %d %v", writes, publishes, err)
				}
			case "withdrawal after publication", "ACL drift":
				if err == nil || writes != 1 || publishes != 1 {
					t.Fatalf("stale approval returned success: %d %d %v", writes, publishes, err)
				}
			}
		})
	}
}

func jobMaterialFixture(t *testing.T) (*materialKubernetesFixture, *MaterialFactory, *deploymentrender.JobRenderer, controllertarget.JobPlanQuery) {
	t.Helper()
	kube, deployment, target := materialFixture(t)
	material, renderer, query := jobMaterialFactoryFixture(t, deployment.config, target)
	return kube, material, renderer, query
}

func jobMaterialFactoryFixture(t *testing.T, cfg MaterialConfig, target *ioriv1.ControllerTarget,
) (*MaterialFactory, *deploymentrender.JobRenderer, controllertarget.JobPlanQuery) {
	t.Helper()
	cfg.Renderer, cfg.DatabaseMounts = nil, nil
	job := target.Current.Spec.Components[0]
	job.Kind, job.RunKey, job.Replicas = "job", proto.String("Run.first"), nil
	normalized, err := spec.NormalizeV1(target.Current.Spec, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[cfg.ComponentID]
	current := &ioriv1.SpecSnapshot{Revision: target.Current.Revision, NormalizationVersion: spec.Version3,
		SpecDigest: normalized.Digest, Spec: normalized.Spec,
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: cfg.ComponentID, Fingerprint: definition}}}
	const owner, targetID, controller = "job-owner", "job-target", "job-controller"
	cfg.Key.OwnerID, cfg.Key.TargetID = owner, targetID
	scope := jobledger.Scope{InstallationID: cfg.Key.InstallationID, OwnerID: owner, TargetID: targetID, Address: cfg.Key.Address}
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: targetID}})
	query := controllertarget.JobPlanQuery{Gate: jobledger.Gate{Scope: scope, ControllerID: controller, Open: true,
		Pair: jobledger.Pair{Generation: 1, Revision: current.Revision, TargetsDigest: digest}},
		Key:              jobledger.Key{InstallationID: cfg.Key.InstallationID, Address: cfg.Key.Address, ComponentID: cfg.ComponentID, RunKey: job.GetRunKey()},
		DefinitionDigest: definition, Current: current, ProtectedTargets: targets,
		Federation: &ioriv1.LiveWorkloadIdentity{ClusterId: cfg.Identity.ClusterID, Audience: cfg.VaultAudience,
			ServiceAccountId: "workload-sa", ClientId: cfg.ClientID, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))}}
	image := registry.LaunchImage{Reference: job.Image, ManifestDigest: materialDigest("2"), Platform: "linux/amd64",
		Config: []byte(`{"config":{"Entrypoint":["/app"]}}`)}
	image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config))
	renderer, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{Scope: scope, ControllerID: controller, ComponentID: cfg.ComponentID,
		ClusterID: cfg.Identity.ClusterID, NamespaceUID: string(cfg.Identity.NamespaceUID), ServiceAccountUID: string(cfg.Identity.ServiceAccountUID),
		PodCreator: "system:serviceaccount:kube-system:job-controller", PodCreatorUID: "5109bf52-d02b-4af5-be60-bf6cefe901b5",
		CarrierImage: "registry.test/platform/carrier@" + materialDigest("3"), RuntimeClassName: "restricted",
		RunAsUser: 10001, RunAsGroup: 10002, Labels: map[string]string{"app": "worker"}, ImageSource: materialImageSource{image},
	})
	if err != nil {
		t.Fatal(err)
	}
	material, err := NewJobMaterialFactory(cfg, renderer)
	if err != nil {
		t.Fatal(err)
	}
	return material, renderer, query
}

type testJobDefinitions func(context.Context, jobledger.Gate, jobledger.Key, string) (controllertarget.JobPlanQuery, error)

func (f testJobDefinitions) ReadJobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, digest string) (controllertarget.JobPlanQuery, error) {
	return f(ctx, gate, key, digest)
}

type testJobPolicy func(context.Context, *effectreadback.WorkloadPlan) (string, error)

func (f testJobPolicy) ReadAppliedDigest(ctx context.Context, plan *effectreadback.WorkloadPlan) (string, error) {
	return f(ctx, plan)
}

type testJobPlans func(context.Context, controllertarget.JobPlanQuery, json.RawMessage) error

func (f testJobPlans) PublishProtectedPlan(ctx context.Context, query controllertarget.JobPlanQuery, raw json.RawMessage) error {
	return f(ctx, query, raw)
}
