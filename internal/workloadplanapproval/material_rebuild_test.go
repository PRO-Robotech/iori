// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRebuildDeliveryMaterialMatchesFactoryOffline(t *testing.T) {
	for _, mode := range []string{"workload", "job", "migration job"} {
		t.Run(mode, func(t *testing.T) {
			factory, target := offlineMaterialFactoryFixture(t)
			var plan effectreadback.WorkloadPlan
			var object DeliveryConfigMap
			var err error
			if mode == "workload" {
				plan, object, err = factory.Prepare(t.Context(), target, nil)
			} else {
				jobFactory, _, query := jobMaterialFactoryFixture(t, factory.config, target)
				factory = jobFactory
				if mode == "migration job" {
					query.Current.Spec.Components[0].DatabaseMigration = &ioriv1.JobDatabaseMigration{
						EnvironmentId: "ien-0123456789abcdefh", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567",
					}
					normalized, err := spec.NormalizeV1(query.Current.Spec, spec.Version3)
					if err != nil {
						t.Fatal(err)
					}
					query.Current.Spec = normalized.Spec
					query.Current.SpecDigest = normalized.Digest
					query.DefinitionDigest = normalized.ComponentFingerprints[query.Key.ComponentID]
					query.Current.ComponentFingerprints[0].Fingerprint = query.DefinitionDigest
					var authorityReads int
					permit := testMigrationPermit(t, query, "accepted", &authorityReads)
					factory, err = factory.withJobMigration(*permit)
					if err != nil {
						t.Fatal(err)
					}
					if len(factory.config.DatabaseMounts) != 0 {
						t.Fatal("migration Job material unexpectedly includes a database mount")
					}
				}
				plan, object, err = factory.PrepareJob(t.Context(), query)
			}
			if err != nil {
				t.Fatal(err)
			}
			pins := factory.config.deliveryPins(factory.target)
			if mode != "workload" {
				plan.ACLDigest = materialDigest("9")
				profile, err := effectreadback.EncodeProtectedJobProfile(pins.InstallationID, plan)
				if err != nil {
					t.Fatal(err)
				}
				decoded, err := effectreadback.DecodeProtectedJobProfile(profile, plan.Scope, plan.Target, plan.ComponentID)
				if err != nil {
					t.Fatal(err)
				}
				plan = *decoded
			}
			slices.Reverse(plan.Bindings)
			slices.Reverse(plan.Render)
			raw, direct, err := RebuildDeliveryMaterial(pins, &plan)
			if err != nil || direct != *plan.DirectDelivery || direct.ConfigMap != object.Metadata.Name ||
				!bytes.Equal(raw, []byte(object.Data[workloaddelivery.ConfigFileName])) ||
				direct.MaterialDigest != workloaddelivery.ProtectedMaterialDigest(raw, []byte(object.Data[workloaddelivery.OwnerCAFileName])) {
				t.Fatalf("rebuild differs from the factory: %v", err)
			}
			decoded, err := workloaddelivery.DecodeFileConfig(raw)
			if err != nil || decoded.Delivery.JobMigration != direct.JobMigration || direct.JobMigration.IsZero() != (mode != "migration job") {
				t.Fatalf("delivery.json lost the Job migration selection: %v", err)
			}
			if mode == "migration job" {
				plan.DirectDelivery.JobMigration = workloaddelivery.JobMigrationSelection{}
				if _, _, err := RebuildDeliveryMaterial(pins, &plan); err == nil {
					t.Fatal("migration selection was removed without changing approved material")
				}
			}
		})
	}
}

func TestRebuildDeliveryMaterialRejectsScopeAndPinDrift(t *testing.T) {
	factory, target := offlineMaterialFactoryFixture(t)
	plan, _, err := factory.Prepare(t.Context(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	pins := factory.config.deliveryPins(factory.target)
	for _, test := range []struct {
		name   string
		change func(*DeliveryMaterialPins, *effectreadback.WorkloadPlan)
	}{
		{"address", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) {
			plan.Scope.Address.EnvironmentID = "ien-0123456789abcdefh"
		}},
		{"target", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) {
			plan.Target.TargetID = "another-target"
		}},
		{"assignment generation", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) { plan.Scope.AssignmentGeneration++ }},
		{"identity", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) { plan.ClusterID = "another-cluster" }},
		{"profile", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) {
			plan.ProfileDigest = materialDigest("9")
		}},
		{"subject pin", func(pins *DeliveryMaterialPins, _ *effectreadback.WorkloadPlan) {
			pins.SubjectID = "service_account:another"
		}},
		{"audience pin", func(pins *DeliveryMaterialPins, _ *effectreadback.WorkloadPlan) {
			pins.SubjectTokenAudience = "urn:iori:subject:other"
		}},
		{"origin pin", func(pins *DeliveryMaterialPins, _ *effectreadback.WorkloadPlan) {
			pins.OwnerOrigin = "https://another.test"
		}},
		{"owner CA pin", func(pins *DeliveryMaterialPins, _ *effectreadback.WorkloadPlan) {
			pins.OwnerCADigest = materialDigest("9")
		}},
		{"owner CA bytes", func(pins *DeliveryMaterialPins, _ *effectreadback.WorkloadPlan) {
			pins.OwnerCA = append(bytes.Clone(pins.OwnerCA), '\n')
			pins.OwnerCADigest = fmt.Sprintf("sha256:%x", sha256.Sum256(pins.OwnerCA))
		}},
		{"binding version", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) { plan.Render[0].VaultKVVersion++ }},
		{"material name", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) {
			plan.DirectDelivery.ConfigMap = "other"
		}},
		{"material digest", func(_ *DeliveryMaterialPins, plan *effectreadback.WorkloadPlan) {
			plan.DirectDelivery.MaterialDigest = materialDigest("9")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changedPins, changedPlan, direct := pins, plan, *plan.DirectDelivery
			changedPlan.DirectDelivery = &direct
			changedPlan.Render = slices.Clone(plan.Render)
			test.change(&changedPins, &changedPlan)
			raw, rebuilt, err := RebuildDeliveryMaterial(changedPins, &changedPlan)
			if err == nil || raw != nil || rebuilt != (effectreadback.DirectDeliveryPlan{}) {
				t.Fatalf("rebuild accepted a changed scope or pin: %v", err)
			}
		})
	}
}

func TestDeliveryMaterialPinsOwnerCASizeLimit(t *testing.T) {
	factory, _ := offlineMaterialFactoryFixture(t)
	pins := factory.config.deliveryPins(factory.target)
	const limit = 1 << 20
	for _, size := range []int{limit, limit + 1} {
		candidate := pins
		candidate.OwnerCA = append(bytes.Clone(pins.OwnerCA), bytes.Repeat([]byte{' '}, size-len(pins.OwnerCA))...)
		candidate.OwnerCADigest = fmt.Sprintf("sha256:%x", sha256.Sum256(candidate.OwnerCA))
		if got, want := candidate.valid(), size == limit; got != want {
			t.Fatalf("pins with %d owner CA bytes: valid = %t, want %t", size, got, want)
		}
	}
}

func offlineMaterialFactoryFixture(t *testing.T) (*MaterialFactory, *ioriv1.ControllerTarget) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	address, identity := materialFixtureIdentity()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return materialFactoryFixture(t, address, identity, &kubeobserve.ProfileIdentityReader{}, ca)
}
