// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestReportCodecBoundsDecodedObjects(t *testing.T) {
	var report []byte
	for range 12000 {
		report = appendReportField(report, 5, nil)
	}
	wire := appendReportField(nil, 2, report)
	output := new(ioriv1.ReportStatusRequest)
	if err := newReportCodec().Unmarshal(mem.BufferSlice{mem.SliceBuffer(wire)}, output); err != nil {
		t.Fatal(err)
	}
	if output.GetReport() != nil || !hasUnknownFields(output.ProtoReflect()) {
		t.Fatalf("shape should reach admission as an invalid body without decoding %d components", len(output.GetReport().GetComponents()))
	}
}

func TestReportCodecMaximumContractShape(t *testing.T) {
	stamp := timestamppb.New(time.Unix(1785000000, 0))
	digest := "sha256:" + strings.Repeat("a", 64)
	status := &ioriv1.StatusReport{
		AssignmentGeneration: 2, SpecRevision: 1000, Sequence: 30, ObservedAt: stamp,
	}
	for component := range 32 {
		id := fmt.Sprintf("component-%d", component)
		route := &ioriv1.RouteEvidence{
			Ref:      &ioriv1.ExternalRef{Id: fmt.Sprintf("route-%d", component), Version: "v2"},
			Endpoint: fmt.Sprintf("https://%s.example.test", id), DestinationSnapshotId: "snapshot-1",
			ProbeHttpStatus: proto.Int32(200), ProbeVerifiedRevision: proto.Int64(1000),
		}
		for instance := range 100 {
			route.ActiveDestinations = append(route.ActiveDestinations, &ioriv1.InstanceEvidence{
				InstanceId: fmt.Sprintf("%s-instance-%d", id, instance), Revision: 1000,
				ImageDigest: digest, RuntimeImageDigest: digest, AppliedFingerprint: digest,
			})
		}
		status.Components = append(status.Components, &ioriv1.ComponentObservation{
			ComponentId: id, Kind: "web", State: "ready", ReadyInstances: route.ActiveDestinations[:50], Route: route,
		})
		status.Diagnostics = append(status.Diagnostics, &ioriv1.Diagnostic{
			Code: "INSUFFICIENT_READY_INSTANCES", ComponentId: proto.String(id), Stage: "verify_instances",
			Source: "kubernetes", NextAction: "wait_for_reconciliation",
		})
	}
	for route := range store.MaxRouteRetirements {
		retirement := &ioriv1.RouteRetirementObservation{
			Ref:               &ioriv1.ExternalRef{Id: fmt.Sprintf("old-route-%d", route), Version: "v1"},
			RemovedAtRevision: 999, InstalledFenceRevision: proto.Int64(1000), ActiveDestinationsForEnvironment: proto.Int32(100),
			UnattributedDestinationCount: proto.Int32(0), DestinationSnapshotId: "old-snapshot-1",
		}
		for i := range 100 {
			retirement.ServingRevisions = append(retirement.ServingRevisions, int64(i+1))
		}
		status.RouteRetirements = append(status.RouteRetirements, retirement)
	}
	barrier := &ioriv1.BarrierRequest{
		AssignmentGeneration: 2, DesiredRevision: proto.Int64(1000), ProtectedTargetsDigest: digest, ObservedAt: stamp,
	}
	for target := range store.MaxFenceTargets {
		barrier.Proofs = append(barrier.Proofs, &ioriv1.FenceProof{
			Target:    &ioriv1.FenceTarget{Kind: "routes", TargetId: fmt.Sprintf("target-%d", target)},
			Mechanism: "fenced_at_owner", EvidenceRef: "read-back-1",
			Attestation: strings.Repeat("a", fenceproof.MaxAttestationBytes),
		})
	}
	for _, input := range []proto.Message{
		&ioriv1.ReportStatusRequest{EnvironmentId: "ien-0123456789abcdefg", Report: status},
		&ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: "ien-0123456789abcdefg", Barrier: barrier},
	} {
		t.Run(string(input.ProtoReflect().Descriptor().Name()), func(t *testing.T) {
			codec := newReportCodec()
			buffers, err := codec.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			defer buffers.Free()
			wire := buffers.Materialize()
			if len(wire) > maxReceiveSize {
				t.Fatalf("maximum shape fixture exceeds transport limit with %d bytes", len(wire))
			}
			output := input.ProtoReflect().New().Interface()
			split := len(wire) / 2
			if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(wire[:split]), mem.SliceBuffer(wire[split:])}, output); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(input, output) {
				t.Fatal("decoded report differs from generated report")
			}
		})
	}
}

func TestReportCodecBoundsMergedAndPackedFields(t *testing.T) {
	// The same singular field can occur twice. The native codec merges both
	// payloads, including any repeated descendants.
	const routeMergeProof = 6000
	destination := appendReportField(nil, 4, nil)
	route := bytes.Repeat(destination, routeMergeProof)
	component := appendReportField(appendReportField(nil, 5, route), 5, route)
	status := appendReportField(nil, 2, appendReportField(nil, 5, component))

	proofs := bytes.Repeat(appendReportField(nil, 5, nil), store.MaxFenceTargets+1)
	barrier := appendReportField(appendReportField(nil, 2, proofs), 2, proofs)

	packed := appendReportField(nil, 5, bytes.Repeat([]byte{1}, 12801))
	unpackedOne := protowire.AppendVarint(protowire.AppendTag(nil, 5, protowire.VarintType), 1)
	retirement := append(packed, bytes.Repeat(unpackedOne, 12801)...)
	revisions := appendReportField(nil, 2, appendReportField(nil, 7, retirement))

	unknown := appendReportField(nil, 2, appendReportField(nil, 15, bytes.Repeat([]byte{1}, 1<<20)))
	for _, test := range []struct {
		name   string
		wire   []byte
		output proto.Message
	}{
		{"merged-route-destinations", status, new(ioriv1.ReportStatusRequest)},
		{"merged-barrier-proofs", barrier, new(ioriv1.ReportAssignmentBarrierRequest)},
		{"packed-and-unpacked-revisions", revisions, new(ioriv1.ReportStatusRequest)},
		{"unknown-wire-bytes", unknown, new(ioriv1.ReportStatusRequest)},
	} {
		t.Run(test.name, func(t *testing.T) {
			codec := newReportCodec()
			data := mem.BufferSlice{mem.SliceBuffer(test.wire)}
			allocations := testing.AllocsPerRun(10, func() {
				if err := codec.Unmarshal(data, test.output); err != nil {
					t.Fatal(err)
				}
			})
			if !hasUnknownFields(test.output.ProtoReflect()) || proto.Size(test.output) > 8 {
				t.Fatalf("expected a fixed small refusal, got a %d-byte message", proto.Size(test.output))
			}
			if allocations > 4 {
				t.Fatalf("oversized decoded report allocated %.0f objects", allocations)
			}
		})
	}
}

func TestReportCodecPreservesOrdinaryValidation(t *testing.T) {
	codec := newReportCodec()
	components := bytes.Repeat(appendReportField(nil, 5, nil), 33)
	status := appendReportField(nil, 2, components)
	output := new(ioriv1.ReportStatusRequest)
	if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(status)}, output); err != nil {
		t.Fatal(err)
	}
	if len(output.GetReport().GetComponents()) != 33 || hasUnknownFields(output.ProtoReflect()) {
		t.Fatal("expected the existing service to validate a report with one extra component")
	}

	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 15, protowire.VarintType), 99)
	request := appendReportField(nil, 2, append(components, unknown...))
	if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(request)}, output); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.GetReport().ProtoReflect().GetUnknown(), unknown) {
		t.Fatal("ordinary unknown data should reach the existing admission check")
	}

	broken := appendReportField(nil, 2, []byte{0x2a, 0x02, 0x00})
	if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(broken)}, output); err == nil {
		t.Fatal("invalid protobuf must remain a decode error")
	}
}

func appendReportField(buf []byte, number protowire.Number, field []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(buf, number, protowire.BytesType), field)
}
