// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"maps"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// WorkloadRetirementBackend keeps collection access on an independent read
// credential. Slot admission must keep the Deployment selector exclusive and
// preserve those labels on its ReplicaSets and Pods.
type WorkloadRetirementBackend struct {
	*WorkloadFence
	inventory *Reader
}

var _ workloadfence.RetirementReader = (*WorkloadRetirementBackend)(nil)

func NewWorkloadRetirementBackend(writer *WorkloadFence, inventory *Reader) (*WorkloadRetirementBackend, error) {
	if writer == nil || writer.slot == nil || inventory == nil ||
		inventory.namespace != writer.object.Namespace ||
		inventory.endpoint.Scheme != writer.scope.origin.Scheme || inventory.endpoint.Host != writer.scope.origin.Host ||
		!maps.Equal(inventory.matchLabels, writer.slot.SelectorLabels) {
		return nil, ErrInvalidConfig
	}
	return &WorkloadRetirementBackend{WorkloadFence: writer, inventory: inventory}, nil
}

// ReadDrain brackets a complete, Most Recent Pod list with stable owner
// replica sets and an exact, reconciled Deployment. The conclusion concerns
// persisted Kubernetes objects on this slot.
func (r *WorkloadRetirementBackend) ReadDrain(ctx context.Context, expected workloadfence.ObjectState) (workloadfence.ObjectState, error) {
	return readWorkloadDrain(ctx, r.inventory, func(ctx context.Context) (workloadfence.ObjectState, error) {
		return r.ReadRetirement(ctx, expected)
	})
}

// VerifyOrdinaryDeploymentDrain uses the observer's read-only identity. The
// writer's complete template and command markers pin the ordinary zero revision.
func (r *ProfileIdentityReader) VerifyOrdinaryDeploymentDrain(ctx context.Context, key workloadfence.Key,
	expected workloadfence.ObjectState, template []byte,
) error {
	digest, err := OrdinaryTemplateDigest(template)
	if err != nil {
		return ErrInvalidConfig
	}
	return r.VerifyOrdinaryDrainDigest(ctx, key, expected, digest)
}

// VerifyOrdinaryDrainDigest compares the exact normalized zero template
// before and after inventory inspection, including both owner collections.
func (r *ProfileIdentityReader) VerifyOrdinaryDrainDigest(ctx context.Context, key workloadfence.Key,
	expected workloadfence.ObjectState, digest [sha256.Size]byte,
) error {
	if r == nil || digest == ([sha256.Size]byte{}) {
		return ErrInvalidConfig
	}
	proof := OrdinaryDeploymentProof{TemplateSHA256: digest}
	object := expected.Object
	labels := map[string]string{installationWorkloadEnvironmentLabel: object.Name}
	selector, ok := equalitySelector(labels)
	if !ok {
		return ErrInvalidConfig
	}
	endpoint := r.origin
	endpoint.Path = "/api/v1/namespaces/" + object.Namespace + "/pods"
	inventory := &Reader{endpoint: endpoint, http: r.http, namespace: object.Namespace, matchLabels: labels,
		selector: selector, credentials: r.credentials, timeout: r.timeout}
	reader := InstallationWorkloadFenceReader{identity: r}
	_, err := readWorkloadDrain(ctx, inventory, func(ctx context.Context) (workloadfence.ObjectState, error) {
		return reader.read(ctx, key, object, func(_ context.Context, _ string, deployment ownedDeployment) error {
			if deployment.state.Gate != expected.Gate || deployment.state.Command != expected.Command ||
				deployment.replicas != 0 || !deploymentObservedAtZero(deployment.raw) || !proof.matchesTemplate(deployment.template) {
				return workloadfence.ErrStale
			}
			return nil
		})
	})
	return err
}

func readWorkloadDrain(ctx context.Context, inventory *Reader,
	readDeployment func(context.Context) (workloadfence.ObjectState, error),
) (workloadfence.ObjectState, error) {
	before, err := readDeployment(ctx)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	first, err := inventory.ownedReplicaSetsAtZero(ctx, UID(before.Object.UID))
	if err != nil {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	pods, err := inventory.List(ctx)
	if err != nil || len(pods.Pods) != 0 {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	last, err := inventory.ownedReplicaSetsAtZero(ctx, UID(before.Object.UID))
	if err != nil || last != first {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	after, err := readDeployment(ctx)
	if err != nil || after != before || ctx.Err() != nil {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	return after, nil
}
