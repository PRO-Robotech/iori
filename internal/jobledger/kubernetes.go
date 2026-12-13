// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type KubernetesBackend struct {
	slot    Slot
	arbiter *kubeobserve.JobArbiter
}

var _ fenceDispatchBackend = (*KubernetesBackend)(nil)

func NewKubernetesBackend(clusterID string, config kubeobserve.JobArbiterConfig) (*KubernetesBackend, error) {
	if !referencePattern.MatchString(clusterID) || !namePattern.MatchString(config.Namespace) ||
		!referencePattern.MatchString(string(config.NamespaceUID)) {
		return nil, ErrInvalid
	}
	arbiter, err := kubeobserve.NewJobArbiter(config)
	if err != nil {
		return nil, err
	}
	return &KubernetesBackend{slot: Slot{ClusterID: clusterID, Namespace: config.Namespace, NamespaceUID: string(config.NamespaceUID)},
		arbiter: arbiter}, nil
}

// VerifyNamespace checks the live namespace lifetime pinned for this writer.
func (b *KubernetesBackend) VerifyNamespace(ctx context.Context, slot Slot) error {
	if !slot.valid() || slot.ClusterID != b.slot.ClusterID || slot.Namespace != b.slot.Namespace ||
		slot.NamespaceUID != b.slot.NamespaceUID {
		return ErrDenied
	}
	err := b.arbiter.CheckNamespace(ctx)
	if errors.Is(err, kubeobserve.ErrJobIdentityMismatch) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (b *KubernetesBackend) Read(ctx context.Context, ticket Ticket) (Physical, error) {
	claim, err := b.claim(ticket)
	if err != nil {
		return Physical{}, err
	}
	object, err := b.arbiter.Read(ctx, claim)
	if errors.Is(err, kubeobserve.ErrJobSlotEmpty) {
		return Physical{}, ErrSlotEmpty
	}
	if err != nil {
		return Physical{}, ErrUnavailable
	}
	return Physical{Kind: object.Kind, UID: string(object.UID)}, nil
}

// ReadRunTemplate inspects the protected native Job bound to an existing WAL
// ticket. A fence, another UID or another namespace lifetime cannot supply it.
func (b *KubernetesBackend) ReadRunTemplate(ctx context.Context, ticket Ticket, uid string) (json.RawMessage, error) {
	claim, err := b.claim(ticket)
	if err != nil {
		return nil, err
	}
	template, err := b.arbiter.ReadRunTemplate(ctx, claim, kubeobserve.UID(uid))
	if errors.Is(err, kubeobserve.ErrJobSlotEmpty) || errors.Is(err, kubeobserve.ErrJobIdentityMismatch) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return template, nil
}

func validateRunTemplate(ticket Ticket, pod json.RawMessage) error {
	if ticket.ChangeDigest != "sha256:"+hashBytes(pod) {
		return ErrDenied
	}
	var template struct {
		Spec struct {
			ServiceAccountName           string `json:"serviceAccountName"`
			AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
		} `json:"spec"`
	}
	if json.Unmarshal(pod, &template) != nil || template.Spec.ServiceAccountName != ticket.Key.Address.ApplicationID ||
		template.Spec.AutomountServiceAccountToken == nil || *template.Spec.AutomountServiceAccountToken {
		return ErrDenied
	}
	return nil
}

func (b *KubernetesBackend) ValidateRun(ticket Ticket, pod json.RawMessage) error {
	claim, err := b.claim(ticket)
	if err != nil {
		return err
	}
	if err := validateRunTemplate(ticket, pod); err != nil {
		return err
	}
	if err := b.arbiter.ValidateRun(claim, pod); err != nil {
		return ErrDenied
	}
	return nil
}

func (b *KubernetesBackend) Create(ctx context.Context, ticket Ticket, pod json.RawMessage) error {
	claim, err := b.claim(ticket)
	if err != nil {
		return err
	}
	if err := validateRunTemplate(ticket, pod); err != nil {
		return err
	}
	return b.arbiter.Create(ctx, claim, pod)
}

func (b *KubernetesBackend) PrepareFenceDispatch(ctx context.Context, ticket Ticket) (func(context.Context, string) error, error) {
	claim, err := b.claim(ticket)
	if err != nil {
		return nil, err
	}
	send, err := b.arbiter.PrepareFenceDispatch(ctx, claim)
	if errors.Is(err, kubeobserve.ErrJobIdentityMismatch) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return send, nil
}

func (b *KubernetesBackend) claim(ticket Ticket) (kubeobserve.JobClaim, error) {
	if !ticket.valid() || ticket.Slot.ClusterID != b.slot.ClusterID || ticket.Slot.Namespace != b.slot.Namespace ||
		ticket.Slot.NamespaceUID != b.slot.NamespaceUID {
		return kubeobserve.JobClaim{}, ErrDenied
	}
	return kubeobserve.JobClaim{Name: ticket.Slot.Name, RunMarker: ticket.RunMarker, FenceMarker: ticket.FenceMarker}, nil
}
