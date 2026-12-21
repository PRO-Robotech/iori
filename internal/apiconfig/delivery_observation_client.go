// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type deliveryObservationClient struct {
	base    deliveryObservationRequest
	timeout time.Duration
	open    func() (*ownerhttp.Client, error)
}

func openDeliveryObservation(owner ReadOwner, budget time.Duration, installation, cluster, target, caller string) (*deliveryObservationClient, error) {
	if owner.PeerURI != cnpgKindWriterFenceServer || !isDeliveryCaller(caller) || budget <= 0 ||
		!jwsv1.ValidID(installation) || !jwsv1.ValidID(cluster) || !jwsv1.ValidID(target) {
		return nil, workloadfence.ErrInvalid
	}
	budget = min(budget, workloadFactLifetime)
	// Load the current TLS generation for each operation. No transport holds
	// the previous client key open across certificate rotation.
	open := func() (*ownerhttp.Client, error) {
		conn, err := loadWorkloadOwnerTransport(owner, budget, owner.PeerURI)
		leaf := conn.ClientCertificate.Leaf
		if err != nil || leaf == nil || !ownerhttp.MatchesPeerURI(leaf, caller) ||
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
			!ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) {
			return nil, workloadfence.ErrDenied
		}
		conn.Path, conn.MinTLSVersion, conn.CancelDialWithRequest = apiruntime.DeliveryObservationPath, tls.VersionTLS13, true
		conn.RequestLimit, conn.ResponseLimit = deliveryLimit(caller), deliveryLimit(caller)
		return ownerhttp.New(conn)
	}
	if _, err := open(); err != nil {
		return nil, err
	}
	return &deliveryObservationClient{base: deliveryObservationRequest{
		Caller: caller, Installation: installation, Cluster: cluster, Target: target,
	}, timeout: budget, open: open}, nil
}

func (c *deliveryObservationClient) confirm(ctx context.Context, q deliveryObservationRequest) (bool, error) {
	result, err := c.exchange(ctx, q)
	if err != nil {
		return false, err
	}
	return *result.Matched, nil
}

func (c *deliveryObservationClient) exchange(ctx context.Context, q deliveryObservationRequest) (deliveryObservationResult, error) {
	var empty deliveryObservationResult
	if ctx == nil || ctx.Err() != nil {
		return empty, workloadfence.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	nonce, err := uuid.NewRandom()
	if err != nil {
		return empty, workloadfence.ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	q.Nonce, q.ExpiresAt = nonce.String(), deadline.UTC()
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > deliveryLimit(q.Caller) {
		return empty, workloadfence.ErrInvalid
	}
	client, err := c.open()
	if err != nil {
		return empty, workloadfence.ErrUnavailable
	}
	reply, status, err := client.PostStatus(ctx, raw)
	var result deliveryObservationResult
	if err != nil || status != http.StatusOK || ctx.Err() != nil ||
		!decodeDatabaseOwnerPacket(reply, &result) || !result.valid(q) {
		return empty, workloadfence.ErrUnavailable
	}
	return result, nil
}

func openDeliveryIdentityVerification(owner ReadOwner, budget time.Duration, installation, cluster, target, caller string) (vaultprojection.WorkloadIdentityReader, error) {
	if caller == deliveryPlanCaller || caller == deliveryScopedGuardCaller {
		return nil, workloadfence.ErrDenied
	}
	return openDeliveryObservation(owner, budget, installation, cluster, target, caller)
}

func (c *deliveryObservationClient) Check(ctx context.Context, identity kubeobserve.ProfileIdentityQuery) error {
	q := c.base
	if q.Cluster != identity.ClusterID || identity.AccountID == "" || identity.ApplicationID == "" ||
		identity.NamespaceUID == "" || identity.ServiceAccountUID == "" {
		return kubeobserve.ErrInvalidProfileIdentityQuery
	}
	q.Account, q.Application = identity.AccountID, identity.ApplicationID
	q.NamespaceUID, q.ServiceAccountUID = string(identity.NamespaceUID), string(identity.ServiceAccountUID)
	yes, err := c.confirm(ctx, q)
	if err != nil {
		return err
	}
	if !yes {
		return kubeobserve.ErrProfileIdentityMismatch
	}
	return nil
}

func openDeliveryMaterialVerification(owner ReadOwner, budget time.Duration, installation, cluster, target, caller string) (func(context.Context, *effectreadback.WorkloadPlan, [sha256.Size]byte) (bool, error), error) {
	if deliveryIdentityOnly(caller) || caller == deliveryScopedGuardCaller {
		return nil, workloadfence.ErrDenied
	}
	client, err := openDeliveryObservation(owner, budget, installation, cluster, target, caller)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, plan *effectreadback.WorkloadPlan, expected [sha256.Size]byte) (bool, error) {
		if plan == nil || plan.ClusterID != cluster || plan.Target.TargetID != target || plan.DirectDelivery == nil ||
			(plan.Target.Kind != "workloads" && !(caller == deliveryProjectionCaller && plan.Target.Kind == "jobs")) ||
			!workloaddelivery.ValidConfigMapName(plan.DirectDelivery.ConfigMap) || expected == ([sha256.Size]byte{}) {
			return false, nil
		}
		q := client.base
		q.Account, q.Application = plan.Scope.Address.AccountID, plan.Scope.Address.ApplicationID
		q.NamespaceUID, q.ServiceAccountUID = plan.NamespaceUID, plan.ServiceAccountUID
		q.ConfigMap, q.MaterialDigest, q.Expected = plan.DirectDelivery.ConfigMap, plan.DirectDelivery.MaterialDigest, expected
		return client.confirm(ctx, q)
	}, nil
}
