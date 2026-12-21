// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	deliveryScopedGuardCaller   = apiruntime.DeliveryScopedGuardCaller
	deliveryPlanCaller          = apiruntime.DeliveryPlanCaller
	deliveryProjectionCaller    = apiruntime.DeliveryProjectionCaller
	deliveryProfileCaller       = apiruntime.DeliveryProfileCaller
	deliveryScopedProfileCaller = apiruntime.DeliveryScopedProfileCaller
	deliveryObservationLimit    = 4096
)

// Delivery readers confirm an enrolled ServiceAccount lifetime and, where
// granted, immutable delivery material. Proof peers use only the internal check.
type deliveryReader struct {
	Caller            string            `json:"callerUri"`
	SPKI              string            `json:"spkiSha256"`
	Target            string            `json:"targetId"`
	Account           string            `json:"accountId"`
	Application       string            `json:"applicationId"`
	NamespaceUID      string            `json:"namespaceUid"`
	ServiceAccountUID string            `json:"serviceAccountUid"`
	ConfigMaps        []string          `json:"configMaps,omitempty"`
	Deployment        *scopedPodGrant   `json:"deployment,omitempty"`
	Proof             *scopedProofGrant `json:"proof,omitempty"`
}

type deliveryReaderKey struct {
	Caller, Target, Account, Application, Environment string
}

type deliveryReaderGrants map[deliveryReaderKey]deliveryReader

func deliveryIdentityOnly(caller string) bool {
	return caller == deliveryProfileCaller || caller == deliveryScopedProfileCaller
}

func isDeliveryCaller(caller string) bool {
	switch caller {
	case deliveryPlanCaller, deliveryProjectionCaller, deliveryProfileCaller, deliveryScopedProfileCaller, deliveryScopedGuardCaller:
		return true
	}
	return false
}

func (c Config) deliveryReaderGrants(scope workloadFactScope) (deliveryReaderGrants, error) {
	if c.WorkloadObservations == nil {
		return nil, nil
	}
	var hasPods bool
	var readers deliveryReaderGrants
	if len(c.WorkloadObservations.MaterialReaders) != 0 {
		readers = make(deliveryReaderGrants)
	}
	pins := map[string]string{}
	callers := map[string]string{}
	for _, e := range c.WorkloadObservations.MaterialReaders {
		key := deliveryReaderKey{e.Caller, e.Target, e.Account, e.Application, ""}
		proofCaller := isScopedVaultProofCaller(e.Caller)
		if proofCaller {
			if !c.usesControllerProof() || !e.Proof.valid(scope, e) || e.ConfigMaps != nil {
				return nil, workloadfence.ErrInvalid
			}
		} else if e.Proof != nil {
			return nil, workloadfence.ErrInvalid
		}
		if e.Caller == deliveryScopedGuardCaller {
			if !e.Deployment.valid(scope, e) || e.ConfigMaps != nil {
				return nil, workloadfence.ErrInvalid
			}
			key.Environment = e.Deployment.Environment
			hasPods = true
		} else if e.Deployment != nil {
			return nil, workloadfence.ErrInvalid
		}
		pin, err := hex.DecodeString(e.SPKI)
		if _, found := readers[key]; found || !scope.valid() || (!isDeliveryCaller(e.Caller) && !proofCaller) ||
			c.VaultProjectionAuthority == nil || slices.Contains(c.VaultProjectionAuthority.CallerURIs, e.Caller) ||
			e.Target == "" || (e.Target != scope.Target && (e.Caller != deliveryProjectionCaller || e.Target != scope.JobTarget)) ||
			!ids.IsValid(e.Account, "acc") || e.Account == scope.SystemAccount || !jwsv1.ValidApplicationID(e.Application) ||
			!jwsv1.ValidID(e.NamespaceUID) || !jwsv1.ValidID(e.ServiceAccountUID) || e.NamespaceUID == e.ServiceAccountUID ||
			err != nil || len(pin) != sha256.Size || hex.EncodeToString(pin) != e.SPKI || [sha256.Size]byte(pin) == ([sha256.Size]byte{}) ||
			(pins[e.SPKI] != "" && pins[e.SPKI] != e.Caller) || (callers[e.Caller] != "" && callers[e.Caller] != e.SPKI) ||
			(deliveryIdentityOnly(e.Caller) && len(e.ConfigMaps) != 0) {
			return nil, workloadfence.ErrInvalid
		}
		names := map[string]bool{}
		for _, name := range e.ConfigMaps {
			if !workloaddelivery.ValidConfigMapName(name) || names[name] {
				return nil, workloadfence.ErrInvalid
			}
			names[name] = true
		}
		pins[e.SPKI], callers[e.Caller] = e.Caller, e.SPKI
		readers[key] = e
	}
	audit := c.WorkloadObservations.PodAudit
	if hasPods != (audit != nil) || (audit != nil && (audit.WebhookName == "" || audit.PodCreator == "")) {
		return nil, workloadfence.ErrInvalid
	}
	return readers, nil
}

// Both the API and controller check this exact selection. The caller cannot
// submit a URL, token, selector, K8s object, or data to install on a node.
type deliveryObservationRequest struct {
	Pod                                                   *scopedPodSelection `json:",omitempty"`
	Caller, Installation, Cluster, Target                 string
	Account, Application, NamespaceUID, ServiceAccountUID string
	Nonce                                                 string
	ExpiresAt                                             time.Time
	ConfigMap, MaterialDigest                             string
	Expected                                              [sha256.Size]byte
}

type deliveryObservationTask struct {
	Request deliveryObservationRequest
	Pin     [sha256.Size]byte
}

type deliveryObservationResult struct {
	Pod           *scopedruntime.PodEvidence `json:",omitempty"`
	RequestSHA256 [sha256.Size]byte
	Matched       *bool
}

func (q deliveryObservationRequest) digest() [sha256.Size]byte {
	data, err := json.Marshal(q)
	if err != nil || len(data) > deliveryLimit(q.Caller) {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(data)
}

func (p deliveryObservationResult) valid(q deliveryObservationRequest) bool {
	return p.Matched != nil && p.RequestSHA256 != ([sha256.Size]byte{}) &&
		p.RequestSHA256 == q.digest() && time.Now().Before(q.ExpiresAt) && p.validPod(q)
}

func (g deliveryReaderGrants) allows(scope workloadFactScope, t deliveryObservationTask) bool {
	q := t.Request
	r, ok := g[q.readerKey()]
	now := time.Now()
	if !ok || hex.EncodeToString(t.Pin[:]) != r.SPKI || !jwsv1.ValidJTI(q.Nonce) ||
		!now.Before(q.ExpiresAt) || q.ExpiresAt.After(now.Add(workloadFactLifetime)) ||
		q.Installation != scope.Installation || q.Cluster != scope.Cluster ||
		q.NamespaceUID != r.NamespaceUID || q.ServiceAccountUID != r.ServiceAccountUID {
		return false
	}
	if q.Caller == deliveryScopedGuardCaller || q.Pod != nil {
		return q.Caller == deliveryScopedGuardCaller && q.Pod != nil && q.Pod.allowed(r) &&
			q.ConfigMap == "" && q.MaterialDigest == "" && q.Expected == ([sha256.Size]byte{})
	}
	if isScopedVaultProofCaller(q.Caller) {
		return r.Proof != nil && q.ConfigMap == "" && q.MaterialDigest == "" && q.Expected == ([sha256.Size]byte{})
	}
	if q.ConfigMap == "" {
		return q.Caller != deliveryPlanCaller && q.Expected == ([sha256.Size]byte{}) && q.MaterialDigest == ""
	}
	return !deliveryIdentityOnly(q.Caller) && q.Expected != ([sha256.Size]byte{}) &&
		workloaddelivery.ValidMaterialDigest(q.MaterialDigest) &&
		(q.ConfigMap == workloaddelivery.MaterialConfigMapName(q.MaterialDigest) || slices.Contains(r.ConfigMaps, q.ConfigMap))
}

func (c *infrastructureReconciler) observeDelivery(ctx context.Context, task deliveryObservationTask) (deliveryObservationResult, error) {
	var empty deliveryObservationResult
	if c.workloads == nil || c.workloads.identity == nil || !c.readers.allows(c.workloads.scope, task) {
		return empty, workloadfence.ErrDenied
	}
	q := task.Request
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	if q.Pod != nil {
		return c.observeScopedPod(ctx, q)
	}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: q.Cluster, AccountID: q.Account, ApplicationID: q.Application,
		NamespaceUID: kubeobserve.UID(q.NamespaceUID), ServiceAccountUID: kubeobserve.UID(q.ServiceAccountUID)}
	var err error
	var matched bool
	if q.ConfigMap == "" {
		err = c.workloads.identity.Check(ctx, identity)
		matched = err == nil
	} else {
		var material kubeobserve.DeliveryMaterial
		material, err = c.workloads.identity.ReadDeliveryMaterial(ctx, identity, q.ConfigMap)
		if err == nil {
			actual, valid := observedDeliveryMaterial(material, q.MaterialDigest)
			matched = valid && actual == q.Expected
		}
	}
	if ctx.Err() != nil || (err != nil && !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch)) {
		return empty, workloadfence.ErrUnavailable
	}
	return deliveryObservationResult{RequestSHA256: q.digest(), Matched: &matched}, nil
}

func (a *workloadObservationAPI) serveDeliveryObservation(w http.ResponseWriter, r *http.Request) {
	if len(a.readers) == 0 || a.slots == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if scopedVaultProofCaller(leaf) != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var q deliveryObservationRequest
	limit := deliveryObservationLimit
	if ownerhttp.MatchesPeerURI(leaf, deliveryScopedGuardCaller) {
		limit = workloadFactLimit
	}
	if !readBoundedCNPGNativeAuditPacket(w, r, &q, int64(limit)) {
		return
	}
	task := deliveryObservationTask{Request: q, Pin: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	if !isDeliveryCaller(q.Caller) || !ownerhttp.MatchesPeerURI(leaf, q.Caller) || !a.readers.allows(a.scope, task) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), q.ExpiresAt)
	defer cancel()
	if a.lifetime.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	out, err := publishedInfrastructure(ctx, a.tasks, infrastructureRequest{Operation: controlDelivery, Delivery: &task}, nil)
	if err != nil || ctx.Err() != nil || a.lifetime.Err() != nil || out.Delivery == nil || !out.Delivery.valid(q) ||
		!ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	raw, _ := json.Marshal(out.Delivery)
	_, _ = w.Write(raw)
}
