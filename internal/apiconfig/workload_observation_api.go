// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	workloadFactLimit          = 24 << 10
	workloadResultLimit        = 160 << 10
	workloadContinuityLifetime = 8 * time.Second
	workloadFactLifetime       = 3 * time.Second
)

type workloadObservationSettings struct {
	PodAudit          *scopedPodAudit  `json:"podAudit,omitempty"`
	MaterialReaders   []deliveryReader `json:"materialReaders,omitempty"`
	NodeName          string           `json:"nodeName"`
	DatabaseComponent string           `json:"databaseComponent,omitempty"`
}

// The API and its infrastructure controller derive this scope independently
// from the installed placement. The Deployment writer has no publication role.
type workloadFactScope struct {
	Local                                                          bool `json:",omitempty"`
	Installation, Target, Controller, SystemAccount, Cluster, Node string
	JobTarget                                                      string `json:",omitempty"`
}

func (s workloadFactScope) valid() bool {
	return !s.Local && s.Installation == "iori-mvp" && s.Target == "initial-workload" && s.Cluster == kindDeliveryCluster &&
		(s.JobTarget == "" || s.JobTarget == "native-jobs") &&
		ids.IsValid(s.Controller, "sva") && ids.IsValid(s.SystemAccount, "acc") && cnpgKindWriterFenceNode.MatchString(s.Node)
}

func (c Config) workloadObservationScope() (workloadFactScope, error) {
	placement := c.Platform.Placement.InitialWorkload
	readback := c.Platform.Evidence.InitialWorkloadReadback
	projection := c.VaultProjectionAuthority
	enrollment := c.Runtime.WorkloadEnrollment
	if c.WorkloadObservations == nil || placement == nil || readback == nil || enrollment == nil ||
		projection == nil || projection.NativeWorkloads == nil || projection.Listen.Address != cnpgKindWriterFenceAddress ||
		!slices.Contains(projection.CallerURIs, apiruntime.WorkloadObservationCaller) {
		return workloadFactScope{}, workloadfence.ErrInvalid
	}
	s := workloadFactScope{Installation: c.InstallationID, Target: placement.WorkloadTargetID, JobTarget: placement.JobTargetID, Controller: placement.ControllerID,
		SystemAccount: placement.AccountID, Cluster: readback.ClusterID, Node: c.WorkloadObservations.NodeName}
	native := projection.NativeWorkloads
	if !s.valid() || enrollment.ClusterID != s.Cluster || native.ControllerHomeAccountID != s.SystemAccount ||
		native.ControllerSubjectID != s.Controller || native.TargetID != s.Target || native.JobTargetID != s.JobTarget || native.ProofCallerURI != apiruntime.WorkloadObservationCaller ||
		(c.CNPGKindWriterFence != nil && c.CNPGKindWriterFence.ControlPlaneNode != s.Node) {
		return workloadFactScope{}, workloadfence.ErrDenied
	}
	return s, nil
}

// A physical read can only address the Environment and the two UID lifetimes
// already selected from the WAL journal. Node identity is derived from the
// observed Pod on the controller and cannot be requested separately.
type workloadFactRequest struct {
	Version    int
	Scope      workloadFactScope
	Nonce      string
	ExpiresAt  time.Time
	Pod        *workloadPodRequest        `json:",omitempty"`
	Collection *workloadCollectionRequest `json:",omitempty"`
	Deployment *workloadFactDeployment    `json:",omitempty"`
}

type workloadFactDeployment struct {
	Address                     store.Address
	NamespaceUID, DeploymentUID string
}

type workloadFactPublication struct {
	Persisted     *bool                     `json:",omitempty"`
	Collection    *workloadCollectionResult `json:",omitempty"`
	RequestSHA256 [sha256.Size]byte
	State         *workloadfence.ObjectState `json:",omitempty"`
}

func (q workloadFactRequest) valid(scope workloadFactScope, now time.Time) bool {
	if q.Version != 1 || q.Scope != scope || !scope.validObservation() || !jwsv1.ValidJTI(q.Nonce) ||
		!now.Before(q.ExpiresAt) || q.ExpiresAt.After(now.Add(q.lifetime())) {
		return false
	}
	if q.Pod != nil {
		return q.Deployment == nil && q.Collection == nil && q.Pod.valid(scope)
	}
	d := q.Deployment
	if d == nil || (q.Collection != nil && !q.Collection.valid(*d)) {
		return false
	}
	return workloadfence.AllowsInstallationAddress(scope.SystemAccount, d.Address) &&
		jwsv1.ValidID(d.NamespaceUID) && jwsv1.ValidID(d.DeploymentUID) && d.NamespaceUID != d.DeploymentUID
}

func (q workloadFactRequest) objects() (workloadfence.Key, workloadfence.Object) {
	d := q.Deployment
	return workloadfence.Key{InstallationID: q.Scope.Installation, OwnerID: q.Scope.Target, TargetID: q.Scope.Target, Address: d.Address},
		workloadfence.Object{ClusterID: q.Scope.Cluster, Namespace: d.Address.AccountID, NamespaceUID: d.NamespaceUID,
			Name: d.Address.EnvironmentID, UID: d.DeploymentUID}
}

func (q workloadFactRequest) digest() [sha256.Size]byte {
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > workloadFactLimit {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}

func (p workloadFactPublication) matches(q workloadFactRequest, now time.Time) bool {
	if !now.Before(q.ExpiresAt) || p.RequestSHA256 == ([sha256.Size]byte{}) || p.RequestSHA256 != q.digest() {
		return false
	}
	if q.Pod != nil || p.Persisted != nil {
		return q.Pod != nil && p.Persisted != nil && q.Deployment == nil && q.Collection == nil && p.State == nil && p.Collection == nil
	}
	if q.Deployment == nil {
		return false
	}
	if q.Collection != nil || p.Collection != nil {
		return q.Collection != nil && p.Collection != nil && p.State == nil && p.Collection.matches(q)
	}
	_, object := q.objects()
	if p.State == nil {
		return false
	}
	_, valid := p.State.InstallationIdentity(object)
	return valid
}

type workloadFactReconciler struct {
	identity *kubeobserve.ProfileIdentityReader
	scope    workloadFactScope
	physical func(context.Context, workloadfence.Key, workloadfence.Object) (workloadfence.ObjectState, error)
	node     func(context.Context, string) (kubeobserve.UID, error)
}

func (c *workloadFactReconciler) observe(ctx context.Context, q workloadFactRequest) (workloadFactPublication, error) {
	var empty workloadFactPublication
	if ctx.Err() != nil || !q.valid(c.scope, time.Now()) {
		return empty, workloadfence.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	p := workloadFactPublication{RequestSHA256: q.digest()}
	var err error
	switch {
	case q.Pod != nil:
		var matched bool
		matched, err = c.confirmPod(ctx, *q.Pod)
		p.Persisted = &matched
	case q.Collection != nil:
		p.Collection, err = c.collect(ctx, q)
	case c.physical != nil:
		key, object := q.objects()
		var state workloadfence.ObjectState
		state, err = c.physical(ctx, key, object)
		p.State = &state
	default:
		return empty, workloadfence.ErrUnavailable
	}
	if err != nil || ctx.Err() != nil || !p.matches(q, time.Now()) {
		return empty, workloadfence.ErrUnavailable
	}
	return p, nil
}

func (c Config) attachWorkloadObservations(ctx context.Context, projection *apiruntime.VaultProjectionAuthorityConfig, tasks *controlpull.Queue) error {
	if c.WorkloadObservations == nil && !c.usesControllerProof() {
		return nil
	}
	if ctx == nil || tasks == nil || projection == nil || projection.Listener == nil ||
		projection.Listener.Addr != cnpgKindWriterFenceAddress || projection.WorkloadObservations != nil ||
		projection.BindProofEnrollment != nil {
		return workloadfence.ErrInvalid
	}
	handler := &workloadObservationAPI{lifetime: ctx, tasks: tasks}
	if c.WorkloadObservations != nil {
		scope, err := c.workloadObservationScope()
		if err != nil {
			return err
		}
		handler.scope = scope
		handler.readers, err = c.deliveryReaderGrants(scope)
		if err != nil {
			return err
		}
		handler.databaseComponent = c.WorkloadObservations.DatabaseComponent
		handler.slots = make(chan struct{}, 8)
	}
	if c.usesControllerProof() {
		p := c.VaultProjectionAuthority
		enrollment := c.Runtime.WorkloadEnrollment
		if c.InstallationID != "iori-mvp" || enrollment == nil || enrollment.ClusterID == "" ||
			p.NativeWorkloads == nil || p.HumanProjection == nil || p.NativeWorkloads.ProofCallerURI != apiruntime.WorkloadObservationCaller ||
			p.HumanProjection.ProofCallerURI != apiruntime.WorkloadObservationCaller ||
			!slices.Contains(p.CallerURIs, apiruntime.WorkloadObservationCaller) {
			return workloadfence.ErrInvalid
		}
		handler.scope.Installation, handler.scope.Cluster = c.InstallationID, enrollment.ClusterID
		projection.BindProofEnrollment = handler.bindVaultProof
	}
	projection.WorkloadObservations = handler
	return nil
}

type workloadObservationAPI struct {
	readers           deliveryReaderGrants
	proof             *vaultProofAuthority
	databaseComponent string
	lifetime          context.Context
	scope             workloadFactScope
	tasks             *controlpull.Queue
	slots             chan struct{}
}

func (a *workloadObservationAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.RequestURI == apiruntime.DeliveryObservationPath && r.URL.Path == r.RequestURI {
		a.serveDeliveryObservation(w, r)
		return
	}
	if (r.RequestURI != apiruntime.WorkloadObservationPath && r.RequestURI != apiruntime.DatabaseLoginPath && r.RequestURI != apiruntime.VaultProofPath) ||
		r.RequestURI != r.URL.Path || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	proxy := ownerhttp.MatchesPeerURI(leaf, apiruntime.WorkloadObservationCaller)
	if r.RequestURI == apiruntime.VaultProofPath {
		caller := scopedVaultProofCaller(leaf)
		if !proxy && caller == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.serveVaultProof(w, r, caller)
		return
	}
	if !proxy {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if a.slots == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.RequestURI == apiruntime.DatabaseLoginPath {
		a.serveDatabaseLogin(w, r)
		return
	}
	var q workloadFactRequest
	if !readBoundedCNPGNativeAuditPacket(w, r, &q, workloadFactLimit) {
		return
	}
	if !q.valid(a.scope, time.Now()) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), q.ExpiresAt)
	defer cancel()
	if a.lifetime.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	out, err := publishedInfrastructure(ctx, a.tasks, infrastructureRequest{Operation: controlWorkload, Workload: &q}, nil)
	if err != nil || out.Workload == nil || !out.Workload.matches(q, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := json.Marshal(out.Workload)
	if err != nil || len(raw) > workloadResultLimit || a.lifetime.Err() != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}
