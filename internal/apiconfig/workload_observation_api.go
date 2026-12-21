// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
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
	workloadFactLimit    = 4 << 10
	workloadFactLifetime = 3 * time.Second
)

type workloadObservationSettings struct {
	NodeName string `json:"nodeName"`
}

// The API and its infrastructure controller derive this scope independently
// from the installed placement. The Deployment writer has no publication role.
type workloadFactScope struct {
	Installation, Target, Controller, SystemAccount, Cluster, Node string
}

func (s workloadFactScope) valid() bool {
	return s.Installation == "iori-mvp" && s.Target == "initial-workload" && s.Cluster == kindDeliveryCluster &&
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
	s := workloadFactScope{Installation: c.InstallationID, Target: placement.WorkloadTargetID, Controller: placement.ControllerID,
		SystemAccount: placement.AccountID, Cluster: readback.ClusterID, Node: c.WorkloadObservations.NodeName}
	native := projection.NativeWorkloads
	if !s.valid() || enrollment.ClusterID != s.Cluster || native.ControllerHomeAccountID != s.SystemAccount ||
		native.ControllerSubjectID != s.Controller || native.TargetID != s.Target || native.ProofCallerURI != apiruntime.WorkloadObservationCaller ||
		(c.CNPGKindWriterFence != nil && c.CNPGKindWriterFence.ControlPlaneNode != s.Node) {
		return workloadFactScope{}, workloadfence.ErrDenied
	}
	return s, nil
}

// A physical read can only address the Environment and the two UID lifetimes
// already selected from the WAL journal. Node queries take no object selector.
type workloadFactRequest struct {
	Version    int
	Scope      workloadFactScope
	Nonce      string
	ExpiresAt  time.Time
	Deployment *workloadFactDeployment `json:",omitempty"`
}

type workloadFactDeployment struct {
	Address                     store.Address
	NamespaceUID, DeploymentUID string
}

type workloadFactPublication struct {
	RequestSHA256 [sha256.Size]byte
	NodeUID       kubeobserve.UID            `json:",omitempty"`
	State         *workloadfence.ObjectState `json:",omitempty"`
}

func (q workloadFactRequest) valid(scope workloadFactScope, now time.Time) bool {
	if q.Version != 1 || q.Scope != scope || !scope.valid() || !jwsv1.ValidJTI(q.Nonce) ||
		!now.Before(q.ExpiresAt) || q.ExpiresAt.After(now.Add(workloadFactLifetime)) {
		return false
	}
	d := q.Deployment
	return d == nil || (workloadfence.AllowsInstallationAddress(scope.SystemAccount, d.Address) &&
		jwsv1.ValidID(d.NamespaceUID) && jwsv1.ValidID(d.DeploymentUID) && d.NamespaceUID != d.DeploymentUID)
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
	if q.Deployment == nil {
		return p.State == nil && jwsv1.ValidID(string(p.NodeUID))
	}
	_, object := q.objects()
	if p.State == nil || p.NodeUID != "" {
		return false
	}
	_, valid := p.State.InstallationIdentity(object)
	return valid
}

type workloadFactReconciler struct {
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
	case q.Deployment == nil && c.node != nil:
		p.NodeUID, err = c.node(ctx, c.scope.Node)
	case q.Deployment != nil && c.physical != nil:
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
	if c.WorkloadObservations == nil {
		return nil
	}
	scope, err := c.workloadObservationScope()
	if err != nil || ctx == nil || tasks == nil || projection == nil || projection.Listener == nil ||
		projection.Listener.Addr != cnpgKindWriterFenceAddress || projection.WorkloadObservations != nil {
		return workloadfence.ErrInvalid
	}
	projection.WorkloadObservations = &workloadObservationAPI{lifetime: ctx, scope: scope, tasks: tasks, slots: make(chan struct{}, 8)}
	return nil
}

type workloadObservationAPI struct {
	lifetime context.Context
	scope    workloadFactScope
	tasks    *controlpull.Queue
	slots    chan struct{}
}

func (a *workloadObservationAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.RequestURI != apiruntime.WorkloadObservationPath || r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
		!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], apiruntime.WorkloadObservationCaller) {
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
	if err != nil || len(raw) > workloadFactLimit || a.lifetime.Err() != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}
