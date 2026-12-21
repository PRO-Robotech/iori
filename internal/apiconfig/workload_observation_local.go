// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const localWorkloadSocket = "/run/iori/wal-control/workload/api.sock"

// Independent of the proxy listeners. The chart projects this immutable
// placement only into the WAL controller in a standalone Kind installation.
type localWorkloadProfile struct {
	Version         int                      `json:"version"`
	InstallationID  string                   `json:"installationId"`
	TargetID        string                   `json:"targetId"`
	ControllerID    string                   `json:"controllerId"`
	SystemAccountID string                   `json:"systemAccountId"`
	ClusterID       string                   `json:"clusterId"`
	NodeName        string                   `json:"nodeName"`
	Guard           bool                     `json:"guard"`
	Collection      bool                     `json:"collection"`
	TokenReview     *localTokenReviewProfile `json:"tokenReview,omitempty"`
}

func (p localWorkloadProfile) scope() workloadFactScope {
	return workloadFactScope{Local: true, Installation: p.InstallationID, Target: p.TargetID,
		Controller: p.ControllerID, SystemAccount: p.SystemAccountID, Cluster: p.ClusterID, Node: p.NodeName}
}

func (s workloadFactScope) validObservation() bool {
	if !s.Local {
		return s.valid()
	}
	return s.JobTarget == "" && jwsv1.ValidID(s.Installation) && jwsv1.ValidID(s.Target) &&
		jwsv1.ValidID(s.Controller) && jwsv1.ValidID(s.Cluster) && ids.IsValid(s.SystemAccount, "acc") &&
		cnpgKindWriterFenceNode.MatchString(s.Node)
}

func (p localWorkloadProfile) valid(g genesisConfig) bool {
	return g.LocalWorkload && !g.AssignmentController && g.OwnerWorkload == kubeobserve.KindWALGenesisProxy &&
		p.Version == 1 && p.InstallationID == g.InstallationID && p.NodeName == g.NodeName && p.scope().validObservation() &&
		(!p.Collection || p.Guard) && (p.TokenReview == nil || p.Guard && p.TokenReview.valid())
}

func openWorkloadFactReconciler(scope workloadFactScope, origin, ca, token string) (*workloadFactReconciler, func(), error) {
	roots, err := LoadRoots(ca)
	if err != nil {
		return nil, nil, err
	}
	identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: scope.Cluster, Origin: origin, RootCAs: roots,
		Credentials: effectTokenFile(token, true), Timeout: workloadFactLifetime,
	})
	if err != nil {
		return nil, nil, err
	}
	reader := identity.InstallationFenceReader()
	return &workloadFactReconciler{scope: scope, identity: identity, physical: reader.Read, node: reader.ReadNodeUID}, reader.CloseIdleConnections, nil
}

func (p localWorkloadProfile) run(ctx context.Context, genesis genesisConfig) error {
	if !p.valid(genesis) || !genesis.installedWALObservationPaths() {
		return workloadfence.ErrInvalid
	}
	r, closeReader, err := openWorkloadFactReconciler(p.scope(), genesis.Origin, genesis.CAFile, genesis.TokenFile)
	if err != nil {
		return err
	}
	defer closeReader()
	return controlpull.Run(ctx, localWorkloadSocket, 8, p.handler(r))
}

// Delivery needs the digest of the exact mounted ConfigMap, even in the
// absence of a sampler. It does not need list/watch or drain permissions.
func (p localWorkloadProfile) permits(q workloadFactRequest) bool {
	switch {
	case q.Pod != nil:
		return p.Guard
	case q.Collection != nil && q.Collection.MaterialDigest != "":
		return p.Guard
	case q.Collection != nil:
		return p.Collection
	default:
		return true
	}
}

// Accept only fact reads explicitly enabled for this installation. TokenReview
// has its own socket and decoder. No request can supply an API path or token.
func (p localWorkloadProfile) handler(r *workloadFactReconciler) controlpull.Handler {
	return func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		var q workloadFactRequest
		if confirm != nil || len(raw) > workloadFactLimit || !decodeDatabaseOwnerPacket(raw, &q) ||
			!p.permits(q) || r.scope != p.scope() {
			return nil, workloadfence.ErrDenied
		}
		publication, err := r.observe(ctx, q)
		if err != nil {
			return nil, err
		}
		reply, err := json.Marshal(publication)
		if err != nil || len(reply) > workloadResultLimit {
			return nil, workloadfence.ErrUnavailable
		}
		return reply, nil
	}
}

func openLocalWorkloadObservations(ctx context.Context, path string, scope workloadFactScope, timeout time.Duration) (*workloadObservationClient, error) {
	if ctx == nil || !scope.Local || !scope.validObservation() || timeout <= 0 || timeout > workloadFactLifetime {
		return nil, workloadfence.ErrInvalid
	}
	tasks, err := controlpull.Listen(ctx, path)
	if err != nil {
		return nil, err
	}
	return &workloadObservationClient{scope: scope, local: true, timeout: timeout,
		post: func(call context.Context, raw []byte) ([]byte, int, error) {
			reply, err := tasks.Exchange(call, raw, nil)
			return reply, http.StatusOK, err
		}}, nil
}
