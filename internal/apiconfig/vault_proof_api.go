// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

// The shared Unix pool has 16 workers. Proofs may occupy at most four,
// leaving the existing eight observation/login slots and other reads free.
type vaultProofAuthority struct {
	slots                      chan struct{}
	reader                     vaultgrant.WorkloadEnrollmentReader
	cluster, audience, profile string
}

func (a *workloadObservationAPI) bindVaultProof(reader vaultgrant.WorkloadEnrollmentReader, cluster, audience, profile string) error {
	if a.proof != nil || reader == nil || cluster != a.scope.Cluster || audience == "" ||
		!(vaultprojection.ProjectionKey{InstallationID: a.scope.Installation, SubjectID: "user:config", ProfileDigest: profile}).Valid() {
		return vaultprojection.ErrProjectionUnavailable
	}
	a.proof = &vaultProofAuthority{slots: make(chan struct{}, 4), reader: reader, cluster: cluster, audience: audience, profile: profile}
	return nil
}

func (a *vaultProofAuthority) current(ctx context.Context, q vaultProofRequest) (time.Time, bool) {
	if q.Application == nil {
		return time.Time{}, q.Check.ClientID == "" && ctx.Err() == nil
	}
	app := q.Application
	identity := vaultgrant.RuntimeBindingIdentity{
		AccountID: app.AccountID, ProjectID: app.ProjectID, ApplicationID: app.ApplicationID, ClusterID: a.cluster,
		SubjectID: q.Check.Key.SubjectID, ClientID: q.Check.ClientID,
	}
	expires, current, err := vaultgrant.CurrentWorkloadEnrollment(ctx, a.reader, identity, a.audience)
	return expires, err == nil && current && time.Now().Before(expires)
}

// Enrollment belongs to the API. Keep SQL credentials out of the controller
// and bind the read-only observation to the same live selection on both sides.
func (a *workloadObservationAPI) serveVaultProof(w http.ResponseWriter, r *http.Request, scopedCaller string) {
	if a.proof == nil || r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case a.proof.slots <- struct{}{}:
		defer func() { <-a.proof.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var q vaultProofRequest
	if !readBoundedCNPGNativeAuditPacket(w, r, &q, vaultProofRequestLimit) {
		return
	}
	if !q.valid(a.scope.Installation, time.Now()) || q.Check.Key.ProfileDigest != a.proof.profile {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var identity deliveryObservationTask
	if scopedCaller != "" {
		var allowed bool
		identity, allowed = a.scopedProofIdentityTask(r.TLS.PeerCertificates[0], scopedCaller, q)
		if !allowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	} else if q.SlotSHA256 != ([sha256.Size]byte{}) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), q.ExpiresAt)
	defer cancel()
	stop := context.AfterFunc(a.lifetime, cancel)
	defer stop()
	before, ok := a.proof.current(ctx, q)
	if !ok || a.lifetime.Err() != nil || (scopedCaller != "" && !a.confirmScopedProofIdentity(ctx, identity)) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	out, err := publishedInfrastructure(ctx, a.tasks, infrastructureRequest{Operation: controlVaultProof, VaultProof: &q}, nil)
	if err != nil || out.VaultProof == nil || !out.VaultProof.matches(q, time.Now()) ||
		(scopedCaller != "" && !a.confirmScopedProofIdentity(ctx, identity)) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	after, ok := a.proof.current(ctx, q)
	raw, err := json.Marshal(out.VaultProof)
	if !ok || !before.Equal(after) || err != nil || len(raw) > vaultProofResultLimit || ctx.Err() != nil ||
		a.lifetime.Err() != nil || !out.VaultProof.matches(q, time.Now()) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}
