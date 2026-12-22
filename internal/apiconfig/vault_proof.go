// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	vaultProofRequestLimit = 72 << 10
	vaultProofResultLimit  = 512
)

// A proxy may ask only about an exact applied WAL head and the rules of this
// operation. Administrative OpenBao paths, tokens, identity documents and
// native policy contents never cross this boundary.
type vaultProofRequest struct {
	SlotSHA256  [sha256.Size]byte `json:",omitzero"`
	Version     int
	Nonce       string
	ExpiresAt   time.Time
	Application *vaultgrant.NativeWorkloadApplication `json:",omitempty"`
	Check       vaultprojection.ProofCheck
}

type vaultProofResult struct {
	RequestSHA256 [sha256.Size]byte
	Verdict       vaultprojection.ProofVerdict
}

func (q vaultProofRequest) valid(installation string, now time.Time) bool {
	return q.Version == 1 && jwsv1.ValidJTI(q.Nonce) && q.ExpiresAt.After(now) &&
		!q.ExpiresAt.After(now.Add(workloadFactLifetime)) && q.Check.Key.InstallationID == installation &&
		q.Check.Valid() && (q.Check.ClientID != "") == (q.Application != nil) &&
		(q.Application != nil && q.Application.Valid() || q.Application == nil && q.SlotSHA256 == ([sha256.Size]byte{}))
}

func (q vaultProofRequest) digest() [sha256.Size]byte {
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > vaultProofRequestLimit {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}

func (p vaultProofResult) matches(q vaultProofRequest, now time.Time) bool {
	return now.Before(q.ExpiresAt) && p.RequestSHA256 != ([sha256.Size]byte{}) && p.RequestSHA256 == q.digest() &&
		(p.Verdict == vaultprojection.ProofMatched || p.Verdict == vaultprojection.ProofNotReady ||
			p.Verdict == vaultprojection.ProofMissingCapability)
}

// Application, SVA, SOC and ACL revision already travel in the proof request.
// Bind the remaining installed coordinates to both the request and its reply.
func vaultProofSlotDigest(cluster, target, environment, component, namespaceUID, serviceAccountUID string) [sha256.Size]byte {
	raw, _ := json.Marshal([...]string{"iori-vault-proof-slot-v1", cluster, target, environment, component, namespaceUID, serviceAccountUID})
	return sha256.Sum256(raw)
}

func (c vaultProjectionOwnerConfig) controllerProofSlot() (projectionWorkloadSlot, string, error) {
	if c.Proof == nil || !c.Proof.ControllerObservation || c.Proof.ControllerAuthority == nil ||
		c.Proof.ControllerAuthority.Origin != cnpgKindWriterFenceOrigin || c.Proof.ControllerAuthority.PeerURI != cnpgKindWriterFenceServer ||
		c.NativeWorkloads != nil || len(c.Workloads) != 1 || c.Runtime == nil || c.InstallationID != "iori-mvp" ||
		(c.Proof.ScopedObservation == nil) == (c.Proof.ProjectionMetadata == nil) || c.Vault.OpenBao == nil {
		return projectionWorkloadSlot{}, "", vaultprojection.ErrProjectionUnavailable
	}
	w := c.Workloads[0]
	if w.Deployment == nil || w.Job != nil || w.ClusterID != kindDeliveryCluster || w.TargetID != "initial-workload" ||
		!ids.IsValid(w.AccountID, "acc") || !ids.IsValid(w.ProjectID, "prj") || !jwsv1.ValidApplicationID(w.ApplicationID) ||
		!jwsv1.ValidEnvironmentID(w.EnvironmentID) || !jwsv1.ValidID(w.ComponentID) ||
		!ids.IsValid(w.ServiceAccountID, "sva") || !ids.IsValid(w.ClientID, "soc") ||
		!jwsv1.ValidID(w.NamespaceUID) || !jwsv1.ValidID(w.ServiceAccountUID) || w.NamespaceUID == w.ServiceAccountUID ||
		w.FederationAudience == "" || w.FederationAudience != c.Vault.OpenBao.Issuer ||
		w.VaultAudience != databaseOpenBaoOrigin+"/workload" || w.FederationAudience == w.VaultAudience {
		return projectionWorkloadSlot{}, "", vaultprojection.ErrProjectionUnavailable
	}
	if c.Proof.ScopedObservation != nil {
		return w, apiruntime.ScopedVaultProofCaller, nil
	}
	return w, apiruntime.DeploymentVaultProofCaller, nil
}

// The proxy only needs the two token audiences for workload federation.
// OpenBao login settings, receipts and private credentials stay on the controller.
func (c *vaultProjectionOwnerConfig) loadControllerProofAudience() error {
	v := &c.Vault
	if v.OpenBao == nil || v.OpenBao.Issuer == "" || v.Origin != databaseOpenBaoOrigin ||
		v.Namespace != "" || v.KVMount != "iori-kv" ||
		!reflect.DeepEqual(v.OpenBao, &vaultprojection.OpenBaoJWTProfile{Issuer: v.OpenBao.Issuer}) ||
		!reflect.ValueOf(v.Profile).IsZero() || v.SubjectEntityIDs != nil || v.CAFile != "" ||
		v.MetadataTokenFile != "" || v.ProfileReadTokenFile != "" || v.OpenBaoCertificateAuth != nil || v.OpenBaoKubernetesAuth != nil ||
		v.OpenBaoReadbackFile != "" || v.OpenBaoReadbackSubjects != nil {
		return vaultprojection.ErrProjectionUnavailable
	}
	if c.Proof == nil || !c.Proof.ControllerObservation {
		return vaultprojection.ErrProjectionUnavailable
	}
	if c.Proof.ControllerAuthority != nil || len(c.Workloads) != 0 || c.Proof.ScopedObservation != nil || c.Proof.ProjectionMetadata != nil {
		w, _, err := c.controllerProofSlot()
		if err != nil {
			return err
		}
		v.workloadOpenBao = &vaultprojection.OpenBaoJWTProfile{Issuer: v.OpenBao.Issuer, Audiences: []string{w.VaultAudience}}
		v.workloadClients = map[string]string{"service_account:" + w.ServiceAccountID: w.ClientID}
		return nil
	}
	if c.NativeWorkloads == nil {
		if c.Runtime != nil || len(c.Proof.Callers) == 0 {
			return vaultprojection.ErrProjectionUnavailable
		}
		return nil
	}
	if c.Runtime == nil || !workloaddelivery.ValidFederatedAudiences(c.NativeWorkloads.SubjectTokenAudience, v.OpenBao.Issuer, v.Origin+"/workload") {
		return vaultprojection.ErrProjectionUnavailable
	}
	v.workloadOpenBao = &vaultprojection.OpenBaoJWTProfile{Issuer: v.OpenBao.Issuer, Audiences: []string{v.Origin + "/workload"}}
	return nil
}

func (c vaultProjectionOwnerConfig) openProofReader(journal vaultprojection.AppliedJournal, app *vaultgrant.NativeWorkloadApplication) (*vaultprojection.Reader, error) {
	if c.Proof == nil || !c.Proof.ControllerObservation {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	owner, caller := c.Authority, apiruntime.WorkloadObservationCaller
	var slot [sha256.Size]byte
	if c.Proof.ControllerAuthority != nil || len(c.Workloads) != 0 || c.Proof.ScopedObservation != nil || c.Proof.ProjectionMetadata != nil {
		w, peer, err := c.controllerProofSlot()
		if err != nil || app != nil || c.checkControllerProofIdentity == nil || c.Vault.workloadOpenBao == nil ||
			len(c.Vault.workloadClients) != 1 || c.Vault.workloadClients["service_account:"+w.ServiceAccountID] != w.ClientID {
			return nil, vaultprojection.ErrProjectionUnavailable
		}
		app = &vaultgrant.NativeWorkloadApplication{AccountID: w.AccountID, ProjectID: w.ProjectID, ApplicationID: w.ApplicationID}
		slot = vaultProofSlotDigest(w.ClusterID, w.TargetID, w.EnvironmentID, w.ComponentID, w.NamespaceUID, w.ServiceAccountUID)
		owner, caller = *c.Proof.ControllerAuthority, peer
	} else if c.NativeWorkloads != nil {
		if c.Runtime == nil || c.Vault.workloadOpenBao == nil || (app != nil && !app.Valid()) {
			return nil, vaultprojection.ErrProjectionUnavailable
		}
		owner = *c.Runtime
	} else if app != nil {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	if c.InstallationID != "iori-mvp" || owner.Origin != cnpgKindWriterFenceOrigin || owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, vaultprojection.ErrProjectionUnavailable
	}
	open := func() (*ownerhttp.Client, error) {
		return openPinnedObservationEndpoint(owner, apiruntime.VaultProofPath, vaultProofRequestLimit, vaultProofResultLimit, caller, c.checkControllerProofIdentity)
	}
	if caller != apiruntime.WorkloadObservationCaller {
		if _, err := open(); err != nil {
			return nil, err
		}
	}
	observe := func(ctx context.Context, check vaultprojection.ProofCheck) (vaultprojection.ProofVerdict, error) {
		return requestVaultProof(ctx, c.Timeout.Value(), app, check, slot, func(ctx context.Context, raw []byte) ([]byte, error) {
			client, err := open()
			if err != nil {
				return nil, err
			}
			return client.Post(ctx, raw)
		})
	}
	return vaultprojection.NewControllerReader(c.projectionConfig(), journal, observe)
}

func requestVaultProof(ctx context.Context, budget time.Duration, app *vaultgrant.NativeWorkloadApplication, check vaultprojection.ProofCheck,
	slot [sha256.Size]byte, post func(context.Context, []byte) ([]byte, error),
) (vaultprojection.ProofVerdict, error) {
	ctx, cancel := context.WithTimeout(ctx, min(budget, workloadFactLifetime))
	defer cancel()
	nonce, err := uuid.NewRandom()
	if err != nil || ctx.Err() != nil {
		return "", vaultprojection.ErrProjectionUnavailable
	}
	deadline, _ := ctx.Deadline()
	q := vaultProofRequest{Version: 1, Nonce: nonce.String(), ExpiresAt: deadline.UTC(), Application: app, Check: check, SlotSHA256: slot}
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > vaultProofRequestLimit || !q.valid(check.Key.InstallationID, time.Now()) {
		return "", vaultprojection.ErrProjectionUnavailable
	}
	reply, err := post(ctx, raw)
	var publication vaultProofResult
	if err != nil || len(reply) > vaultProofResultLimit || !decodeDatabaseOwnerPacket(reply, &publication) ||
		ctx.Err() != nil || !publication.matches(q, time.Now()) {
		return "", vaultprojection.ErrProjectionUnavailable
	}
	return publication.Verdict, nil
}
