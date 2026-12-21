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

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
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
		(q.Application == nil || q.Application.Valid())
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

// The proxy only needs the two token audiences for workload federation.
// OpenBao login settings, receipts and private credentials stay on the controller.
func (c *vaultProjectionOwnerConfig) loadControllerProofAudience() error {
	v := &c.Vault
	if v.OpenBao == nil || v.OpenBao.Issuer == "" || v.Origin != databaseOpenBaoOrigin ||
		v.Namespace != "" || v.KVMount != "iori-kv" ||
		!reflect.DeepEqual(v.OpenBao, &vaultprojection.OpenBaoJWTProfile{Issuer: v.OpenBao.Issuer}) ||
		!reflect.ValueOf(v.Profile).IsZero() || v.SubjectEntityIDs != nil || v.CAFile != "" ||
		v.MetadataTokenFile != "" || v.ProfileReadTokenFile != "" || v.OpenBaoCertificateAuth != nil ||
		v.OpenBaoReadbackFile != "" || v.OpenBaoReadbackSubjects != nil {
		return vaultprojection.ErrProjectionUnavailable
	}
	if c.NativeWorkloads == nil {
		if c.Runtime != nil || len(c.Workloads) != 0 || len(c.Proof.Callers) == 0 {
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

func (c vaultProjectionOwnerConfig) openProofReader(journal vaultprojection.AppliedJournal, app *vaultgrant.NativeWorkloadApplication) (*vaultprojection.Reader, func(), error) {
	if c.Proof == nil {
		return nil, nil, vaultprojection.ErrProjectionUnavailable
	}
	if !c.Proof.ControllerObservation {
		native, err := c.openNative()
		if err != nil {
			return nil, nil, err
		}
		reader, err := vaultprojection.NewReader(c.projectionConfig(), journal, native)
		if err != nil {
			native.Close()
			return nil, nil, err
		}
		return reader, native.Close, nil
	}
	owner := c.Authority
	if c.NativeWorkloads != nil {
		if c.Runtime == nil || c.Vault.workloadOpenBao == nil {
			return nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		owner = *c.Runtime
	}
	if c.Proof.ScopedObservation != nil || c.InstallationID != "iori-mvp" ||
		owner.Origin != cnpgKindWriterFenceOrigin || owner.PeerURI != cnpgKindWriterFenceServer ||
		(app != nil && (c.NativeWorkloads == nil || !app.Valid())) {
		return nil, nil, vaultprojection.ErrProjectionUnavailable
	}
	observe := func(ctx context.Context, check vaultprojection.ProofCheck) (vaultprojection.ProofVerdict, error) {
		return requestVaultProof(ctx, c.Timeout.Value(), app, check, func(ctx context.Context, raw []byte) ([]byte, error) {
			client, err := openObservationEndpoint(owner, apiruntime.VaultProofPath, vaultProofRequestLimit, vaultProofResultLimit)
			if err != nil {
				return nil, err
			}
			return client.Post(ctx, raw)
		})
	}
	reader, err := vaultprojection.NewControllerReader(c.projectionConfig(), journal, observe)
	if err != nil {
		return nil, nil, err
	}
	return reader, func() {}, nil
}

func requestVaultProof(ctx context.Context, budget time.Duration, app *vaultgrant.NativeWorkloadApplication, check vaultprojection.ProofCheck,
	post func(context.Context, []byte) ([]byte, error),
) (vaultprojection.ProofVerdict, error) {
	ctx, cancel := context.WithTimeout(ctx, min(budget, workloadFactLifetime))
	defer cancel()
	nonce, err := uuid.NewRandom()
	if err != nil || ctx.Err() != nil {
		return "", vaultprojection.ErrProjectionUnavailable
	}
	deadline, _ := ctx.Deadline()
	q := vaultProofRequest{Version: 1, Nonce: nonce.String(), ExpiresAt: deadline.UTC(), Application: app, Check: check}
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
