// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	assignmentCNPGMaterialPath          = "/internal/iori/v1/cnpg-material"
	assignmentCNPGMaterialRequestLimit  = 16 << 10
	assignmentCNPGMaterialResponseLimit = 192 << 10
	assignmentCNPGMaterialLifetime      = 20 * time.Second
)

type cnpgMaterialRequest struct {
	Version   int
	Order     dborderowner.EffectOrder
	Query     dbordereffect.CNPGMaterialQuery
	Source    *dbordereffect.CNPGMaterialSourceProof `json:",omitempty"`
	Challenge string
}

// Only one result arm can be present. The credentials travel on the pinned
// controller audit lane and are never logged or returned on the verifier lane.
type cnpgMaterialResponse struct {
	Request   cnpgMaterialRequest
	Current   *dbordereffect.CNPGMaterialCurrent        `json:",omitempty"`
	Approval  *dbordereffect.CNPGMaterialWriterApproval `json:",omitempty"`
	Values    *cnpgMaterialWireValues                   `json:",omitempty"`
	Signature []byte                                    `json:",omitempty"`
}

type cnpgMaterialWireValues struct {
	MeasuredAt                                         time.Time
	Username, Password, PublicCA, PublicTLSCertificate []byte
}

func (cnpgMaterialWireValues) String() string     { return "[CNPG material redacted]" }
func (v cnpgMaterialWireValues) GoString() string { return v.String() }

func (v *cnpgMaterialWireValues) erase() {
	if v != nil {
		clear(v.Username)
		clear(v.Password)
		clear(v.PublicCA)
		clear(v.PublicTLSCertificate)
	}
}

func (r cnpgMaterialResponse) proofBody() ([]byte, error) {
	r.Signature = nil
	return json.Marshal(struct {
		Domain string
		Reply  cnpgMaterialResponse
	}{Domain: "iori/database/cnpg/verified-material/v1", Reply: r})
}

type assignmentCNPGMaterialClient struct {
	rpc              *ownerhttp.Client
	key              ed25519.PublicKey
	readKindEvidence readCNPGKindMaterialEvidence
	confirmPublished dbordereffect.ConfirmCNPGPublishedBinding
}

func newAssignmentCNPGMaterialClient(transport ownerhttp.Config, key ed25519.PublicKey) (*assignmentCNPGMaterialClient, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) || len(key) != ed25519.PublicKeySize {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = assignmentCNPGMaterialPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = assignmentCNPGMaterialRequestLimit, assignmentCNPGMaterialResponseLimit
	rpc, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &assignmentCNPGMaterialClient{rpc: rpc, key: key}, nil
}

func (c *assignmentCNPGMaterialClient) bind(owner *dborderbridge.NativeOwnerConfig, cnpg *AssignmentDatabaseCNPG, until time.Time) error {
	if c == nil || owner == nil || cnpg == nil || !time.Now().Before(until) ||
		owner.CNPG.Writer.VerifyNamespace == nil || owner.CNPG.Plan.Profile.AccountCA == (dbordereffect.CNPGAccountCAEnrollment{}) {
		return dborderowner.ErrUnavailable
	}
	ns := owner.CNPG.Plan.Profile.Namespace
	reader := cnpg.qualificationActor()
	existing := owner.OpenBao.Material
	if existing.Namespace != ns || existing.OpenRead != nil || existing.Reader != (dbordereffect.WriterIdentity{}) ||
		existing.ReadCurrent != nil || existing.ReadSecrets != nil || existing.VerifyWriters != nil || existing.VerifyAccountPKIWriters != nil ||
		owner.OpenBao.ConfirmPublishedBinding != nil || reader == owner.CNPG.Writer.Writer {
		return dborderowner.ErrDenied
	}
	existing.VerifyNamespace = owner.CNPG.Writer.VerifyNamespace
	existing.VerifyPostgres = dbordereffect.VerifyCNPGPostgres
	existing.OpenRead = func(ctx context.Context, order dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery) (
		dbordereffect.CNPGMaterialReadSession, error,
	) {
		if ctx == nil || query.Namespace != ns || order.Key.Scope != ns.Scope || !time.Now().Before(until) {
			return dbordereffect.CNPGMaterialReadSession{}, dborderowner.ErrDenied
		}
		validUntil := time.Now().Add(assignmentCNPGMaterialLifetime)
		if until.Before(validUntil) {
			validUntil = until
		}
		var evidence atomic.Pointer[cnpgKindMaterialEvidence]
		return dbordereffect.CNPGMaterialReadSession{Reader: reader, ValidUntil: validUntil,
			ReadCurrent: func(ctx context.Context, asked dbordereffect.CNPGMaterialQuery) (dbordereffect.CNPGMaterialCurrent, error) {
				var empty dbordereffect.CNPGMaterialCurrent
				if asked != query {
					return empty, dborderowner.ErrDenied
				}
				if c.readKindEvidence != nil {
					evidence.Store(nil)
					proof, err := c.readKindEvidence(ctx, order, query)
					if err != nil || proof.Current.Reader != reader || proof.Current.Namespace != ns ||
						ctx.Err() != nil || !time.Now().Before(proof.Approval.ValidUntil) {
						return empty, dborderowner.ErrUnavailable
					}
					evidence.Store(&proof)
					return proof.Current, nil
				}
				reply, err := c.read(ctx, order, query, nil)
				if err != nil || reply.Current == nil || reply.Values != nil || reply.Approval != nil || reply.Current.Reader != reader ||
					reply.Current.Namespace != ns {
					reply.Values.erase()
					return empty, dborderowner.ErrUnavailable
				}
				return *reply.Current, nil
			},
			ReadVerifiedSecrets: func(ctx context.Context, proof dbordereffect.CNPGMaterialSourceProof) (
				dbordereffect.CNPGMaterialSecrets, dbordereffect.CNPGMaterialWriterApproval, error,
			) {
				var empty dbordereffect.CNPGMaterialSecrets
				var noApproval dbordereffect.CNPGMaterialWriterApproval
				if proof.Order != order || proof.Namespace != ns || proof.Reader != reader {
					return empty, noApproval, dborderowner.ErrDenied
				}
				witness := evidence.Swap(nil)
				if c.readKindEvidence != nil {
					if witness == nil || witness.Source != proof || !time.Now().Before(witness.Approval.ValidUntil) {
						return empty, noApproval, dborderowner.ErrDenied
					}
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, witness.Approval.ValidUntil)
					defer cancel()
				}
				reply, err := c.read(ctx, order, query, &proof)
				if err != nil || reply.Current != nil || reply.Values == nil || reply.Approval == nil ||
					reply.Approval.AccountPKI != proof.AccountPKIWriters() || !time.Now().Before(reply.Approval.ValidUntil) ||
					reply.Approval.ValidUntil.After(reply.Values.MeasuredAt.Add(assignmentCNPGMaterialLifetime)) {
					reply.Values.erase()
					return empty, noApproval, dborderowner.ErrUnavailable
				}
				values := reply.Values
				if witness != nil && witness.Approval.ValidUntil.Before(reply.Approval.ValidUntil) {
					reply.Approval.ValidUntil = witness.Approval.ValidUntil
				}
				return dbordereffect.CNPGMaterialSecrets{Query: proof.SecretQuery(), Reader: reader, MeasuredAt: values.MeasuredAt,
						Username: values.Username, Password: values.Password, PublicCA: values.PublicCA, PublicTLSCertificate: values.PublicTLSCertificate},
					*reply.Approval, nil
			},
		}, nil
	}
	owner.OpenBao.Material = existing
	if c.confirmPublished != nil {
		owner.OpenBao.ConfirmPublishedBinding = scopedCNPGPublishedBinding(c.confirmPublished, ns, reader, until)
	}
	return nil
}

func scopedCNPGPublishedBinding(confirm dbordereffect.ConfirmCNPGPublishedBinding, ns dbordereffect.NamespaceTarget,
	reader dbordereffect.WriterIdentity, until time.Time,
) dbordereffect.ConfirmCNPGPublishedBinding {
	return func(ctx context.Context, query dbordereffect.CNPGPublishedBindingRequest) (dbordereffect.CNPGPublishedBindingProof, error) {
		var empty dbordereffect.CNPGPublishedBindingProof
		if ctx == nil || ctx.Err() != nil || !time.Now().Before(until) || query.Material.Namespace != ns || !query.Valid() {
			return empty, dborderowner.ErrDenied
		}
		ctx, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		started := time.Now()
		proof, err := confirm(ctx, query)
		if err != nil || ctx.Err() != nil || proof.Source.Reader != reader || proof.Source.ValidUntil.After(until) ||
			!proof.Confirms(query, started) {
			return empty, dborderowner.ErrUnavailable
		}
		return proof, nil
	}
}

func (c *assignmentCNPGMaterialClient) read(ctx context.Context, order dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery,
	source *dbordereffect.CNPGMaterialSourceProof,
) (cnpgMaterialResponse, error) {
	var none cnpgMaterialResponse
	challenge, err := uuid.NewRandom()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	request := cnpgMaterialRequest{Version: 1, Order: order, Query: query, Source: source, Challenge: challenge.String()}
	raw, err := json.Marshal(request)
	if err != nil {
		return none, dborderowner.ErrInvalid
	}
	raw, err = c.rpc.Post(ctx, raw)
	defer clear(raw)
	var reply cnpgMaterialResponse
	if err != nil || ctx.Err() != nil || json.Unmarshal(raw, &reply) != nil {
		reply.Values.erase()
		return none, dborderowner.ErrUnavailable
	}
	wire, err := json.Marshal(reply)
	defer clear(wire)
	if err != nil || !bytes.Equal(wire, raw) {
		reply.Values.erase()
		return none, dborderowner.ErrDenied
	}
	equalSource := source == nil && reply.Request.Source == nil ||
		source != nil && reply.Request.Source != nil && *source == *reply.Request.Source
	reply.Request.Source = request.Source
	proof, err := reply.proofBody()
	defer clear(proof)
	if !equalSource || reply.Request != request || err != nil || !ed25519.Verify(c.key, proof, reply.Signature) {
		reply.Values.erase()
		return none, dborderowner.ErrDenied
	}
	return reply, nil
}
