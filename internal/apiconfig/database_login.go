// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	databaseLoginRequestLimit = 16 << 10
	databaseLoginReplyLimit   = 24 << 10
	databaseLoginMount        = "iori-d5-kv"
	databaseLoginOrigin       = "https://openbao.prt-openbao.svc.cluster.local:8200"
)

// Only the authorized selector and active enrollment cross the boundary.
// The receiver pins the installation, endpoint and mount independently.
type databaseLoginIntent struct {
	Version  int
	Deadline time.Time
	Data     *databaseDataIntent     `json:",omitempty"`
	Metadata *databaseMetadataIntent `json:",omitempty"`
}

type databaseDataIntent struct {
	Access dborderowner.OpenBaoDatabaseDataAccess
	Pin    dborderowner.OpenBaoDatabaseDataFencePin
}

func (i databaseLoginIntent) valid(s workloadFactScope, component string, now time.Time) bool {
	if i.Version != 1 || !s.valid() || component == "" || !now.Before(i.Deadline) ||
		i.Deadline.After(now.Add(vaultkv.MaxOperationTime)) || (i.Data == nil) == (i.Metadata == nil) {
		return false
	}
	if i.Metadata != nil {
		return i.Metadata.valid(s, component)
	}
	p, access := i.Data.Pin, i.Data.Access
	scope := databaseMetadataWorkloadScope(access.Scope)
	return access.Scope.ComponentID == component && access.Scope.Valid() && access.Scope.ClusterID == s.Cluster &&
		databaseLoginScope(s, scope, access.Vault) && p.Scope == scope && p.Vault == access.Vault &&
		access.Path == p.Path && access.Enrollment == p.Enrollment.Enrollment && access.Enrollment.Valid() &&
		!i.Deadline.After(access.EvidenceExpiresAt)
}

func databaseLoginScope(s workloadFactScope, scope dborderowner.Scope, endpoint vaultkv.Endpoint) bool {
	a := scope.Address
	vault := vaultkv.Endpoint{Origin: databaseLoginOrigin, AuthMode: vaultkv.AuthProtectedOAuth, KVMount: databaseLoginMount,
		Namespace: databaseidentity.OpenBaoNamespace(s.Installation, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)}
	return scope.InstallationID == s.Installation && workloadfence.AllowsInstallationAddress(s.SystemAccount, a) && endpoint == vault
}

type databaseLoginChallenge struct {
	IntentSHA256 [sha256.Size]byte
	Challenge    [32]byte
}

type databaseLoginRequest struct {
	Access   dborderowner.OpenBaoDatabaseDataAccess
	Signed   dborderowner.OpenBaoDatabaseDataSignedFenceLease
	Deadline time.Time
}

// Both peers reconstruct the lease from the intent and the controller's
// challenge. There is no second selector or credential path on the wire.
type databaseLoginProof struct {
	Challenge            [32]byte
	IssuedAt, ValidUntil time.Time
	Signature            []byte
}

type databaseLoginPermit struct {
	digest          [sha256.Size]byte
	deadline, until time.Time
	ttl             time.Duration
}

func (i databaseLoginIntent) bind(challenge [32]byte, proof databaseLoginProof) (databaseLoginPermit, error) {
	var none databaseLoginPermit
	ttl := dborderowner.OpenBaoScopedBindingMetadataTokenTTL
	if i.Data != nil {
		ttl = i.Data.Pin.Enrollment.TokenTTL
	}
	now := time.Now()
	if challenge == ([32]byte{}) || proof.Challenge != challenge || ttl <= 0 || ttl > dborderowner.OpenBaoDatabaseDataMaxTokenTTL ||
		len(proof.Signature) != ed25519.SignatureSize || proof.IssuedAt.IsZero() || proof.IssuedAt.After(now) ||
		!now.Before(i.Deadline) || !now.Before(proof.ValidUntil.Add(-ttl)) {
		return none, dborderowner.ErrDenied
	}
	raw, err := json.Marshal(struct {
		Intent databaseLoginIntent
		Proof  databaseLoginProof
	}{i, proof})
	if err != nil || len(raw) > databaseLoginRequestLimit {
		return none, dborderowner.ErrInvalid
	}
	return databaseLoginPermit{digest: sha256.Sum256(raw), deadline: i.Deadline, until: proof.ValidUntil, ttl: ttl}, nil
}

// The token is valid for one KV read. Keep it out of general observations,
// logs, status, caches and reusable credential sources.
type databaseLoginReply struct {
	RequestSHA256 [sha256.Size]byte
	ExpiresAt     time.Time
	Value         []byte
}

func (databaseLoginReply) String() string     { return "[database login redacted]" }
func (r databaseLoginReply) GoString() string { return r.String() }

func (r *databaseLoginReply) decode(raw []byte, permit databaseLoginPermit, now time.Time) bool {
	return len(raw) > 0 && len(raw) <= databaseLoginReplyLimit && decodeDatabaseOwnerPacket(raw, r) &&
		r.RequestSHA256 != ([sha256.Size]byte{}) && r.RequestSHA256 == permit.digest && len(r.Value) > 0 && len(r.Value) <= 16<<10 &&
		now.Before(r.ExpiresAt) && !r.ExpiresAt.After(now.Add(permit.ttl)) && !r.ExpiresAt.After(permit.deadline) &&
		!r.ExpiresAt.After(permit.until.Add(-permit.ttl))
}

func (c *workloadObservationClient) loginDatabase(ctx context.Context, access dborderowner.OpenBaoDatabaseDataAccess,
	pin dborderowner.OpenBaoDatabaseDataFencePin, sign func(context.Context, [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error),
) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
	if sign == nil {
		return dborderowner.OpenBaoDatabaseDataLoginResult{}, dborderowner.ErrUnavailable
	}
	return c.exchangeDatabaseCredential(ctx, access.Scope.ComponentID, databaseLoginIntent{Data: &databaseDataIntent{Access: access, Pin: pin}},
		func(ctx context.Context, challenge [32]byte) (databaseLoginProof, error) {
			signed, err := sign(ctx, challenge)
			lease := signed.Lease
			if err != nil || lease.Request.Pin != pin || lease.Request.Challenge != challenge {
				return databaseLoginProof{}, dborderowner.ErrDenied
			}
			return databaseLoginProof{Challenge: challenge, IssuedAt: lease.IssuedAt.UTC(), ValidUntil: lease.ValidUntil.UTC(), Signature: signed.Signature}, nil
		})
}

func (c *workloadObservationClient) exchangeDatabaseCredential(ctx context.Context, component string, intent databaseLoginIntent,
	sign func(context.Context, [32]byte) (databaseLoginProof, error),
) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
	var none dborderowner.OpenBaoDatabaseDataLoginResult
	if c == nil || c.exchangeLogin == nil || ctx == nil || ctx.Err() != nil || sign == nil {
		return none, dborderowner.ErrUnavailable
	}
	deadline, ok := ctx.Deadline()
	intent.Version, intent.Deadline = 1, deadline.UTC()
	if !ok || !intent.valid(c.scope, component, time.Now()) {
		return none, dborderowner.ErrDenied
	}
	first, err := json.Marshal(intent)
	if err != nil || len(first) > databaseLoginRequestLimit {
		return none, dborderowner.ErrInvalid
	}
	var request databaseLoginPermit
	var reply databaseLoginReply
	defer func() { clear(reply.Value) }()
	err = c.exchangeLogin(ctx, first, func(line []byte) ([]byte, error) {
		defer clear(line)
		if request.deadline.IsZero() {
			var challenge databaseLoginChallenge
			if !decodeDatabaseOwnerPacket(line, &challenge) || challenge.IntentSHA256 != sha256.Sum256(first) ||
				challenge.Challenge == ([32]byte{}) || ctx.Err() != nil {
				return nil, dborderowner.ErrDenied
			}
			signed, err := sign(ctx, challenge.Challenge)
			if err != nil || ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			request, err = intent.bind(challenge.Challenge, signed)
			if err != nil {
				return nil, err
			}
			return json.Marshal(signed)
		}
		if reply.Value != nil || !reply.decode(line, request, time.Now()) {
			return nil, dborderowner.ErrUnavailable
		}
		return nil, nil
	})
	if err != nil || ctx.Err() != nil || len(reply.Value) == 0 || !time.Now().Before(reply.ExpiresAt) {
		return none, dborderowner.ErrUnavailable
	}
	return dborderowner.OpenBaoDatabaseDataLoginResult{Token: string(reply.Value), ExpiresAt: reply.ExpiresAt}, nil
}

type databaseLoginController struct {
	scope     workloadFactScope
	component string
	login     func(context.Context, databaseLoginRequest) (dborderowner.OpenBaoDatabaseDataLoginResult, error)
	metadata  databaseMetadataIssue
}

// Native metadata and data readers each select their own challenge. One
// stream can carry exactly one signed response and one scoped credential.
func (c *databaseLoginController) issue(ctx context.Context, i databaseLoginIntent, confirm controlpull.Confirm) ([]byte, error) {
	if confirm == nil || !i.valid(c.scope, c.component, time.Now()) || ctx.Err() != nil {
		return nil, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, i.Deadline)
	defer cancel()
	var permit databaseLoginPermit
	request := func(call context.Context, challenge [32]byte) (databaseLoginProof, error) {
		if !permit.deadline.IsZero() || challenge == ([32]byte{}) || call.Err() != nil || ctx.Err() != nil {
			return databaseLoginProof{}, dborderowner.ErrDenied
		}
		value, issued, expires, err := confirm(call, c.scope.Installation, challenge)
		if err != nil || call.Err() != nil || ctx.Err() != nil {
			return databaseLoginProof{}, dborderowner.ErrUnavailable
		}
		proof := databaseLoginProof{Challenge: challenge, IssuedAt: issued.UTC(), ValidUntil: expires.UTC(), Signature: []byte(value)}
		permit, err = i.bind(challenge, proof)
		return proof, err
	}
	var credential dborderowner.OpenBaoDatabaseDataLoginResult
	var err error
	switch {
	case i.Metadata != nil && c.metadata != nil:
		credential, err = c.issueMetadata(ctx, *i.Metadata, request)
	case i.Data != nil && c.login != nil:
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		proof, errProof := request(ctx, challenge)
		if errProof != nil {
			return nil, errProof
		}
		signed := dborderowner.OpenBaoDatabaseDataSignedFenceLease{Signature: proof.Signature,
			Lease: dborderowner.OpenBaoDatabaseDataFenceLease{IssuedAt: proof.IssuedAt, ValidUntil: proof.ValidUntil,
				Request: dborderowner.OpenBaoDatabaseDataFenceRequest{Challenge: challenge, Pin: i.Data.Pin}}}
		credential, err = c.login(ctx, databaseLoginRequest{Access: i.Data.Access, Signed: signed, Deadline: i.Deadline})
	default:
		return nil, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || permit.deadline.IsZero() || credential.Token == "" || !time.Now().Before(credential.ExpiresAt) {
		return nil, dborderowner.ErrUnavailable
	}
	out := databaseLoginReply{RequestSHA256: permit.digest, ExpiresAt: credential.ExpiresAt.UTC(), Value: []byte(credential.Token)}
	defer clear(out.Value)
	return json.Marshal(out)
}
