// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoDatabaseDataFencePin binds configuration stability to the exact
// data-reader profile, publication route, provider incarnation and server key.
type OpenBaoDatabaseDataFencePin struct {
	Scope            Scope
	Vault            vaultkv.Endpoint
	Path, Role       string
	ServerSPKISHA256 [sha256.Size]byte
	Enrollment       OpenBaoDatabaseDataIssuerEnrollment
}

type OpenBaoDatabaseDataFenceRequest struct {
	Challenge [sha256.Size]byte
	Pin       OpenBaoDatabaseDataFencePin
}

type OpenBaoDatabaseDataFenceLease struct {
	Request              OpenBaoDatabaseDataFenceRequest
	IssuedAt, ValidUntil time.Time
}

type OpenBaoDatabaseDataSignedFenceLease struct {
	Lease     OpenBaoDatabaseDataFenceLease
	Signature []byte
}

// OpenBaoDatabaseDataFenceProofBody is the installation authority's signing
// message. The authority must verify the current registry and hold namespace,
// KV and auth mounts, cert role, ACL, identity and alias stable through the
// lease. It must drain outstanding leases before changing any of them.
func OpenBaoDatabaseDataFenceProofBody(lease OpenBaoDatabaseDataFenceLease) ([]byte, error) {
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	pin := &lease.Request.Pin.Enrollment
	pin.PolicyExpiresAt = pin.PolicyExpiresAt.UTC()
	raw, err := json.Marshal(lease)
	if err != nil || len(raw) > maxOpenBaoMetadataBody {
		return nil, ErrInvalid
	}
	return append([]byte("iori/database/openbao/data-enrollment-fence/v1\x00"), raw...), nil
}

func (i *openBaoDatabaseDataIssuer) lease(ctx context.Context, pin OpenBaoDatabaseDataFencePin) (time.Time, error) {
	request := OpenBaoDatabaseDataFenceRequest{Pin: pin}
	if _, err := rand.Read(request.Challenge[:]); err != nil || ctx.Err() != nil {
		return time.Time{}, ErrUnavailable
	}
	started := time.Now()
	signed, err := i.config.ReadLease(ctx, request)
	now := time.Now()
	lease := signed.Lease
	lease.Request.Pin.Enrollment.PolicyExpiresAt = lease.Request.Pin.Enrollment.PolicyExpiresAt.UTC()
	if err != nil || ctx.Err() != nil || lease.Request != request || lease.IssuedAt.Before(started) || lease.IssuedAt.After(now) ||
		!now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) ||
		(!pin.Enrollment.PolicyExpiresAt.IsZero() && lease.ValidUntil.After(pin.Enrollment.PolicyExpiresAt)) {
		return time.Time{}, ErrUnavailable
	}
	body, err := OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil || !ed25519.Verify(i.config.LeasePublicKey, body, signed.Signature) {
		return time.Time{}, ErrUnavailable
	}
	return lease.ValidUntil.UTC(), nil
}
