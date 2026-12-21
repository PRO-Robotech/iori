// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"sync"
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

// loginWithFence hands the transport one opportunity to obtain a verified
// lease. Closing the exchange disables retained callbacks and cancels a lease
// request still in flight when the transport returns.
func (i *openBaoDatabaseDataIssuer) loginWithFence(ctx context.Context, access OpenBaoDatabaseDataAccess, pin OpenBaoDatabaseDataFencePin,
) (OpenBaoDatabaseDataLoginResult, time.Time, error) {
	login := i.config.ControllerLogin
	if login == nil {
		login = i.localLogin
	}
	exchangeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var called, repeated, closed bool
	var validUntil time.Time
	result, err := login(exchangeCtx, access, pin, func(requestCtx context.Context, challenge [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error) {
		var none OpenBaoDatabaseDataSignedFenceLease
		mu.Lock()
		if closed {
			mu.Unlock()
			return none, ErrUnavailable
		}
		if called {
			repeated = true
			mu.Unlock()
			cancel()
			return none, ErrUnavailable
		}
		called = true
		mu.Unlock()

		if requestCtx == nil || requestCtx.Err() != nil || challenge == ([32]byte{}) || exchangeCtx.Err() != nil {
			return none, ErrUnavailable
		}
		deadline, _ := exchangeCtx.Deadline()
		if requested, ok := requestCtx.Deadline(); ok {
			deadline = earlierOpenBaoDatabaseDataDeadline(deadline, requested)
		}
		// Use the issuer context for values and lifetime. The transport can
		// only narrow the lease request's deadline or cancel it.
		leaseCtx, cancelLease := context.WithDeadline(exchangeCtx, deadline)
		defer cancelLease()
		stop := context.AfterFunc(requestCtx, cancelLease)
		defer stop()
		signed, err := i.readFenceLease(leaseCtx, OpenBaoDatabaseDataFenceRequest{Pin: pin, Challenge: challenge})
		mu.Lock()
		defer mu.Unlock()
		until := signed.Lease.ValidUntil
		if closed || repeated || err != nil || leaseCtx.Err() != nil || requestCtx.Err() != nil || !time.Now().Before(until.Add(-pin.Enrollment.TokenTTL)) {
			return none, ErrUnavailable
		}
		validUntil = until
		return signed, nil
	})
	cancel()
	mu.Lock()
	defer mu.Unlock()
	closed = true
	if err != nil || repeated || validUntil.IsZero() || ctx.Err() != nil {
		return OpenBaoDatabaseDataLoginResult{}, time.Time{}, ErrUnavailable
	}
	return result, validUntil, nil
}

func (i *openBaoDatabaseDataIssuer) readFenceLease(ctx context.Context, request OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
	var none OpenBaoDatabaseDataSignedFenceLease
	if request.Challenge == ([32]byte{}) || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	started := time.Now()
	signed, err := i.config.ReadLease(ctx, request)
	if err != nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	lease, err := verifyOpenBaoDatabaseDataFenceLease(i.config.LeasePublicKey, signed, time.Now())
	if err != nil || lease.Request != request || lease.IssuedAt.Before(started) {
		return none, ErrUnavailable
	}
	signed.Lease = lease
	return signed, nil
}

func verifyOpenBaoDatabaseDataFenceLease(public ed25519.PublicKey, signed OpenBaoDatabaseDataSignedFenceLease, now time.Time,
) (OpenBaoDatabaseDataFenceLease, error) {
	var none OpenBaoDatabaseDataFenceLease
	lease := signed.Lease
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	entry := &lease.Request.Pin.Enrollment
	entry.PolicyExpiresAt = entry.PolicyExpiresAt.UTC()
	if lease.Request.Challenge == ([sha256.Size]byte{}) || lease.IssuedAt.IsZero() || lease.IssuedAt.After(now) ||
		!now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) ||
		(!entry.PolicyExpiresAt.IsZero() && lease.ValidUntil.After(entry.PolicyExpiresAt)) || len(public) != ed25519.PublicKeySize {
		return none, ErrUnavailable
	}
	body, err := OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil || !ed25519.Verify(public, body, signed.Signature) {
		return none, ErrUnavailable
	}
	return lease, nil
}
