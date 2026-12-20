// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"maps"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	pendingBindingKey  = "pending-binding"
	pendingResourceKey = "pending-resource-id"
	pendingClientIDKey = "pending-client-id"
)

var ErrPortalOAuthReceiptPending = errors.New("the OAuth client receipt is pending")

// ReadSealedOAuthPortalClient verifies a public receipt without access to any
// private OAuth credential. Incomplete records never supply a client ID.
func ReadSealedOAuthPortalClient(ctx context.Context, cfg OpenBaoPortalEnrollmentConfig) (string, error) {
	if ctx == nil {
		return "", PortalEnrollmentConfiguration
	}
	p, err := openBaoPortalReceipt(cfg)
	if err != nil {
		return "", err
	}
	defer p.http.CloseIdleConnections()
	marker, metadata, err := p.read(ctx)
	if err != nil {
		return "", PortalEnrollmentReceiptRead
	}
	data, ok := p.publicReceiptData(marker, metadata)
	if !marker.Immutable && (len(marker.Data) == 0 || marker.pending(marker.Data[receiptAttemptKey]) || ok) {
		return "", ErrPortalOAuthReceiptPending
	}
	if !marker.Immutable || !ok {
		return "", PortalEnrollmentReceiptVerify
	}
	return data[portalClientIDKey], nil
}

// The issuer's native Create readback supplies the IDs before the private
// value is written. Staged keys do not feed the runtime ID projections.
func (p openBaoPortalEnrollment) persistPublished(ctx context.Context, marker portalPublicReceipt, metadata portalEnrollmentMetadata,
	credentials platformsecrets.OAuthEnrollmentCredentials,
) (string, error) {
	marker.Data = map[string]string{
		receiptAttemptKey: credentials.Claim.Attempt,
		pendingBindingKey: credentials.Claim.Binding, pendingResourceKey: credentials.Client.ID, pendingClientIDKey: credentials.Client.ClientID,
	}
	p.write(ctx, marker)
	staged, current, err := p.read(ctx)
	if err != nil || staged.Immutable || current.UID != metadata.UID || current.ResourceVersion == metadata.ResourceVersion ||
		!maps.Equal(staged.Data, marker.Data) {
		return "", PortalEnrollmentReceiptPublish
	}

	// A lost response can be recovered through live metadata. A missing
	// version is the only state eligible for another CAS-0 with the same
	// credential bytes while this process still owns them.
	_ = p.publisher.CreateCredentials(ctx, credentials)
	if err := p.publisher.ConfirmCredentials(ctx); errors.Is(err, platformsecrets.ErrNotFound) && ctx.Err() == nil {
		_ = p.publisher.CreateCredentials(ctx, credentials)
	}
	return p.resumePublished(ctx, staged, current)
}

func (p openBaoPortalEnrollment) resumePublished(ctx context.Context, marker portalPublicReceipt, metadata portalEnrollmentMetadata) (string, error) {
	data, ok := p.publicReceiptData(marker, metadata)
	if !ok {
		if marker.pending(marker.Data[receiptAttemptKey]) {
			return "", PortalEnrollmentRecoveryCredentials
		}
		return "", PortalEnrollmentReceiptVerify
	}
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: data[receiptAttemptKey], Binding: data[receiptBindingKey]}
	stored, err := p.publisher.ReadClaim(ctx)
	if err != nil || stored != claim {
		return "", PortalEnrollmentRecoveryClaim
	}
	if err := p.publisher.ConfirmCredentials(ctx); err != nil {
		return "", PortalEnrollmentRecoveryCredentials
	}
	if marker.Immutable {
		current, observed, err := p.read(ctx)
		if err != nil || observed.UID != metadata.UID || observed.ResourceVersion != metadata.ResourceVersion ||
			!current.Immutable || !maps.Equal(current.Data, data) {
			return "", PortalEnrollmentReceiptVerify
		}
		return data[portalClientIDKey], nil
	}
	marker.Immutable, marker.Data = true, data
	p.write(ctx, marker)
	written, current, err := p.read(ctx)
	if err != nil || current.UID != metadata.UID || current.ResourceVersion == metadata.ResourceVersion ||
		!written.Immutable || !maps.Equal(written.Data, data) {
		return "", PortalEnrollmentReceiptPublish
	}
	return data[portalClientIDKey], nil
}

func (p openBaoPortalEnrollment) publicReceiptData(marker portalPublicReceipt, metadata portalEnrollmentMetadata) (map[string]string, bool) {
	if len(marker.Data) != 4 {
		return nil, false
	}
	binding, resource, client := receiptBindingKey, receiptResourceKey, portalClientIDKey
	if !marker.Immutable {
		binding, resource, client = pendingBindingKey, pendingResourceKey, pendingClientIDKey
	}
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: marker.Data[receiptAttemptKey], Binding: marker.Data[binding]}
	if !claim.Valid() || claim.Binding != p.binding(metadata.UID) ||
		!kanameauthority.ValidInteractiveClientID(marker.Data[resource]) || !kanameauthority.ValidInteractiveOAuthClientID(marker.Data[client]) {
		return nil, false
	}
	return map[string]string{
		receiptAttemptKey: claim.Attempt, receiptBindingKey: claim.Binding,
		receiptResourceKey: marker.Data[resource], portalClientIDKey: marker.Data[client],
	}, true
}
