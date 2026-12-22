// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// ImageImportTokenID returns the non-secret revocation key for a verified
// interactive credential. The credential itself stays in the original request.
func (k *Kaname) ImageImportTokenID(ctx context.Context, actor Actor) (string, error) {
	verification, err := k.verificationFor(actor, nil)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil || verification.request.Err() != nil {
		return "", ErrUnavailable
	}
	if actor.Level < 2 || actor.Level > 3 || !canonicalID.MatchString(verification.tokenID) {
		return "", ErrUnauthenticated
	}
	return verification.tokenID, nil
}

// CheckQueuedImageImport checks the existing Kaname grant and token-family
// revocation for one previously admitted, unexpired publication permit.
func (k *Kaname) CheckQueuedImageImport(ctx context.Context, subject, tokenID, applicationID string, expires time.Time) (bool, error) {
	user, ok := strings.CutPrefix(subject, "user:")
	if !ok || !ids.IsValid(user, "usr") || !jwsv1.ValidApplicationID(applicationID) || !canonicalID.MatchString(tokenID) ||
		!time.Now().Before(expires) {
		return false, ErrUnauthenticated
	}
	if k.rotation != nil {
		current, err := k.rotation.load()
		if err != nil {
			return false, ErrUnavailable
		}
		return current.client.CheckQueuedImageImport(ctx, subject, tokenID, applicationID, expires)
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	if err := k.checkSessionRevocation(ctx, tokenID); err != nil {
		return false, err
	}
	allowed, err := k.checkIAM(ctx, subject, "iori_application:"+applicationID, "v_publishimagerepository")
	if err != nil || !allowed {
		return false, err
	}
	if err := k.checkSessionRevocation(ctx, tokenID); err != nil {
		return false, err
	}
	return time.Now().Before(expires), nil
}
