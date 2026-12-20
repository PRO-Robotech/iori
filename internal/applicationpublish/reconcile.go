// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

type importQueue interface {
	ClaimImageImports(context.Context, string, string) ([]store.ImageImportClaim, error)
	ReadImageImportClaim(context.Context, string, store.Address, string, string) (store.ImageImportClaim, error)
	FinishImageImport(context.Context, store.ImageImportClaim, store.ImageImportProgress) error
}

type importRevalidator interface {
	CheckQueuedImageImport(context.Context, string, string, string, time.Time) (bool, error)
}

// Authority serves the installed publisher's independent reconciliation.
// Its only mutation surface is the WAL-confirmed SQL journal.
type Authority struct {
	registry, installation string
	queue                  importQueue
	catalog                catalog
	auth                   importRevalidator
}

func NewAuthority(registry, installation string, queue importQueue, catalog catalog, auth importRevalidator) (*Authority, error) {
	if !ValidRegistry(registry) || installation != KindInstallationID || queue == nil || catalog == nil || auth == nil {
		return nil, errors.New("invalid image import authority profile")
	}
	return &Authority{registry: registry, installation: installation, queue: queue, catalog: catalog, auth: auth}, nil
}

func (a *Authority) claim(ctx context.Context) (claimBatch, error) {
	rows, err := a.queue.ClaimImageImports(ctx, a.installation, rand.Text())
	if err != nil {
		return claimBatch{}, err
	}
	batch := claimBatch{Claims: make([]Claim, 0, len(rows))}
	for _, row := range rows {
		item := wireClaim(row)
		if item.valid(a.registry, a.installation, time.Now()) {
			batch.Claims = append(batch.Claims, item)
		}
	}
	return batch, nil
}

func wireClaim(row store.ImageImportClaim) Claim {
	intent := row.Intent
	return Claim{
		Order: Order{AccountID: intent.Address.AccountID, ApplicationID: intent.Address.ApplicationID,
			Source: intent.Source, Subject: row.RequestedBy},
		Installation: intent.Installation, ProjectID: intent.Address.ProjectID, ID: row.ID,
		Until: row.Until.UTC(), State: row.State, PermitID: row.Permit.ID, AccountUID: row.AccountUID, JobUID: row.JobUID,
	}
}

func (a *Authority) current(ctx context.Context, item Claim) (store.ImageImportClaim, error) {
	_, digest, _ := item.ImageAndDigest(a.registry)
	address := store.Address{AccountID: item.AccountID, ProjectID: item.ProjectID, ApplicationID: item.ApplicationID}
	row, err := a.queue.ReadImageImportClaim(ctx, a.installation, address, digest, item.ID)
	if err != nil {
		return store.ImageImportClaim{}, err
	}
	current := wireClaim(row)
	// The same exact import may get a new interactive authorization while it
	// is claimed. An earlier cleanup can never consume that newer permit.
	current.PermitID = item.PermitID
	if current != item || !current.valid(a.registry, a.installation, time.Now()) {
		return store.ImageImportClaim{}, store.ErrImageImportClaimLost
	}
	return row, nil
}

func (a *Authority) permit(ctx context.Context, item Claim, operation string) (permitReply, error) {
	row, err := a.current(ctx, item)
	if err != nil {
		return permitReply{}, err
	}
	switch operation {
	case operationCreate:
		allowed, until, err := a.checkCreation(ctx, row)
		if err != nil || !allowed {
			return permitReply{}, err
		}
		current, err := a.current(ctx, item)
		if err != nil {
			return permitReply{}, err
		}
		if !sameAdmission(row.Permit, current.Permit) {
			return permitReply{}, store.ErrImageImportClaimLost
		}
		return newPermit(until, current.Until)
	case operationCleanup:
		if item.State == "published" || item.State == "failed" {
			return newPermit(time.Now().Add(PermitLifetime), row.Until)
		}
		allowed, _, err := a.checkCreation(ctx, row)
		if err != nil || allowed || item.State != "pending" {
			return permitReply{}, err
		}
		current, err := a.current(ctx, item)
		if err != nil {
			return permitReply{}, err
		}
		if !sameAdmission(row.Permit, current.Permit) {
			return permitReply{}, store.ErrImageImportClaimLost
		}
		return newPermit(time.Now().Add(PermitLifetime), current.Until)
	default:
		return permitReply{}, errors.New("invalid image import operation")
	}
}

func (a *Authority) checkCreation(ctx context.Context, row store.ImageImportClaim) (bool, time.Time, error) {
	admission := row.Permit
	started := time.Now()
	if row.State != "pending" || admission.TokenID == "" || !started.Before(admission.Expires) {
		return false, time.Time{}, nil
	}
	until := earliest(started.Add(PermitLifetime), earliest(admission.Expires, row.Until))
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	address := row.Intent.Address
	current, err := a.catalog.GetRegistration(ctx, store.ConfirmApplicationRPC, address.ApplicationID)
	if errors.Is(err, store.ErrNotFound) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	if current.Address != address || !current.Confirmed || !current.ParentConfirmed || !current.NativeSourceVersion.Equal(admission.RegistrationVersion) {
		return false, time.Time{}, nil
	}
	allowed, err := a.auth.CheckQueuedImageImport(ctx, admission.Subject, admission.TokenID, address.ApplicationID, admission.Expires)
	if errors.Is(err, access.ErrUnauthenticated) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	return allowed, until, ctx.Err()
}

func sameAdmission(previous, current store.ImageImportPermit) bool {
	return previous.Subject == current.Subject && previous.TokenID == current.TokenID &&
		previous.RegistrationVersion.Equal(current.RegistrationVersion) && !current.Expires.Before(previous.Expires)
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func newPermit(until, claimUntil time.Time) (permitReply, error) {
	until = earliest(until, claimUntil).UTC()
	if !time.Now().Before(until) {
		return permitReply{}, store.ErrImageImportClaimLost
	}
	return permitReply{Until: until}, nil
}

func (a *Authority) finish(ctx context.Context, item Claim, progress Progress) error {
	row, err := a.current(ctx, item)
	if err != nil {
		return err
	}
	// The SQL update preserves a new grant which arrived after this attempt
	// began, even when the failed attempt already deleted its unused account.
	row.Permit.ID = item.PermitID
	return a.queue.FinishImageImport(ctx, row, store.ImageImportProgress(progress))
}
