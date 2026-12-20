// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

type importQueue interface {
	ClaimImageImports(context.Context, string, string) ([]store.ImageImportClaim, error)
	FinishImageImport(context.Context, store.ImageImportClaim, string, bool) error
}

type importRevalidator interface {
	CheckQueuedImageImport(context.Context, string, string, string, time.Time) (bool, error)
}

// Controller observes the durable import queue for one installation and passes
// individual reconciliation attempts to the existing private publisher.
type Controller struct {
	registry, installation string
	queue                  importQueue
	catalog                catalog
	auth                   importRevalidator
	owner                  Dispatcher
}

func NewController(registry, installation string, queue importQueue, catalog catalog, auth importRevalidator, owner Dispatcher) (*Controller, error) {
	if !ValidRegistry(registry) || installation == "" || queue == nil || catalog == nil || auth == nil || owner == nil {
		return nil, errors.New("invalid image import controller profile")
	}
	return &Controller{registry: registry, installation: installation, queue: queue, catalog: catalog, auth: auth, owner: owner}, nil
}

func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	reported := false
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		claims, err := c.queue.ClaimImageImports(attempt, c.installation, rand.Text())
		cancel()
		if err != nil && ctx.Err() == nil {
			if !reported {
				slog.Warn("application image import queue unavailable")
			}
			reported = true
		} else {
			reported = false
			var batch sync.WaitGroup
			for _, claim := range claims {
				batch.Go(func() { c.reconcile(ctx, claim) })
			}
			batch.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) reconcile(ctx context.Context, claim store.ImageImportClaim) {
	if claim.Intent.Installation != c.installation {
		return
	}
	address := claim.Intent.Address
	order := Order{AccountID: address.AccountID, ApplicationID: address.ApplicationID, Source: claim.Intent.Source, Subject: claim.Permit.Subject}
	image, valid := order.Image(c.registry)
	if !valid {
		c.finish(ctx, claim, "failed", false)
		return
	}

	request := ReconcileRequest{Order: order, Installation: c.installation, PermitUntil: c.currentPermit(ctx, claim)}
	attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
	if !request.PermitUntil.IsZero() {
		fresh, finish := context.WithDeadline(attempt, request.PermitUntil)
		defer finish()
		attempt = fresh
	}
	payload, _ := json.Marshal(request)
	raw, err := c.owner.Post(attempt, payload)
	cancel()
	var result Result
	if err != nil || !Decode(raw, &result) || !result.valid(image) {
		c.finish(ctx, claim, claim.State, false)
		return
	}
	switch result.State {
	case "pending":
		c.finish(ctx, claim, "running", false)
	case "missing":
		c.finish(ctx, claim, "pending", true)
	default:
		c.finish(ctx, claim, result.State, false)
	}
}

func (c *Controller) currentPermit(ctx context.Context, claim store.ImageImportClaim) time.Time {
	permit := claim.Permit
	request := ReconcileRequest{PermitUntil: permit.Expires}
	if claim.State != "pending" || permit.TokenID == "" || !request.AllowsWrite(time.Now()) {
		return time.Time{}
	}
	ctx, cancel := context.WithDeadline(ctx, permit.Expires)
	defer cancel()
	address := claim.Intent.Address
	row, err := c.catalog.GetRegistration(ctx, store.ConfirmApplicationRPC, address.ApplicationID)
	if err != nil || row.Address != address || !row.Confirmed || !row.ParentConfirmed || !row.NativeSourceVersion.Equal(permit.RegistrationVersion) {
		return time.Time{}
	}
	granted, err := c.auth.CheckQueuedImageImport(ctx, permit.Subject, permit.TokenID, address.ApplicationID, permit.Expires)
	if err != nil || !granted || ctx.Err() != nil {
		return time.Time{}
	}
	return permit.Expires.UTC()
}

func (c *Controller) finish(ctx context.Context, claim store.ImageImportClaim, state string, park bool) {
	attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// A failed confirmation leaves the same durable claim to be recovered.
	_ = c.queue.FinishImageImport(attempt, claim, state, park)
}
