// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	MaxAssignmentAttempt     = 45 * time.Second
	assignmentPollInterval   = 2 * time.Second
	assignmentUnavailableGap = 5 * time.Second
)

type AssignmentEffects interface {
	Ensure(context.Context, *kubeobserve.ManagedHTTPSRoute, func(context.Context) error) (string, error)
	RetireAssigned(context.Context, *kubeobserve.ManagedHTTPSRoute, string, func(context.Context) error) error
}

type ReconcilerConfig struct {
	InstallationID string
	ClusterID      string
	Timeout        time.Duration
	API            AssignmentAPI
	Effects        AssignmentEffects
	ResolveProfile func(context.Context) (kubeobserve.ManagedHTTPSProfile, error)
	ConfirmProfile func(context.Context, *kubeobserve.ManagedHTTPSRoute, bool) error
	VerifyWorkload func(context.Context, *kubeobserve.ManagedHTTPSRoute) error
}

// Reconciler obtains desired state from the central Iori service. The
// installation's effect owner retains the durable local resource identities.
type Reconciler struct{ config ReconcilerConfig }

func NewReconciler(config ReconcilerConfig) (*Reconciler, error) {
	if !jwsv1.ValidID(config.InstallationID) || !jwsv1.ValidID(config.ClusterID) ||
		config.Timeout <= 0 || config.Timeout > MaxAssignmentAttempt || config.API == nil || config.Effects == nil ||
		config.ResolveProfile == nil || config.ConfirmProfile == nil || config.VerifyWorkload == nil {
		return nil, ErrInvalidAssignment
	}
	return &Reconciler{config: config}, nil
}

func (r *Reconciler) Run(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalidAssignment
	}
	for ctx.Err() == nil {
		delay := assignmentPollInterval
		if err := r.pull(ctx); err != nil {
			delay = assignmentUnavailableGap
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (r *Reconciler) pull(ctx context.Context) error {
	read, cancel := context.WithTimeout(ctx, r.config.Timeout)
	intents, err := r.config.API.Pull(read)
	readErr := read.Err()
	cancel()
	if err != nil {
		return err
	}
	if readErr != nil {
		return readErr
	}
	if err := ValidateAssignmentBatch(r.config.InstallationID, r.config.ClusterID, intents); err != nil {
		return err
	}
	var batch sync.WaitGroup
	for _, intent := range intents {
		batch.Go(func() {
			if err := r.apply(ctx, intent); err != nil && ctx.Err() == nil {
				slog.Warn("managed HTTPS issuer assignment deferred", "action", intent.Action)
			}
		})
	}
	batch.Wait()
	return ctx.Err()
}

func (r *Reconciler) apply(ctx context.Context, intent AssignmentIntent) error {
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	permit, err := r.recheck(ctx, intent.Ref)
	if err != nil {
		return err
	}
	attempt, finish := context.WithDeadline(ctx, permit.ValidUntil)
	defer finish()
	deadline, _ := attempt.Deadline()
	profile, err := r.config.ResolveProfile(attempt)
	if err != nil {
		return err
	}
	if profile.InstallationID != intent.InstallationID || profile.ClusterID != intent.ClusterID {
		return ErrInvalidAssignment
	}
	route, err := kubeobserve.PlanManagedHTTPSRoute(profile, intent.Target)
	if err != nil {
		return err
	}
	ensure := intent.Action == AssignmentEnsure
	check := func(ctx context.Context) error {
		if ensure {
			if err := r.config.VerifyWorkload(ctx, route); err != nil {
				return err
			}
		}
		if err := r.config.ConfirmProfile(ctx, route, ensure); err != nil {
			return err
		}
		current, err := r.recheck(ctx, intent.Ref)
		if err != nil {
			return err
		}
		// Every write uses the original bounded attempt. Rechecking can
		// revoke it earlier and never extends its write deadline.
		if current.ValidUntil.Before(deadline) {
			return ErrInvalidAssignment
		}
		return attempt.Err()
	}
	result := AssignmentResult{Ref: intent.Ref, Action: intent.Action}
	if ensure {
		result.IssuerUID, err = r.config.Effects.Ensure(attempt, route, check)
	} else {
		result.IssuerUID = intent.Retirement.OldIssuerUID
		err = r.config.Effects.RetireAssigned(attempt, route, result.IssuerUID, check)
	}
	if err != nil {
		return err
	}
	if err := result.ValidateFor(intent); err != nil {
		return err
	}
	if err := check(attempt); err != nil {
		return err
	}
	return r.config.API.Report(attempt, result)
}

func (r *Reconciler) recheck(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
	if err := ctx.Err(); err != nil {
		return AssignmentPermit{}, err
	}
	permit, err := r.config.API.Recheck(ctx, ref)
	if err != nil {
		return AssignmentPermit{}, err
	}
	if err := permit.Validate(ref, time.Now()); err != nil {
		return AssignmentPermit{}, err
	}
	return permit, ctx.Err()
}
