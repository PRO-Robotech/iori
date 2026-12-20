// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

type queuedInstallationHTTPS struct {
	work     installationHTTPSWork
	queuedAt time.Time
}

type activeInstallationHTTPS struct {
	environment string
	cancel      context.CancelFunc
}

type installationHTTPSCompletion struct {
	hint targetCandidate
	err  error
}

func (s *installationScheduler) queueHTTPS(now time.Time, target *queuedInstallationTarget, result installationHTTPSResult) {
	if result.published {
		target.httpsPublished = true
	}
	previous := target.pendingHTTPS
	target.pendingHTTPS = nil
	if !target.httpsPublished || result.pending == nil || target.hint.summary.GetMode() != activeMode {
		return
	}
	queuedAt := now
	if previous != nil {
		// Replace the proof for this revision without making a waiting
		// application lose its turn when the next report is accepted.
		queuedAt = previous.queuedAt
	}
	target.pendingHTTPS = &queuedInstallationHTTPS{work: *result.pending, queuedAt: queuedAt}
}

// A published route can refresh separately from its workload report. The
// HTTPS worker still occupies one installation slot and the same Application
// lock. Limit this longer follow-up to one at a time across the installation.
func (s *installationScheduler) nextHTTPS(now time.Time) *queuedInstallationTarget {
	if s.activeHTTPS != nil || len(s.apps) >= installationWorkers {
		return nil
	}
	var selected *queuedInstallationTarget
	for _, target := range s.targets {
		pending := target.pendingHTTPS
		if pending == nil {
			continue
		}
		if !now.Before(pending.work.workload.ReadyAt.Add(statusevidence.Freshness)) {
			target.pendingHTTPS = nil
			continue
		}
		address := target.hint.address()
		app := installationApplicationOf(address)
		if !target.listed || target.running || s.apps[app] || app == s.rediscovering {
			continue
		}
		if selected == nil || pending.queuedAt.Before(selected.pendingHTTPS.queuedAt) ||
			(pending.queuedAt.Equal(selected.pendingHTTPS.queuedAt) && target.sequence < selected.sequence) {
			selected = target
		}
	}
	return selected
}

func (s *installationScheduler) startHTTPS(ctx context.Context, target *queuedInstallationTarget) (targetCandidate, installationHTTPSWork, context.Context) {
	hint, work := target.hint, target.pendingHTTPS.work
	address := hint.address()
	attempt, cancel := context.WithCancel(ctx)
	target.running, target.pendingHTTPS = true, nil
	s.apps[installationApplicationOf(address)] = true
	s.activeHTTPS = &activeInstallationHTTPS{environment: address.EnvironmentID, cancel: cancel}
	return hint, work, attempt
}

func (s *installationScheduler) cancelHTTPS(id string) {
	if running := s.activeHTTPS; running != nil && running.environment == id {
		running.cancel()
	}
}

func (s *installationScheduler) finishHTTPS(hint targetCandidate) bool {
	address := hint.address()
	s.cancelHTTPS(address.EnvironmentID)
	s.activeHTTPS = nil
	delete(s.apps, installationApplicationOf(address))
	target := s.targets[address.EnvironmentID]
	target.running = false
	if !target.listed {
		delete(s.targets, address.EnvironmentID)
		return false
	}
	return target.hint.version() == hint.version() && target.hint.summary.GetMode() == hint.summary.GetMode()
}

func (c *Controller) runNativeHTTPS(ctx context.Context, hint targetCandidate, work installationHTTPSWork) (err error) {
	ctx, cancel := context.WithDeadline(ctx, work.workload.ReadyAt.Add(statusevidence.Freshness))
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	started := time.Now()
	defer func() {
		slog.InfoContext(ctx, "installation managed HTTPS timing", "environment", hint.address().EnvironmentID,
			"listed_generation", hint.version().Generation, "listed_revision", hint.version().Revision,
			"ready_age_at_dispatch_ms", started.Sub(work.workload.ReadyAt).Milliseconds(),
			"managed_https_ms", time.Since(started).Milliseconds(), "failed", err != nil)
	}()
	if hint.summary.GetMode() != activeMode || hint.address() != work.workload.Scope.Address ||
		hint.version().Generation != work.active.pair.Generation || hint.version().Revision != work.active.pair.Revision {
		return errTargetChanged
	}
	enrollment, ready, err := c.enrollCandidate(ctx, hint)
	if err != nil {
		return err
	}
	if enrollment.releaseInstallationOwner != nil {
		defer enrollment.releaseInstallationOwner()
	}
	if !ready {
		return errInstallationEnrollment
	}
	// The synchronous path holds this slot lock from reconcile through
	// publication. A separately scheduled observation must acquire it too.
	release, err := c.journal.initialSlots.acquire(ctx, enrollment.Address.EnvironmentID)
	if err != nil {
		return err
	}
	defer release()
	profile, err := c.installationStatusProfile(enrollment, work.active.pair)
	if err != nil {
		return err
	}
	traffic := work.workload.Traffic
	if profile.ClusterID != traffic.ClusterID || profile.NamespaceUID != traffic.NamespaceUID || profile.DeploymentUID != traffic.DeploymentUID {
		return errOrdinaryStatusEvidence
	}
	return c.runManagedHTTPS(ctx, enrollment, work)
}
