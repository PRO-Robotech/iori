//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/backoff"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type cnpgIngressClient struct {
	namespaceUID string
	post         func(context.Context, []byte) ([]byte, error)
}

func (c cnpgIngressClient) call(ctx context.Context, action string, request, response any) error {
	correlation, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	body, err := json.Marshal(request)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	msg := cnpgIngressMessage{RequestID: correlation.String(), NamespaceUID: c.namespaceUID, Action: action, Body: body}
	payload, err := json.Marshal(msg)
	if err != nil || len(payload) > cnpgNetworkObjectLimit {
		return dborderowner.ErrInvalid
	}
	raw, err := c.post(ctx, payload)
	var answer cnpgIngressMessage
	if err != nil || ctx.Err() != nil || len(raw) > cnpgNetworkPageLimit || !decodeDatabaseOwnerPacket(raw, &answer) ||
		answer.RequestID != msg.RequestID || answer.NamespaceUID != msg.NamespaceUID || answer.Action != action {
		return dborderowner.ErrUnavailable
	}
	if answer.Outcome == "denied" && string(answer.Body) == "null" {
		return dborderowner.ErrDenied
	}
	if answer.Outcome != "ok" || !decodeDatabaseOwnerPacket(answer.Body, response) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (c cnpgIngressClient) page(ctx context.Context, after store.Address) ([]cnpgNetworkCandidate, error) {
	var addresses []store.Address
	if err := c.call(ctx, cnpgIngressPage, after, &addresses); err != nil || addresses == nil || len(addresses) > 32 {
		return nil, dborderowner.ErrUnavailable
	}
	result := make([]cnpgNetworkCandidate, 0, len(addresses))
	key := func(a store.Address) []string {
		return []string{a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID}
	}
	for _, address := range addresses {
		if !validIngressAddress(address) || slices.Compare(key(address), key(after)) <= 0 {
			return nil, dborderowner.ErrUnavailable
		}
		result = append(result, cnpgNetworkCandidate{address: address})
		after = address
	}
	return result, nil
}

func (c cnpgIngressClient) desired(ctx context.Context, candidate cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
	var intents []cnpgNetworkIntent
	if err := c.call(ctx, cnpgIngressDesired, candidate.address, &intents); err != nil {
		return nil, err
	}
	return intents, nil
}

func (c cnpgIngressClient) verify(ctx context.Context, intent cnpgNetworkIntent) (time.Time, error) {
	var until time.Time
	if err := c.call(ctx, cnpgIngressVerify, intent, &until); err != nil {
		return time.Time{}, err
	}
	if !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

func (c cnpgIngressClient) read(ctx context.Context, after string, limit int) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
	var rows []dbordereffect.CNPGMigrationNetworkRow
	if err := c.call(ctx, cnpgMigrationPage, cnpgMigrationCursor{After: after, Limit: limit}, &rows); err != nil || rows == nil || len(rows) > limit {
		return nil, dborderowner.ErrUnavailable
	}
	return rows, nil
}

func (c cnpgIngressClient) check(ctx context.Context, intent cnpgMigrationNetworkIntent) error {
	err := c.call(ctx, cnpgMigrationVerify, intent, &struct{}{})
	if errors.Is(err, dborderowner.ErrDenied) {
		return workloadfederation.ErrApprovalDenied
	}
	if err != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	return nil
}

func (c cnpgIngressClient) revoked(ctx context.Context, intent cnpgMigrationNetworkIntent) error {
	return c.call(ctx, cnpgMigrationClosed, intent, &struct{}{})
}

// Only a pending delivery can ask for a newer observation. The ticket
// cannot authorize a grant. Both loops always rediscover desired state,
// including when the queue is empty, unavailable or lost on a restart.
func (c cnpgIngressClient) observe(ctx context.Context, workload *cnpgWorkloadNetwork, migration *nativeJobMigrationNetwork) {
	failures := backoff.ExponentialBackoffBuilder().WithInitialInterval(100 * time.Millisecond).
		WithMaxInterval(cnpgNetworkRecheckInterval).WithMaxElapsedThreshold(0).Build()
	slots := make(chan struct{}, 16)
	var pending sync.WaitGroup
	defer pending.Wait()
	for ctx.Err() == nil {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		var ticket *cnpgIngressWaitTicket
		err := c.call(ctx, cnpgIngressPull, struct{}{}, &ticket)
		if err != nil {
			<-slots
			select {
			case <-ctx.Done():
				return
			case <-time.After(failures.NextBackOff()):
			}
			continue
		}
		failures.Reset()
		if ticket == nil {
			<-slots
			continue
		}
		pending.Go(func() {
			defer func() { <-slots }()
			result := resolveCNPGIngressWait(ctx, *ticket, workload, migration)
			// One response per ticket. Late, lost or duplicate results
			// cannot be applied to a new wait, even for the same lease.
			bounded, stop := context.WithDeadline(ctx, ticket.Deadline)
			defer stop()
			_ = c.call(bounded, cnpgIngressComplete, result, &struct{}{})
		})
	}
}

func (w *loadedAssignmentInstallationWorkload) configureCNPGIngress(cfg assignmentControllerConfig, checks *databaseInstallationChecks) error {
	profile, kube, err := w.openCNPGIngressTransport(cfg, checks)
	if err != nil || kube == nil {
		return err
	}
	profile.Path, profile.RequestLimit, profile.ResponseLimit = cnpgIngressAPIPath, cnpgNetworkObjectLimit, cnpgNetworkPageLimit
	// Keep status long polls off the connections used to withdraw stale grants.
	source, err := ownerhttp.New(profile)
	if err != nil {
		return err
	}
	profile.Timeout = 2 * time.Second
	status, err := ownerhttp.New(profile)
	if err != nil {
		return err
	}
	api := cnpgIngressClient{namespaceUID: kube.namespaceUID, post: source.Post}
	results := cnpgIngressClient{namespaceUID: kube.namespaceUID, post: status.Post}
	checks.reconcileIngress = func(ctx context.Context) {
		defer kube.client.CloseIdleConnections()
		workload := &cnpgWorkloadNetwork{kube: kube, namespaceUID: kube.namespaceUID, page: api.page, desired: api.desired, verify: api.verify,
			observed: make(map[string]cnpgIngressObservation), wake: make(chan store.Address, 64),
			stopping: ctx.Done(), done: make(chan struct{}), changed: make(chan struct{})}
		migration := newNativeJobMigrationNetwork(kube)
		go workload.run(ctx)
		stop := migration.start(ctx, api.read, api.check, api.revoked)
		results.observe(ctx, workload, migration)
		stop()
		<-workload.done
	}
	return nil
}
