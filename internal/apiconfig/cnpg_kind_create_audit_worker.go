// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

type cnpgKindCreateAuditWorker struct {
	audit *cnpgAuditCutAuthority
	open  func() (cnpgKindCreateAuditCall, error)
}

func (w cnpgKindCreateAuditWorker) run(ctx context.Context) error {
	var client cnpgKindCreateAuditCall
	for ctx.Err() == nil {
		delay := time.Second
		if w.audit.publicationReady() {
			if client == nil {
				client, _ = w.open()
			}
			if client != nil && w.step(ctx, client) {
				delay = cnpgKindGuardPoll
			}
		}
		if !waitCNPGGuard(ctx, delay) {
			break
		}
	}
	return nil
}

func (w cnpgKindCreateAuditWorker) step(ctx context.Context, client cnpgKindCreateAuditCall) bool {
	state, err := client(ctx, cnpgKindCreateAuditRequest{Action: "pending"})
	if err != nil || len(state.Pending) == 0 || len(state.Pending) > 4 || state.Observation != nil {
		return false
	}
	for _, selector := range state.Pending {
		deadline := time.Now().Add(900 * time.Millisecond)
		if selector.ExpiresAt.Before(deadline) {
			deadline = selector.ExpiresAt
		}
		read, cancel := context.WithDeadline(ctx, deadline)
		result, err := w.audit.signKindCreateObservation(read, selector.Query)
		cancel()
		if err == nil && w.audit.publicationReady() {
			until, stop := context.WithDeadline(ctx, selector.ExpiresAt)
			w.publish(until, client, selector, &result)
			stop()
		}
		clear(result.Observation.Event)
	}
	return true
}

func (w cnpgKindCreateAuditWorker) publish(ctx context.Context, client cnpgKindCreateAuditCall,
	selector cnpgKindCreateAuditSelector, result *cnpgKindObservationResponse,
) {
	request := cnpgKindCreateAuditRequest{Action: "publish", Selector: &selector, Observation: result}
	// The retry retains the exact original signature, observation time and
	// event. Expiry or a competing proof is terminal for this selection.
	for i := 0; i < 2 && ctx.Err() == nil; i++ {
		_, err := client(ctx, request)
		if err == nil || errors.Is(err, store.ErrCNPGKindCreateAuditConflict) {
			return
		}
	}
}

func (r *assignmentDatabaseOrderAuditReader) openKindCreateAudit(ctx context.Context, path, caFile string, api dbordereffect.CNPGWriterGuardAPIServer,
) (dbordereffect.ReadCNPGKindAuditObservation, error) {
	var profile nativeCNPGWriterGuardFile
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil || decodeStrictJSON(raw, &profile, "native CNPG audit readback") != nil ||
		profile.Version != 3 || profile.Kind == nil || profile.APIServerUID != api.UID ||
		profile.ReadTokenFile != "/var/run/iori/cnpg-native/webhook-inventory.token" || ctx.Err() != nil {
		return nil, dborderowner.ErrDenied
	}
	defer clear(raw)
	readPin, err := profile.Kind.centralServerPinReader(api, caFile, profile.ReadTokenFile)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var client cnpgKindCreateAuditCall
	var admittedPin string
	open := func(ctx context.Context) (cnpgKindCreateAuditCall, string, error) {
		mu.Lock()
		defer mu.Unlock()
		if client == nil {
			pin, err := readPin(ctx)
			if err != nil {
				return nil, "", err
			}
			current, err := newCNPGKindCreateAuditClient(AssignmentDatabaseQualificationEndpoint{
				Owner: profile.Kind.Reader, PeerSPKISHA256: pin,
			}, cnpgKindReaderURI)
			if err != nil {
				return nil, "", err
			}
			admittedPin, client = pin, current
		}
		return client, admittedPin, nil
	}
	return func(ctx context.Context, q dbordereffect.CNPGNativeAuditCutQuery) (dbordereffect.CNPGKindAuditObservation, []byte, error) {
		var empty dbordereffect.CNPGKindAuditObservation
		opened, pin, err := open(ctx)
		if err != nil || q.APIServer != api || ctx.Err() != nil {
			return empty, nil, dborderowner.ErrUnavailable
		}
		fact, err := r.readKindCreateAudit(ctx, opened, q)
		if err != nil {
			return empty, nil, err
		}
		current, err := readPin(ctx)
		if err != nil || current != pin || ctx.Err() != nil {
			clear(fact.Observation.Event)
			return empty, nil, dborderowner.ErrDenied
		}
		return fact.Observation, fact.Signature, nil
	}, nil
}

func (r *assignmentDatabaseOrderAuditReader) readKindCreateAudit(ctx context.Context, call cnpgKindCreateAuditCall,
	q dbordereffect.CNPGNativeAuditCutQuery,
) (cnpgKindObservationResponse, error) {
	var empty cnpgKindObservationResponse
	deadline := time.Now().Add(cnpgKindCreateAuditLifetime).UTC().Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	request := cnpgKindCreateAuditRequest{Action: "request", Selector: &cnpgKindCreateAuditSelector{Query: q, ExpiresAt: deadline}}
	for ctx.Err() == nil {
		_, err := call(ctx, request)
		if err == nil {
			break
		}
		if errors.Is(err, store.ErrCNPGKindCreateAuditConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return empty, dborderowner.ErrUnavailable
		}
	}
	request.Action = "read"
	for ctx.Err() == nil {
		reply, err := call(ctx, request)
		if err == nil && reply.Observation != nil {
			fact := *reply.Observation
			if len(reply.Pending) != 0 || fact.Version != 2 || fact.Observation.Cut.Query != q ||
				fact.Observation.ConfigurationSHA256 != r.kindConfiguration {
				return empty, dborderowner.ErrDenied
			}
			return fact, nil
		}
		if errors.Is(err, store.ErrCNPGKindCreateAuditConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			break
		}
	}
	return empty, dborderowner.ErrUnavailable
}
