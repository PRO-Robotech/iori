// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type vaultRecoveryPolicyKey struct{}

type vaultRecoveryPolicy struct {
	budget time.Duration
	pauses []time.Duration
}

var adminVaultRecovery = vaultRecoveryPolicy{
	budget: 115 * time.Second,
	// Keep a full request in reserve even after two delayed ACL passes.
	pauses: []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 20 * time.Second, 20 * time.Second, 20 * time.Second},
}

const vaultRecoveryNotice = "Iori Vault retrying the saved intent"

func recoverVaultIntent(parent context.Context, policy vaultRecoveryPolicy, session profileSession,
	journal *cliintent.Journal, write ioriclient.VaultWrite, stderr io.Writer,
) (mutationResult, error) {
	ctx, cancel := context.WithTimeout(parent, policy.budget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	requestTime := session.client.RequestTimeout()
	result, err := submitVaultIntent(ctx, session, journal, write, stderr, true)
	for attempt, pause := range policy.pauses {
		if !retryVaultExchange(result.meta, err) {
			return result, err
		}
		if parent.Err() != nil {
			return result, fmt.Errorf("Iori Vault recovery interrupted: %w", parent.Err())
		}
		delay := max(pause, result.meta.RetryAfter)
		if !vaultExchangeFits(deadline, requestTime, delay) {
			return result, vaultRecoveryExhausted(attempt+1, "another full request does not fit in the remaining time", err)
		}
		if attempt == 0 {
			if _, writeErr := fmt.Fprintln(stderr, vaultRecoveryNotice); writeErr != nil {
				return result, errors.New("cannot report that Iori Vault is retrying the saved intent")
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			if parent.Err() != nil {
				return result, fmt.Errorf("Iori Vault recovery interrupted: %w", parent.Err())
			}
			return result, vaultRecoveryExhausted(attempt+1, "time budget reached", err)
		case <-timer.C:
		}
		if parent.Err() != nil {
			return result, fmt.Errorf("Iori Vault recovery interrupted: %w", parent.Err())
		}
		replay, prepareErr := prepareVaultReplay(session, journal)
		if prepareErr != nil {
			return result, fmt.Errorf("Iori Vault could not continue the saved intent: %w", prepareErr)
		}
		if parent.Err() != nil {
			clear(replay.Body())
			return result, fmt.Errorf("Iori Vault recovery interrupted: %w", parent.Err())
		}
		if !vaultExchangeFits(deadline, requestTime, 0) {
			clear(replay.Body())
			return result, vaultRecoveryExhausted(attempt+1, "another full request does not fit in the remaining time", err)
		}
		result, err = submitVaultIntent(ctx, session, journal, replay, stderr, true)
		clear(replay.Body())
	}
	if retryVaultExchange(result.meta, err) {
		return result, vaultRecoveryExhausted(len(policy.pauses)+1, "attempt limit reached", err)
	}
	return result, err
}

// A next attempt needs its entire client request budget in addition to any wait.
func vaultExchangeFits(deadline time.Time, requestTime, delay time.Duration) bool {
	remaining := time.Until(deadline)
	return remaining > requestTime && remaining-requestTime > delay
}

func vaultRecoveryExhausted(attempts int, reason string, cause error) error {
	return fmt.Errorf("Iori Vault recovery stopped after %d request(s), %s: %w", attempts, reason, cause)
}

// Rebuild the bytes from the same private source and verify them against
// the original journal before the next authenticated exchange.
func prepareVaultReplay(session profileSession, journal *cliintent.Journal) (ioriclient.VaultWrite, error) {
	record := journal.Record()
	write, err := prepareVaultWrite(string(record.Kind), *record.Vault)
	if err != nil {
		return ioriclient.VaultWrite{}, err
	}
	if err := checkVaultIntent(session, journal, write); err != nil {
		clear(write.Body())
		return ioriclient.VaultWrite{}, err
	}
	return write, nil
}

func retryVaultExchange(meta ioriclient.ResponseMeta, err error) bool {
	if ioriclient.ExitCode(err) != 10 {
		return false
	}
	var remote *ioriclient.APIError
	if errors.As(err, &remote) {
		return remote.HTTPStatus == http.StatusServiceUnavailable && remote.Reason == "DEPENDENCY_UNAVAILABLE" &&
			remote.Retryable && remote.NextAction == "retry_same_request"
	}
	switch meta.HTTPStatus {
	case 0:
		return meta.Failure == ioriclient.ResponseTransportFailure
	case http.StatusOK:
		return meta.Failure == ioriclient.ResponseBodyFailure
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return errors.Is(err, ioriclient.ErrAmbiguous)
	default:
		return false
	}
}
