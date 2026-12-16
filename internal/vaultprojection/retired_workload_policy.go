// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
)

func (s *Reconciler) readRetiredWorkloadPolicy(ctx context.Context, clientID string) (NativePolicy, bool, error) {
	name := workloadPolicyName(clientID)
	policy, err := s.native.ReadPolicy(ctx, name)
	if err != nil || ctx.Err() != nil || policy.Name != name {
		return NativePolicy{}, false, ErrProjectionUnavailable
	}
	if !policy.Found {
		if policy.Version != -1 || policy.CASRequired || policy.Document != "" {
			return NativePolicy{}, false, ErrProjectionUnavailable
		}
		return policy, true, nil
	}
	if policy.Version <= 0 {
		return NativePolicy{}, false, ErrProjectionUnavailable
	}
	return policy, policy.CASRequired && policy.Document == emptyWorkloadPolicy, nil
}

func (s *Reconciler) retiredWorkloadPoliciesEmpty(ctx context.Context, retired []string) (bool, error) {
	for _, clientID := range retired {
		if _, empty, err := s.readRetiredWorkloadPolicy(ctx, clientID); err != nil || !empty {
			return false, err
		}
	}
	return true, nil
}

// clearRetiredWorkloadPolicies runs within the service account's existing
// application fence. Each successful clear must be read back before proceeding.
func (s *Reconciler) clearRetiredWorkloadPolicies(ctx context.Context, retired []string) (bool, error) {
	changed := false
	for _, clientID := range retired {
		before, empty, err := s.readRetiredWorkloadPolicy(ctx, clientID)
		if err != nil {
			return changed, settledProjectionFailure(changed)
		}
		if empty {
			continue
		}
		expected, err := s.native.WritePolicy(ctx, before, emptyWorkloadPolicy)
		if errors.Is(err, errVaultMetadataScope) {
			return changed, settledProjectionFailure(changed)
		}
		if err != nil {
			return changed, ErrProjectionUnavailable
		}
		changed = true
		after, empty, err := s.readRetiredWorkloadPolicy(ctx, clientID)
		if err != nil || !empty || after != expected {
			return changed, ErrProjectionSettledWithoutProof
		}
	}
	return changed, nil
}
