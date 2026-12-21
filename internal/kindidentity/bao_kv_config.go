// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/PRO-Robotech/corelib/backoff"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

var errKVUpgrade = errors.New("OpenBao KV v2 upgrade in progress")

// OpenBao v2.7.3 internal/builtin/logical/kv/upgrade.go rejects requests
// during the initial version migration. Only this single error is transient.
// Never treat a bad request, a partial body or a denied read as an empty KV.
const kvUpgradeMessage = "Upgrading from non-versioned to versioned data. This backend will be unavailable for a brief period and will resume service shortly."

func kvUpgradeInProgress(r io.Reader) bool {
	const limit = 2 << 10
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit {
		return false
	}
	data, err := nativecreate.DecodeObject(raw)
	if err != nil || len(data) != 1 {
		return false
	}
	reasons, ok := data["errors"].([]any)
	return ok && len(reasons) == 1 && reasons[0] == kvUpgradeMessage
}

// Only repeat a read on the already inventoried KV v2 mount. In particular
// never repeat sys/init, mount creation or the CAS configuration write.
func (b baoClient) readKVConfig(ctx context.Context, token, path string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pauses := backoff.ExponentialBackoffBuilder().WithInitialInterval(50 * time.Millisecond).
		WithMultiplier(2).WithMaxInterval(500 * time.Millisecond).WithMaxElapsedThreshold(10 * time.Second).
		WithRandomizationFactor(.2).Build()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		object, err := b.readDatabaseEnrollmentRecord(ctx, token, path)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if !errors.Is(err, errKVUpgrade) {
			return object, err
		}
		delay := pauses.NextBackOff()
		if delay == backoff.Stop {
			return nil, errKVUpgrade
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
