// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

func reconcileSplit(ctx context.Context, interval time.Duration, workloads, human func(context.Context) error,
	report func(error), readiness string, humanWakeups <-chan struct{},
) (err error) {
	if readiness != "" {
		if err := clearReadiness(readiness); err != nil {
			return err
		}
	}
	workerContext, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		stop()
		if readiness != "" {
			err = errors.Join(err, clearReadiness(readiness))
		}
		workers.Wait()
	}()
	owners := [...]struct {
		name    string
		run     func(context.Context) error
		wakeups <-chan struct{}
	}{
		{name: "workload", run: workloads},
		{name: "human", run: human, wakeups: humanWakeups},
	}
	type result struct {
		owner      int
		finishedAt time.Time
		err        error
	}
	results := make(chan result)
	for index, owner := range owners {
		workers.Go(func() {
			_ = runReconcilePasses(workerContext, interval, owner.run, owner.wakeups, func(finishedAt time.Time, err error) error {
				select {
				case results <- result{owner: index, finishedAt: finishedAt, err: err}:
				case <-workerContext.Done():
				}
				return nil
			})
		})
	}
	var successful [len(owners)]time.Time
	var published time.Time
	var expiry <-chan time.Time
	timer := time.NewTimer(maxReconcileAge)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-expiry:
			if err := clearReadiness(readiness); err != nil {
				return err
			}
			published, expiry = time.Time{}, nil
		case pass := <-results:
			if ctx.Err() != nil {
				return nil
			}
			if pass.err == nil {
				successful[pass.owner] = pass.finishedAt
			} else {
				successful[pass.owner] = time.Time{}
			}
			if readiness != "" {
				// The oldest successful pass determines when the combined proof expires.
				oldest := successful[0]
				if successful[1].Before(oldest) {
					oldest = successful[1]
				}
				if time.Since(oldest) >= maxReconcileAge {
					oldest = time.Time{}
				}
				if oldest != published {
					timer.Stop()
					expiry = nil
					if oldest.IsZero() {
						if err := clearReadiness(readiness); err != nil {
							return err
						}
					} else {
						if err := publishReadiness(readiness, oldest); err != nil {
							return err
						}
						timer.Reset(time.Until(oldest.Add(maxReconcileAge)))
						expiry = timer.C
					}
					published = oldest
				}
			}
			if pass.err != nil {
				report(fmt.Errorf("Vault projection %s pass: %w", owners[pass.owner].name, pass.err))
			}
		}
	}
}
