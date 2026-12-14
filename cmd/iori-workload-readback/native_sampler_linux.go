// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func runNativeSampler(ctx context.Context, path string, coordinated bool) error {
	if coordinated {
		if err := checkNativeWindowPipes(); err != nil {
			return err
		}
	}
	sampler, publisher, closeResources, err := apiconfig.OpenNativeWorkloadSampler(path)
	if err != nil {
		return err
	}
	defer closeResources()
	if coordinated {
		window, err := sampler.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin native workload snapshot: %w", err)
		}
		notice := newNativeWindowNotice(window, sampler)
		return exchangeNativeWindow(ctx, os.Stdin, os.Stdout, notice, func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
			return sampler.FinishAndPublish(ctx, window, at, publisher)
		})
	}
	receipt, err := sampler.SampleAndPublish(ctx, publisher)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(receipt); err != nil {
		return fmt.Errorf("write native workload snapshot receipt for %s: %w", receipt.SnapshotID, err)
	}
	return nil
}

func serveNativeSampler(ctx context.Context, path string) error {
	server, release, err := apiconfig.OpenNativeWorkloadSamplerServer(path)
	if err != nil {
		return err
	}
	defer release()
	return apiserver.ServeOwner(ctx, server, "native workload sampler")
}
