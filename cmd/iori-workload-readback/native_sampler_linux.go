// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
)

func runNativeSampler(ctx context.Context, path string) error {
	sampler, publisher, closeResources, err := apiconfig.OpenNativeWorkloadSampler(path)
	if err != nil {
		return err
	}
	defer closeResources()
	receipt, err := sampler.SampleAndPublish(ctx, publisher)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(receipt); err != nil {
		return fmt.Errorf("write native workload snapshot receipt for %s: %w", receipt.SnapshotID, err)
	}
	return nil
}
