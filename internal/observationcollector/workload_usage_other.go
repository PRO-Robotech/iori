//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import "context"

func (c *collector) runWorkloadUsage(context.Context) {}
