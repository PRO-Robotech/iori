// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package targetstate provides authority predicates shared by the producer
// and consumers of Iori controller targets.
package targetstate

import ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"

// HasRetirements includes unfinished routes and earlier workload lifetimes,
// even when the current page of workload retirements is empty. Callers must
// validate the target itself before granting authority.
func HasRetirements(target *ioriv1.ControllerTarget) bool {
	return len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements()
}
