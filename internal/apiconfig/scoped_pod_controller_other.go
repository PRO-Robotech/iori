//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "github.com/PRO-Robotech/iori/internal/workloadfence"

func openControllerPodReaders(audit *scopedPodAudit, _ deliveryReaderGrants, _, _, _, _ string) (scopedPodReaders, error) {
	if audit != nil {
		return nil, workloadfence.ErrInvalid
	}
	return nil, nil
}
