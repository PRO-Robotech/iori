// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import "github.com/PRO-Robotech/iori/internal/workloadfence"

func projectionEffectTimingLabels(step uint16) (string, string) {
	switch step {
	case 1:
		return "opening", "before"
	case 3:
		return "opening", "after"
	case 5:
		return "closing", "before"
	case 7:
		return "closing", "after"
	default:
		return "unknown", "unknown"
	}
}

func projectionEffectObservationStage(stage workloadfence.ObservationStage) string {
	switch stage {
	case workloadfence.ObservationOpeningWAL:
		return "opening_wal"
	case workloadfence.ObservationKubernetes:
		return "kubernetes"
	case workloadfence.ObservationLateAuthority:
		return "late_authority"
	case workloadfence.ObservationClosingWAL:
		return "closing_wal"
	default:
		return "unknown"
	}
}
