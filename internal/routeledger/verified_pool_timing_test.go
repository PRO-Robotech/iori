// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestVerifiedPoolTimingReportsOnlyReachedStagesAndRedactedOutcome(t *testing.T) {
	observedAt := time.Now().UTC()
	started := observedAt.Add(3 * time.Second)
	ended := observedAt.Add(5*time.Second + 100*time.Millisecond)
	timing := &verifiedPoolTiming{started: started, observedAt: observedAt}
	ctx := context.WithValue(t.Context(), verifiedPoolTimingContextKey{}, timing)

	MeasureVerifiedPoolEvidenceStage(t.Context(), VerifiedPoolInstanceProfile)()
	MeasureVerifiedPoolEvidenceStage(ctx, VerifiedPoolEvidenceStage(100))()
	MeasureVerifiedPoolEvidenceStage(ctx, VerifiedPoolTargetBeforeEvidence)()
	MeasureVerifiedPoolEvidenceStage(ctx, VerifiedPoolInstanceProfile)()
	timing.elapsed[poolStageWorkloadTargetBefore] = 10 * time.Millisecond
	timing.elapsed[poolStageWorkloadInstanceProfile] = 1800 * time.Millisecond

	got := make(map[string]any)
	for _, attr := range timing.fields(ended, fmt.Errorf("private upstream error text: %w", ErrUnavailable)) {
		got[attr.Key] = attr.Value.Any()
	}
	want := map[string]any{
		"outcome":                      "unavailable",
		"elapsed_us":                   int64(2100000),
		"age_at_start_us":              int64(3000000),
		"age_at_end_us":                int64(5100000),
		"window_elapsed":               true,
		"workload_target_before_us":    int64(10000),
		"workload_instance_profile_us": int64(1800000),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("route pool timing = %v, want %v", got, want)
	}
}
