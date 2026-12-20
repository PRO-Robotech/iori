// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"math"
	"testing"
	"time"
)

func TestPublicWindowSecondsCannotWrapOrWidenPrivateBounds(t *testing.T) {
	now := time.Unix(1740000000, 123456789)
	end := now.Unix()
	window := PublicWindow{Start: end - 86400, End: end}
	q, ok := window.Query(now)
	if !ok || q.Start != window.Start*1000 || q.End != end*1000 {
		t.Fatalf("bad query %+v", q)
	}
	for _, invalid := range []PublicWindow{
		{}, {Start: -1, End: 1}, {Start: end, End: end}, {Start: end - 59, End: end - 60},
		{Start: end - 86401, End: end}, {Start: end - 604801, End: end - 604800}, {Start: end - 30, End: end + 1},
		{Start: end - 10, End: math.MaxInt64}, {Start: math.MaxInt64/1000 + 1, End: math.MaxInt64},
	} {
		if _, ok := invalid.Query(now); ok {
			t.Errorf("accepted %+v", invalid)
		}
	}
}
