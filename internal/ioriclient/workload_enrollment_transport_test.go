// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWorkloadEnrollmentBodyRejectsBufferedDataAtCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const reply = `{"done":true}`
		deadline := time.Now().Add(time.Second)
		body := workloadEnrollmentBody{ReadCloser: io.NopCloser(strings.NewReader(reply)), deadline: deadline}
		if got, err := io.ReadAll(body); err != nil || string(got) != reply {
			t.Fatalf("verified buffered response before deadline: got %q, %v", got, err)
		}
		body.ReadCloser = io.NopCloser(strings.NewReader(reply))
		time.Sleep(time.Until(deadline))
		if _, err := io.ReadAll(body); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("buffered response at deadline: got error %v", err)
		}
	})
}
