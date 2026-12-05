// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"fmt"
	"testing"
)

func TestDecodeWorkloadValuesUsesPinnedVersionAndKeys(t *testing.T) {
	for _, tt := range []struct {
		name, version, metadata, data, want string
		valid                               bool
	}{
		{"provider version", "17", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"value","ignored":3`, "value", true},
		{"valid replacement character", "17", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"\ufffd"`, "�", true},
		{"noncanonical version", "017", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"value"`, "", false},
		{"missing version", "", `"destroyed":false,"deletion_time":""`, `"url":"value"`, "", false},
		{"destroyed", "17", `"version":17,"destroyed":true,"deletion_time":""`, `"url":"value"`, "", false},
		{"deleted", "17", `"version":17,"destroyed":false,"deletion_time":"2026-01-01T00:00:00Z"`, `"url":"value"`, "", false},
		{"duplicate key", "17", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"a","url":"b"`, "", false},
		{"value with NUL", "17", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"\u0000"`, "", false},
		{"unpaired surrogate", "17", `"version":17,"destroyed":false,"deletion_time":""`, `"url":"\ud800"`, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := fmt.Appendf(nil, `{"data":{"metadata":{%s},"data":{%s}}}`, tt.metadata, tt.data)
			values, err := DecodeWorkloadValues(raw, tt.version, []string{"url"})
			if !tt.valid {
				if err != ErrUnavailable || values != nil {
					t.Fatal("invalid provider document reached delivery")
				}
				return
			}
			if err != nil || len(values) != 1 || values["url"] != tt.want {
				t.Fatal("provider document did not yield its selected value")
			}
		})
	}
}
