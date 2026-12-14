//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoadApplicationMetricsFromTrustedRuntimeConfig(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	config := strings.TrimSuffix(validConfig, "}") + fmt.Sprintf(
		`,"runtime":{"applicationMetrics":{"queryRangeUrl":"https://metrics.internal/api/v1/query_range","tls":{"caFile":%q,"certificateFile":%q,"keyFile":%q}}}}`,
		ca, ca, key)
	path := writeFile(t, dir, "metrics-config.json", []byte(config), 0600)
	opts, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := opts.Runtime.ApplicationMetrics.load()
	if err != nil || client == nil {
		t.Fatalf("trusted private metrics client did not load: %v", err)
	}

	opts.Runtime.ApplicationMetrics.TLS.KeyFile = ""
	if _, err := opts.Runtime.ApplicationMetrics.load(); err == nil {
		t.Fatal("the enabled metrics dependency accepted missing client credentials")
	}
	path = writeFile(t, dir, "metrics-invalid.json", []byte(strings.Replace(config, `"tls":{"caFile":`, `"tls":{"bearerToken":`, 1)), 0600)
	if _, err := Load(path); err == nil {
		t.Fatal("the installed configuration accepted an unrecognized secret field")
	}
}
