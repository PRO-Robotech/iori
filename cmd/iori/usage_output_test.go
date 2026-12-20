// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func TestTopResourcesDistinguishesMissingFromMeasuredZero(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	measured := now.Add(-2 * time.Second)
	cpu, memory := 0.0, uint64(64<<20)
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != logEnvPath+"resources" ||
			r.Header.Get("Prefer") != contract.IOPreference ||
			r.Header.Get("X-Iori-Vault-Authorization") != "" || r.Header.Get("X-Iori-Registration-Authorization") != "" {
			t.Error("workload usage used an unexpected route or credential")
		}
		view := contract.Snapshot{
			Address:  contract.Address{AccountID: "account", ProjectID: reservationProject, ApplicationID: reservationApp, EnvironmentID: logEnvironment},
			Revision: 4, EvaluatedAt: now,
			Components: []contract.Component{
				{ID: "web", Kind: "web", State: "ready", Status: contract.Available, ObservedAt: &now,
					Usage: &contract.Measurement{CPUMillicores: &cpu, MemoryWorkingSetBytes: &memory, PodCount: 1,
						SampledFrom: now.Add(-12 * time.Second), SampledThrough: measured}},
				{ID: "worker", Kind: "worker", State: "ready", Status: contract.NoSamples, ObservedAt: &now},
			},
		}
		if calls.Add(1) == 2 {
			view.Components[0].Usage.CPUMillicores = nil
		}
		_ = json.NewEncoder(w).Encode(view)
	}))
	args := []string{"top", "env/" + logEnvironment, "--resources", "-o", "wide"}
	var out, diag bytes.Buffer
	if code := run(t.Context(), args, &out, &diag); code != 0 || diag.Len() != 0 {
		t.Fatalf("top exit %d: %q", code, diag.String())
	}
	if table := strings.Join(strings.Fields(out.String()), " "); !strings.Contains(table, "web web ready 0 64 ") ||
		!strings.Contains(table, "worker worker ready - - - waiting for samples") ||
		!strings.Contains(table, measured.Format(time.RFC3339)) || !strings.Contains(table, "not reported not reported") {
		t.Fatalf("incorrect measurement or missing-value output: %s", table)
	}
	out.Reset()
	diag.Reset()
	if code := run(t.Context(), args, &out, &diag); code == 0 || out.Len() != 0 {
		t.Fatal("an absent CPU field was displayed as zero")
	}
	if _, err := parseCommand(append(args, "--since", "1m")); err == nil || calls.Load() != 2 {
		t.Fatal("accepted an HTTP time window as a resource usage query")
	}
}

func TestTopResourcesShowsConfirmedIOPairsIndependently(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	cpu, memory, rx, tx := 15.0, uint64(32<<20), 42.5, 0.0
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != logEnvPath+"resources" || r.Header.Get("Prefer") != contract.IOPreference {
			t.Error("top did not request the I/O extension of current resource usage")
		}
		view := contract.Snapshot{
			Address:  contract.Address{AccountID: "account", ProjectID: reservationProject, ApplicationID: reservationApp, EnvironmentID: logEnvironment},
			Revision: 4, EvaluatedAt: now,
			Components: []contract.Component{{ID: "web", Kind: "web", State: "ready", Status: contract.Available, ObservedAt: &now,
				Usage: &contract.Measurement{CPUMillicores: &cpu, MemoryWorkingSetBytes: &memory, PodCount: 1,
					SampledFrom: now.Add(-12 * time.Second), SampledThrough: now.Add(-2 * time.Second)},
				Network: &contract.NetworkUsage{Status: contract.Available, ReceiveBytesPerSecond: &rx, TransmitBytesPerSecond: &tx},
				BlockIO: &contract.BlockIOUsage{Status: contract.NoSamples},
			}},
		}
		if calls.Add(1) == 3 {
			view.Components[0].Network.TransmitBytesPerSecond = nil
		}
		_ = json.NewEncoder(w).Encode(view)
	}))
	args := []string{"top", "env/" + logEnvironment, "--resources"}
	var out, diag bytes.Buffer
	if code := run(t.Context(), args, &out, &diag); code != 0 || diag.Len() != 0 {
		t.Fatalf("top exit %d: %q", code, diag.String())
	}
	if table := strings.Join(strings.Fields(out.String()), " "); !strings.Contains(table, "NETWORK RX/TX (B/s) BLOCK I/O R/W (B/s)") ||
		!strings.Contains(table, "42.5 / 0 samples missing") {
		t.Fatalf("unexpected I/O display: %s", table)
	}
	out.Reset()
	if code := run(t.Context(), append(args, "-o", "json"), &out, &diag); code != 0 {
		t.Fatalf("top JSON exit %d: %q", code, diag.String())
	}
	if !strings.Contains(out.String(), `"transmitBytesPerSecond":0`) || !strings.Contains(out.String(), `"blockIoUsage":{"status":"samples_missing"}`) ||
		strings.Contains(out.String(), "readBytesPerSecond") {
		t.Fatalf("unexpected I/O JSON: %s", &out)
	}
	out.Reset()
	if code := run(t.Context(), args, &out, &diag); code == 0 || out.Len() != 0 {
		t.Fatal("an incomplete available pair reached the output")
	}
}
