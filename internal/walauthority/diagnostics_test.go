// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWALRejectionOnlyRecordsVerificationStage(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	const marker = "do-not-log-topology-or-underlying-error"
	var out bytes.Buffer
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	for _, stage := range []string{"admission_open", "generation_or_channel", "primary_address", "stream_observation", "standby_catchup", "admission_close", "success"} {
		t.Run(stage, func(t *testing.T) {
			out.Reset()
			reads := 0
			reader := admissionReaderFunc(func(context.Context, string) (Admission, error) {
				reads++
				if stage == "admission_open" || stage == "admission_close" && reads == 2 {
					return Admission{}, errors.New(marker)
				}
				return testAdmission(), nil
			})
			observer := streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
				if stage == "stream_observation" {
					return nil, errors.New(marker)
				}
				sample := testStreamObservation(a)
				if stage == "standby_catchup" {
					sample.FlushLSN = "A/10"
				}
				return []StreamObservation{sample}, nil
			})
			handler := mustTestOwner(t, testOwnerConfig(), reader, observer)
			packet := testOwnerPacket(confirmPhase)
			if stage == "generation_or_channel" {
				packet.Generation = "24"
			}
			if stage == "primary_address" {
				packet.Primary.ServerAddress = "192.0.2.44"
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
			if stage == "success" {
				if response.Code != http.StatusOK || out.Len() != 0 {
					t.Fatalf("unexpected successful verification %d log bytes=%d", response.Code, out.Len())
				}
				return
			}
			if response.Code != http.StatusServiceUnavailable || response.Body.String() != "WAL authority unavailable\n" {
				t.Fatalf("public rejection changed, code=%d", response.Code)
			}
			var event map[string]any
			if json.Unmarshal(out.Bytes(), &event) != nil || event["phase"] != confirmPhase || event["stage"] != stage || event["elapsed_ms"] == nil || event["expired"] != false {
				t.Fatalf("missing diagnostic for %s: %v", stage, event)
			}
			for k := range event {
				switch k {
				case "time", "level", "msg", "phase", "stage", "elapsed_ms", "expired":
				default:
					t.Errorf("unexpected field %s", k)
				}
			}
			for _, forbidden := range []string{marker, packet.Primary.ServerAddress, packet.InstallationID, packet.RequestID, packet.InsertLSN, packet.StandbyChannel} {
				if strings.Contains(out.String(), forbidden) {
					t.Fatal("operator diagnostic exposed request data")
				}
			}
		})
	}
}
