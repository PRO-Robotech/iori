// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestWorkloadEnrollmentRequestServiceAccountOperation(t *testing.T) {
	version := time.Date(2026, time.December, 20, 0, 0, 0, 0, time.UTC)
	request := WorkloadEnrollmentRequest{
		Enrollment: WorkloadEnrollment{
			Address: Address{
				AccountID: ids.NewID("acc"), ProjectID: ids.NewID("prj"),
				ApplicationID: "iap-" + strings.TrimPrefix(ids.NewID("iap"), "iap"),
			},
			ClusterID: "workload-cluster", Audience: "https://vault.example.test/workload",
			ServiceAccountID: ids.NewID("sva"), ClientID: ids.NewID("soc"),
			ServiceAccountOperationID: ids.NewID("iop"), KanameOperationID: ids.NewID("iop"),
			NativeSourceVersion: version, ExpiresAt: version.Add(time.Hour),
		},
		Creator: Creator{SubjectID: "user:" + ids.NewID("usr"), SubjectKind: "user", ClientID: "portal"},
		Key:     "enrollment-key",
	}
	if !request.valid() {
		t.Fatal("rejected valid service account creation operation")
	}
	for name, operationID := range map[string]string{
		"missing": "", "wrong prefix": ids.NewID("ior"), "issuance operation": request.Enrollment.KanameOperationID,
	} {
		t.Run(name, func(t *testing.T) {
			invalid := request
			invalid.Enrollment.ServiceAccountOperationID = operationID
			if invalid.valid() {
				t.Fatalf("accepted invalid creation operation %q", operationID)
			}
		})
	}
	changed := request
	changed.Enrollment.ServiceAccountOperationID = ids.NewID("iop")
	if !changed.valid() || changed.digest() == request.digest() {
		t.Fatal("request digest did not distinguish service account creation operations")
	}
}
