// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func enrollmentVerifierFixture(t *testing.T) (NativeWorkloadEnrollment, WorkloadFederationInput) {
	t.Helper()
	input := federationTestInput(t)
	return NativeWorkloadEnrollment{
		AccountID: input.AccountID, ApplicationID: input.ApplicationID, ServiceAccountID: input.ServiceAccountID,
		ClientID: federationClient, OperationID: federationOp, SubjectID: nativeUser, Audience: input.VaultAudience,
		ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour + 124*time.Microsecond),
	}, input
}

func enrollmentVerifierClient(t *testing.T, config ChildRegistrationConfig) *WorkloadEnrollmentVerifier {
	t.Helper()
	roots, err := loadRoots(config.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewWorkloadEnrollmentVerifier(config.Origin, roots, defaultRequestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestVerifyWorkloadEnrollmentReadsExactIssueAndAccount(t *testing.T) {
	expected, input := enrollmentVerifierFixture(t)
	issue := federationTestOperation(t, federationTestResult(input, expected.ExpiresAt), expected.ClientID)
	account := federationTestJSON(t, federationServiceAccount())
	var requests atomic.Int32
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		step := requests.Add(1)
		switch {
		case step == 1 && req.Method == http.MethodGet && req.URL.Path == nativeKanameOperationsPath+expected.OperationID:
			_, _ = w.Write(issue)
		case step == 2 && req.Method == http.MethodGet && req.URL.Path == federationPath:
			_, _ = w.Write(account)
		default:
			t.Error("verifier sent a request beyond the pinned operation and service account reads")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := enrollmentVerifierClient(t, config)
	if err := client.VerifyWorkloadEnrollment(t.Context(), expected, nativeBearer); err != nil || requests.Load() != 2 {
		t.Fatalf("exact completed issuance and live service account did not verify: %v", err)
	}
}

func TestVerifyWorkloadEnrollmentRejectsMismatchedIssueEvidence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		alter       func(*NativeWorkloadEnrollment)
		alterResult func(*iamv1.IssueSAKeyResponse)
		pending     bool
	}{
		{name: "other reader", alter: func(e *NativeWorkloadEnrollment) { e.SubjectID = "user:usr-other" }},
		{name: "other account", alter: func(e *NativeWorkloadEnrollment) { e.AccountID = "acc1123456789abcdefg" }},
		{name: "other service account", alter: func(e *NativeWorkloadEnrollment) { e.ServiceAccountID = "sva1123456789abcdefg" }},
		{name: "other operation", alter: func(e *NativeWorkloadEnrollment) { e.OperationID = "iop1123456789abcdefg" }},
		{name: "other client", alter: func(e *NativeWorkloadEnrollment) { e.ClientID = "soc1123456789abcdefg" }},
		{name: "other expiry", alter: func(e *NativeWorkloadEnrollment) { e.ExpiresAt = e.ExpiresAt.Add(time.Microsecond) }},
		{name: "other audience", alter: func(e *NativeWorkloadEnrollment) { e.Audience += ":foreign" }},
		{name: "other application", alter: func(e *NativeWorkloadEnrollment) { e.ApplicationID = "iap-1123456789abcdefg" }},
		{name: "other key creator", alterResult: func(r *iamv1.IssueSAKeyResponse) { r.Key.CreatedByUserId = "usr-other" }},
		{name: "other result key", alterResult: func(r *iamv1.IssueSAKeyResponse) { r.KeyId = "soc1123456789abcdefg" }},
		{name: "returned credential", alterResult: func(r *iamv1.IssueSAKeyResponse) { r.Secret = nativeBearer }},
		{name: "pending", pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, input := enrollmentVerifierFixture(t)
			receipt := federationTestResult(input, expected.ExpiresAt)
			if tc.pending {
				receipt = nil
			}
			if tc.alterResult != nil {
				tc.alterResult(receipt)
			}
			issue := federationTestOperation(t, receipt, expected.ClientID)
			if tc.alter != nil {
				tc.alter(&expected)
			}
			var requests atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				if req.Method != http.MethodGet || req.URL.Path != nativeKanameOperationsPath+expected.OperationID {
					t.Error("mismatched issue reached another native endpoint")
				}
				_, _ = w.Write(issue)
			})
			client := enrollmentVerifierClient(t, config)
			err := client.VerifyWorkloadEnrollment(t.Context(), expected, nativeBearer)
			if !errors.Is(err, ErrNativeWorkloadEnrollmentRejected) || requests.Load() != 1 ||
				strings.Contains(err.Error(), nativeBearer) {
				t.Fatalf("unexpected treatment of unverified issuance: %v", err)
			}
		})
	}
}

func TestVerifyWorkloadEnrollmentRequiresEnabledAccountAndNeverRedirects(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		disable       bool
		accountName   string
		wantRejection bool
	}{
		{"disabled", http.StatusOK, true, "iori-" + testApp, true},
		{"wrong application", http.StatusOK, false, "iori-foreign", true},
		{"access denied", http.StatusForbidden, false, "iori-" + testApp, true},
		{"account missing", http.StatusNotFound, false, "iori-" + testApp, true},
		{"redirect", http.StatusTemporaryRedirect, false, "iori-" + testApp, false},
		{"unavailable", http.StatusServiceUnavailable, false, "iori-" + testApp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, input := enrollmentVerifierFixture(t)
			issue := federationTestOperation(t, federationTestResult(input, expected.ExpiresAt), expected.ClientID)
			sa := federationServiceAccount()
			sa.Enabled = !tc.disable
			sa.Name = tc.accountName
			account := federationTestJSON(t, sa)
			var requests atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				switch req.Method + " " + req.URL.Path {
				case http.MethodGet + " " + nativeKanameOperationsPath + expected.OperationID:
					_, _ = w.Write(issue)
				case http.MethodGet + " " + federationPath:
					w.Header().Set("Location", "/untrusted-location")
					w.WriteHeader(tc.status)
					if tc.status == http.StatusOK {
						_, _ = w.Write(account)
					}
				default:
					t.Error("verifier left the pinned read endpoints")
					_, _ = io.WriteString(w, nativeBearer)
				}
			})
			client := enrollmentVerifierClient(t, config)
			err := client.VerifyWorkloadEnrollment(t.Context(), expected, nativeBearer)
			if err == nil || errors.Is(err, ErrNativeWorkloadEnrollmentRejected) != tc.wantRejection ||
				requests.Load() != 2 || strings.Contains(err.Error(), nativeBearer) {
				t.Fatalf("unexpected treatment of service account read: %v", err)
			}
		})
	}
}
