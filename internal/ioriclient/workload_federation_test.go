// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	federationAccount = "acc0123456789abcdefg"
	federationSVA     = "sva0123456789abcdefg"
	federationClient  = "soc0123456789abcdefg"
	federationOp      = "iop0123456789abcdefg"
	federationSAOp    = "iop1123456789abcdefg"
	federationPath    = nativeKanameServiceAccountsPath + federationSVA
)

func federationTestInput(t *testing.T) WorkloadFederationInput {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	spki, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	return WorkloadFederationInput{
		AccountID: federationAccount, ApplicationID: testApp, ServiceAccountID: federationSVA,
		Issuer:             "https://kubernetes.default.svc.cluster.local/oidc",
		IssuerPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		VaultAudience:      "urn:iori:vault:workload", TTLSeconds: 3600,
	}
}

func federationTestServer(t *testing.T, handler http.HandlerFunc) ChildRegistrationConfig {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+nativeBearer || req.Header.Get("Cookie") != "" ||
			req.Header.Get("Idempotency-Key") != "" || req.URL.RawQuery != "" {
			t.Error("unexpected request credentials or transport options")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", testRequest)
		handler(w, req)
	}))
	t.Cleanup(server.Close)
	config := testConfig(t, server)
	return ChildRegistrationConfig{
		Origin: config.Origin, CAFile: config.CAFile,
		Credentials: func(context.Context) (Credential, error) {
			return Credential{SubjectID: nativeUser, ClientID: "kaname-cli", Bearer: nativeBearer}, nil
		},
	}
}

func federationTestClient(t *testing.T, config ChildRegistrationConfig) *ChildRegistrationClient {
	t.Helper()
	client, err := NewChildRegistrationClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func federationServiceAccount() *iamv1.ServiceAccount {
	return &iamv1.ServiceAccount{Id: federationSVA, AccountId: federationAccount, Name: "iori-" + testApp, Enabled: true}
}

func federationTestOperation(t *testing.T, result *iamv1.IssueSAKeyResponse, metadataClient string) []byte {
	t.Helper()
	metadata, err := anypb.New(&iamv1.IssueSAKeyMetadata{
		KeyId: metadataClient, AccountId: federationAccount, ServiceAccountId: federationSVA,
	})
	if err != nil {
		t.Fatal(err)
	}
	user := strings.TrimPrefix(nativeUser, "user:")
	op := &operation.Operation{Id: federationOp, Metadata: metadata, PrincipalType: "user", PrincipalId: user, CreatedBy: user}
	if result != nil {
		value, err := anypb.New(result)
		if err != nil {
			t.Fatal(err)
		}
		op.Done = true
		op.Result = &operation.Operation_Response{Response: value}
	}
	return federationTestJSON(t, op)
}

func federationTestJSON(t *testing.T, message proto.Message) []byte {
	t.Helper()
	body, err := protojson.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func federationTestResult(input WorkloadFederationInput, expires time.Time) *iamv1.IssueSAKeyResponse {
	user := strings.TrimPrefix(nativeUser, "user:")
	return &iamv1.IssueSAKeyResponse{
		Key: &iamv1.ServiceAccountOAuthClient{
			Id: federationClient, SvaId: federationSVA, Name: testApp,
			CreatedByUserId: user, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
			CreatedAt: timestamppb.New(expires.Add(-time.Duration(input.TTLSeconds) * time.Second)),
			ExpiresAt: timestamppb.New(expires),
		},
		ClientId: federationClient, KeyId: federationClient, Audiences: []string{input.VaultAudience},
	}
}

func TestWorkloadFederationBindsTheOriginalReservation(t *testing.T) {
	input := federationTestInput(t)
	input.ReservationOperationID = "ior0123456789abcdefg"
	request, digest, err := prepareWorkloadFederation(input)
	if err != nil || len(request.GetLabels()) != 1 || request.GetLabels()[WorkloadReservationLabel] != input.ReservationOperationID {
		t.Fatalf("unbound workload key request: %v", err)
	}
	other := input
	other.ReservationOperationID = "ior1123456789abcdefg"
	if _, second, err := prepareWorkloadFederation(other); err != nil || digest == second {
		t.Fatal("key issuance was reusable for another reservation")
	}
	other.ReservationOperationID = federationOp
	if _, _, err := prepareWorkloadFederation(other); err == nil {
		t.Fatal("accepted a Kaname operation as the Iori reservation")
	}
	ticket := WorkloadFederationTicket{OperationID: federationOp, ClientID: federationClient, SubjectID: nativeUser}
	for _, id := range []string{"", "ior1123456789abcdefg", input.ReservationOperationID} {
		want := id == input.ReservationOperationID
		account := federationServiceAccount()
		account.Labels = map[string]string{WorkloadReservationLabel: id}
		if matchesWorkloadServiceAccount(federationTestJSON(t, account), input) != want {
			t.Fatalf("service account reservation check failed for %q", id)
		}
		result := federationTestResult(input, time.Now().Add(time.Hour))
		result.Key.Labels = account.Labels
		op, _, err := decodeWorkloadFederationOperation(federationTestOperation(t, result, federationClient), input, ticket)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := verifyWorkloadFederationResult(op, input, ticket); (err == nil) != want {
			t.Fatalf("federation reservation check failed for %q", id)
		}
	}
}

func TestWorkloadFederationResumesExactOperation(t *testing.T) {
	input := federationTestInput(t)
	expiresAt := time.Now().UTC().Truncate(time.Second).Add(time.Hour + 124*time.Nanosecond)
	getSA := federationTestJSON(t, federationServiceAccount())
	pending := federationTestOperation(t, nil, federationClient)
	completed := federationTestOperation(t, federationTestResult(input, expiresAt), federationClient)

	var reads, posts, polls atomic.Int32
	var marked atomic.Bool
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case http.MethodGet + " " + federationPath:
			reads.Add(1)
			_, _ = w.Write(getSA)
		case http.MethodPost + " " + federationPath + "/keys":
			posts.Add(1)
			if !marked.Load() {
				t.Error("issuance was sent before the caller's durable marker")
			}
			raw, err := io.ReadAll(req.Body)
			var write iamv1.IssueSAKeyRequest
			if err != nil || wireJSON.Unmarshal(raw, &write) != nil {
				t.Error("invalid issuance request")
				return
			}
			if write.GetServiceAccountId() != input.ServiceAccountID || write.GetName() != input.ApplicationID ||
				write.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED || write.GetTtlSeconds() != input.TTLSeconds ||
				len(write.GetAudience()) != 1 || write.GetAudience()[0] != input.VaultAudience || len(write.GetTrustedSubjects()) != 1 {
				t.Error("issuance did not scope one FEDERATED credential to the expected identity and audience")
				return
			}
			trust := write.GetTrustedSubjects()[0]
			if trust.GetIssuer() != input.Issuer || trust.GetKeyAlgorithm() != "EdDSA" ||
				trust.GetPublicKeyPem() != input.IssuerPublicKeyPEM ||
				trust.GetSubjectPattern() != "^system:serviceaccount:"+input.AccountID+":"+input.ApplicationID+"$" {
				t.Error("issuance did not bind the exact Kubernetes issuer and literal subject")
			}
			_, _ = w.Write(pending)
		case http.MethodGet + " " + nativeKanameOperationsPath + federationOp:
			if polls.Add(1) == 1 {
				_, _ = w.Write(pending)
				return
			}
			_, _ = w.Write(completed)
		default:
			t.Error("request escaped fixed Kaname endpoints")
			w.WriteHeader(http.StatusNotFound)
		}
	})

	digest, err := PrepareWorkloadFederation(input)
	if err != nil {
		t.Fatal(err)
	}
	client := federationTestClient(t, config)
	ticket, meta, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, func() error {
		if reads.Load() != 1 || posts.Load() != 0 || marked.Swap(true) {
			t.Error("unexpected marker timing")
		}
		return nil
	})
	if err != nil || ticket.OperationID != federationOp || ticket.ClientID != federationClient ||
		ticket.IntentDigest != digest || meta.RequestID != testRequest {
		t.Fatalf("issuance ticket did not verify: %v", err)
	}
	saved, err := json.Marshal(ticket)
	if err != nil || strings.Contains(string(saved), nativeBearer) || strings.Contains(string(saved), "PUBLIC KEY") {
		t.Fatal("issuance ticket cannot be safely stored")
	}
	var restored WorkloadFederationTicket
	if err := json.Unmarshal(saved, &restored); err != nil {
		t.Fatal(err)
	}

	resumed := federationTestClient(t, config)
	receipt, _, err := resumed.PollWorkloadFederation(t.Context(), input, restored, nativeUser)
	if receipt != nil || err != nil {
		t.Fatalf("pending response did not verify: %v", err)
	}
	receipt, meta, err = resumed.PollWorkloadFederation(t.Context(), input, restored, nativeUser)
	if err != nil || receipt == nil || receipt.AccountID != input.AccountID || receipt.ApplicationID != testApp ||
		receipt.ServiceAccountID != federationSVA || receipt.ClientID != federationClient || receipt.VaultAudience != input.VaultAudience ||
		receipt.OperationID != federationOp || receipt.IntentDigest != digest || receipt.ExpiresAt != expiresAt ||
		meta.RequestID != testRequest || reads.Load() != 1 || posts.Load() != 1 || polls.Load() != 2 {
		t.Fatalf("resumed receipt did not verify: %v", err)
	}
}

func TestWorkloadFederationChecksServiceAccountBeforeMarker(t *testing.T) {
	markerFailure := errors.New("test marker failure")
	for _, tc := range []struct {
		name       string
		alter      func(*iamv1.ServiceAccount)
		wantMarker bool
	}{
		{"foreign account", func(sa *iamv1.ServiceAccount) { sa.AccountId = "acc1123456789abcdefg" }, false},
		{"different application", func(sa *iamv1.ServiceAccount) { sa.Name = "iori-other" }, false},
		{"disabled", func(sa *iamv1.ServiceAccount) { sa.Enabled = false }, false},
		{"marker failure", func(*iamv1.ServiceAccount) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sa := federationServiceAccount()
			tc.alter(sa)
			body := federationTestJSON(t, sa)
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != federationPath {
					t.Error("issuance unexpectedly reached Kaname")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write(body)
			})
			marked := false
			client := federationTestClient(t, config)
			ticket, _, err := client.SubmitWorkloadFederation(t.Context(), federationTestInput(t), nativeUser, func() error {
				marked = true
				return markerFailure
			})
			if ticket != (WorkloadFederationTicket{}) || err == nil || marked != tc.wantMarker ||
				errors.Is(err, markerFailure) != tc.wantMarker {
				t.Fatalf("unexpected issuance preflight outcome: %v", err)
			}
		})
	}
}

func TestWorkloadFederationRejectsMismatchedOperationAndMaterial(t *testing.T) {
	input := federationTestInput(t)
	getSA := federationTestJSON(t, federationServiceAccount())
	result := federationTestResult(input, time.Now().Add(time.Hour))
	result.PrivateKeyPem = nativeBearer
	invalidResult := federationTestOperation(t, result, federationClient)
	foreignClient := federationTestOperation(t, nil, "soc1123456789abcdefg")
	completed := federationTestOperation(t, federationTestResult(input, time.Now().Add(time.Hour)), federationClient)

	var polls atomic.Int32
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case http.MethodGet + " " + federationPath:
			_, _ = w.Write(getSA)
		case http.MethodPost + " " + federationPath + "/keys":
			_, _ = w.Write(invalidResult)
		case http.MethodGet + " " + nativeKanameOperationsPath + federationOp:
			if polls.Add(1) == 1 {
				_, _ = w.Write(foreignClient)
				return
			}
			_, _ = w.Write(completed)
		default:
			t.Error("request escaped fixed Kaname endpoints")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := federationTestClient(t, config)
	ticket, _, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, nil)
	if err == nil || strings.Contains(err.Error(), nativeBearer) || ticket.OperationID != federationOp || ticket.ClientID != federationClient {
		t.Fatalf("invalid reply lost the verified ticket or exposed material: %v", err)
	}
	changed := input
	changed.VaultAudience += ":foreign"
	if receipt, _, err := client.PollWorkloadFederation(t.Context(), changed, ticket, nativeUser); err == nil || receipt != nil || polls.Load() != 0 {
		t.Fatalf("changed intent reached Kaname: %v", err)
	}
	if receipt, _, err := client.PollWorkloadFederation(t.Context(), input, ticket, nativeUser); err == nil || receipt != nil {
		t.Fatalf("pending operation changed client ID: %v", err)
	}
	if receipt, _, err := client.PollWorkloadFederation(t.Context(), input, ticket, nativeUser); err != nil || receipt == nil {
		t.Fatalf("verified ticket could not recover the exact operation: %v", err)
	}
}

func TestWorkloadFederationClassifiesAuthenticatedMutationDenial(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     string
		status     int
		code       int
		wantDenial bool
	}{
		{"preflight denied", http.MethodGet, http.StatusForbidden, 4, false},
		{"mutation unauthenticated", http.MethodPost, http.StatusUnauthorized, 3, true},
		{"mutation forbidden", http.MethodPost, http.StatusForbidden, 4, true},
		{"mutation conflict", http.MethodPost, http.StatusConflict, 6, false},
		{"mutation unavailable", http.MethodPost, http.StatusServiceUnavailable, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getSA := federationTestJSON(t, federationServiceAccount())
			var posts atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodPost {
					posts.Add(1)
				}
				if req.Method == tc.method {
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, nativeBearer)
					return
				}
				_, _ = w.Write(getSA)
			})
			client := federationTestClient(t, config)
			ticket, _, err := client.SubmitWorkloadFederation(t.Context(), federationTestInput(t), nativeUser, nil)
			if err == nil || ticket != (WorkloadFederationTicket{}) || ExitCode(err) != tc.code ||
				errors.Is(err, ErrNativeKanameRequestDenied) != tc.wantDenial || strings.Contains(err.Error(), nativeBearer) {
				t.Fatalf("unexpected status processing: %v", err)
			}
			var wantPosts int32
			if tc.method == http.MethodPost {
				wantPosts = 1
			}
			if posts.Load() != wantPosts {
				t.Fatalf("wrote %d times, want %d", posts.Load(), wantPosts)
			}
		})
	}
}

func TestWorkloadFederationWaitsForConfirmedServiceAccount(t *testing.T) {
	input := federationTestInput(t)
	unconfirmed := input
	input.ServiceAccountOperationID = federationSAOp
	if string(federationTestProfileJSON(t, input)) != string(federationTestProfileJSON(t, unconfirmed)) {
		t.Fatal("service account operation must stay outside the profile pin")
	}
	before, err := PrepareWorkloadFederation(unconfirmed)
	if err != nil {
		t.Fatal(err)
	}
	after, err := PrepareWorkloadFederation(input)
	if err != nil || before != after {
		t.Fatal("service account operation must stay outside the issuance digest")
	}

	account := federationServiceAccount()
	sa := federationTestJSON(t, account)
	proof := federationTestJSON(t, workloadServiceAccountTestOperation(t, federationSAOp, account))
	pending := federationTestOperation(t, nil, federationClient)
	var reads, checks, posts, credentials atomic.Int32
	var marked atomic.Bool
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + federationPath:
			if reads.Add(1) == 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(sa)
		case "GET " + nativeKanameOperationsPath + federationSAOp:
			checks.Add(1)
			_, _ = w.Write(proof)
		case "POST " + federationPath + "/keys":
			posts.Add(1)
			if !marked.Load() {
				t.Error("issued a key before persisting the marker")
			}
			_, _ = w.Write(pending)
		default:
			t.Error("unexpected Kaname endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	credentialProvider := config.Credentials
	config.Credentials = func(ctx context.Context) (Credential, error) {
		credentials.Add(1)
		return credentialProvider(ctx)
	}
	client := federationTestClient(t, config)
	ticket, _, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, func() error {
		if reads.Load() != 2 || checks.Load() != 1 || marked.Swap(true) {
			t.Error("submission marker precedes proof and live read")
		}
		return nil
	})
	if err != nil || ticket.OperationID != federationOp || posts.Load() != 1 || credentials.Load() < 2 {
		t.Fatalf("want one issuance after a fresh credential check, got %d posts and %d credentials, error %v", posts.Load(), credentials.Load(), err)
	}
}

func TestWorkloadFederationKeepsServiceAccountNotFoundOpaque(t *testing.T) {
	foreign := federationServiceAccount()
	foreign.Name = "iori-another-application"
	for _, tc := range []struct {
		name       string
		proof      bool
		result     *iamv1.ServiceAccount
		wantChecks int32
	}{
		{name: "no proof"},
		{name: "pending creation", proof: true, wantChecks: 1},
		{name: "different application", proof: true, result: foreign, wantChecks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := federationTestInput(t)
			proof := federationTestJSON(t, workloadServiceAccountTestOperation(t, federationSAOp, tc.result))
			if tc.proof {
				input.ServiceAccountOperationID = federationSAOp
			}
			var reads, checks atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + federationPath:
					reads.Add(1)
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, nativeBearer)
				case "GET " + nativeKanameOperationsPath + federationSAOp:
					checks.Add(1)
					_, _ = w.Write(proof)
				default:
					t.Error("unexpected Kaname endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			})
			client := federationTestClient(t, config)
			ticket, meta, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, func() error {
				t.Error("unverified service account reached the marker")
				return nil
			})
			if err == nil || err.Error() != "Kaname resource was not found" ||
				meta.HTTPStatus != http.StatusNotFound || ticket != (WorkloadFederationTicket{}) ||
				reads.Load() != 1 || checks.Load() != tc.wantChecks {
				t.Fatalf("want original opaque 404, got HTTP %d after %d reads and %d proofs, error %v", meta.HTTPStatus, reads.Load(), checks.Load(), err)
			}
		})
	}
}

func TestWorkloadFederationAbortsWaitWhenRegistrationIdentityChanges(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject string
		client  string
	}{
		{"changed user", "user:usr1123456789abcdefg", "kaname-cli"},
		{"changed client", nativeUser, "another-client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := federationTestInput(t)
			input.ServiceAccountOperationID = federationSAOp
			proof := federationTestJSON(t, workloadServiceAccountTestOperation(t, federationSAOp, federationServiceAccount()))
			var reads, credentials atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + federationPath:
					reads.Add(1)
					w.WriteHeader(http.StatusNotFound)
				case "GET " + nativeKanameOperationsPath + federationSAOp:
					_, _ = w.Write(proof)
				default:
					t.Error("unexpected Kaname endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			})
			credentialProvider := config.Credentials
			config.Credentials = func(ctx context.Context) (Credential, error) {
				if credentials.Add(1) == 1 {
					return credentialProvider(ctx)
				}
				return Credential{SubjectID: tc.subject, ClientID: tc.client, Bearer: nativeBearer}, nil
			}
			client := federationTestClient(t, config)
			ticket, _, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, func() error {
				t.Error("changed registration identity reached the marker")
				return nil
			})
			if err == nil || ExitCode(err) != 3 || ticket != (WorkloadFederationTicket{}) || reads.Load() != 1 {
				t.Fatalf("want identity failure before another request, got %d reads, error %v", reads.Load(), err)
			}
		})
	}
}

func TestWorkloadFederationDoesNotExceedRetryBudget(t *testing.T) {
	input := federationTestInput(t)
	input.ServiceAccountOperationID = federationSAOp
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != federationPath {
			t.Error("unavailable read should stop when Retry-After exceeds the deadline")
		}
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	client := federationTestClient(t, config)
	ticket, meta, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, func() error {
		t.Error("unavailable service account reached the marker")
		return nil
	})
	if err == nil || meta.HTTPStatus != http.StatusServiceUnavailable || meta.RetryAfter != time.Minute ||
		ticket != (WorkloadFederationTicket{}) {
		t.Fatalf("want bounded 503 result, got HTTP %d, error %v", meta.HTTPStatus, err)
	}
}

func TestWorkloadFederationReportsTerminalOperationCode(t *testing.T) {
	input := federationTestInput(t)
	sa := federationTestJSON(t, federationServiceAccount())
	pending := federationTestOperation(t, nil, federationClient)
	var op operation.Operation
	if err := wireJSON.Unmarshal(pending, &op); err != nil {
		t.Fatal(err)
	}
	op.Done = true
	op.Result = &operation.Operation_Error{Error: &statuspb.Status{
		Code: int32(codes.Aborted), Message: nativeBearer,
	}}
	failed := federationTestJSON(t, &op)

	for _, inline := range []bool{false, true} {
		config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
			switch req.Method + " " + req.URL.Path {
			case "GET " + federationPath:
				_, _ = w.Write(sa)
			case "POST " + federationPath + "/keys":
				if inline {
					_, _ = w.Write(failed)
				} else {
					_, _ = w.Write(pending)
				}
			case "GET " + nativeKanameOperationsPath + federationOp:
				_, _ = w.Write(failed)
			default:
				t.Error("unexpected Kaname endpoint")
				w.WriteHeader(http.StatusNotFound)
			}
		})
		client := federationTestClient(t, config)
		ticket, _, err := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, nil)
		if ticket.OperationID != federationOp || ticket.ClientID != federationClient {
			t.Fatalf("known operation disappeared from response: %v", err)
		}
		if !inline {
			if err != nil {
				t.Fatal(err)
			}
			var receipt *WorkloadFederationReceipt
			receipt, _, err = client.PollWorkloadFederation(t.Context(), input, ticket, nativeUser)
			if receipt != nil {
				t.Fatal("terminal failure returned a successful receipt")
			}
		}
		if err == nil || err.Error() != "Kaname workload federation operation failed (gRPC code 10)" {
			t.Fatalf("terminal status output included unexpected detail: %v", err)
		}
	}
}

func federationTestProfileJSON(t *testing.T, input WorkloadFederationInput) []byte {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
