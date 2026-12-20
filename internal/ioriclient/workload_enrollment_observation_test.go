// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	observationTestOrigin   = "kaname-observation.example"
	observationTestUser     = "usr0123456789abcdefg"
	observationTestAudience = "urn:iori:vault:workload"
	observationTestReceipt  = "ior0123456789abcdefg"
)

type workloadObservationTestFixture struct {
	expected NativeWorkloadEnrollmentObservation
	list     *iamv1.ListServiceAccountsResponse
	created  *iamv1.ServiceAccount
	live     *iamv1.ServiceAccount
	ops      *iamv1.ListServiceAccountOperationsResponse
	creation *operation.Operation
	keys     *iamv1.ListSAKeysResponse
	issued   *iamv1.IssueSAKeyResponse
	issue    *operation.Operation
}

func newWorkloadObservationTestFixture(t *testing.T) *workloadObservationTestFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	expected := NativeWorkloadEnrollmentObservation{
		AccountID: federationAccount, ApplicationID: testApp, SubjectID: "user:" + observationTestUser,
		ReservationOperationID: observationTestReceipt, ReservationCreatedAt: now.Add(-time.Minute + time.Microsecond),
	}
	account := federationServiceAccount()
	account.CreatedAt = timestamppb.New(now.Add(-45 * time.Second))
	account.Labels = map[string]string{WorkloadReservationLabel: observationTestReceipt}
	creation := &operation.Operation{
		Id: federationSAOp, PrincipalType: "user", PrincipalId: observationTestUser, CreatedBy: observationTestUser,
		CreatedAt: timestamppb.New(now.Add(-46 * time.Second)), ModifiedAt: timestamppb.New(now.Add(-44 * time.Second)),
		Done: true, Metadata: observationTestAny(t, &iamv1.CreateServiceAccountMetadata{
			AccountId: federationAccount, ServiceAccountId: federationSVA,
		}),
	}
	key := &iamv1.ServiceAccountOAuthClient{
		Id: federationClient, SvaId: federationSVA, CreatedByUserId: observationTestUser, Name: testApp,
		Labels:         map[string]string{WorkloadReservationLabel: observationTestReceipt},
		CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		CreatedAt:      timestamppb.New(now.Add(-35 * time.Second)), ExpiresAt: timestamppb.New(now.Add(time.Hour)),
	}
	issued := &iamv1.IssueSAKeyResponse{
		Key: proto.CloneOf(key), ClientId: federationClient, KeyId: federationClient, Audiences: []string{observationTestAudience},
	}
	issue := &operation.Operation{
		Id: federationOp, PrincipalType: "user", PrincipalId: observationTestUser, CreatedBy: observationTestUser,
		CreatedAt: timestamppb.New(now.Add(-36 * time.Second)), ModifiedAt: timestamppb.New(now.Add(-34 * time.Second)),
		Done: true, Metadata: observationTestAny(t, &iamv1.IssueSAKeyMetadata{
			AccountId: federationAccount, ServiceAccountId: federationSVA, KeyId: federationClient,
		}),
	}
	return &workloadObservationTestFixture{
		expected: expected, list: &iamv1.ListServiceAccountsResponse{ServiceAccounts: []*iamv1.ServiceAccount{account}},
		created: proto.CloneOf(account), live: proto.CloneOf(account), creation: creation,
		ops: &iamv1.ListServiceAccountOperationsResponse{Operations: []*operation.Operation{
			{Id: creation.GetId(), PrincipalType: "user", PrincipalId: observationTestUser, CreatedBy: observationTestUser, Metadata: proto.CloneOf(creation.GetMetadata())},
			{Id: issue.GetId(), PrincipalType: "user", PrincipalId: observationTestUser, CreatedBy: observationTestUser, Metadata: proto.CloneOf(issue.GetMetadata())},
		}},
		keys: &iamv1.ListSAKeysResponse{Keys: []*iamv1.ServiceAccountOAuthClient{key}}, issued: issued, issue: issue,
	}
}

func observationTestAny(t *testing.T, message proto.Message) *anypb.Any {
	t.Helper()
	packed, err := anypb.New(message)
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func (f *workloadObservationTestFixture) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	if f.creation.GetDone() {
		f.creation.Result = &operation.Operation_Response{Response: observationTestAny(t, f.created)}
	}
	if f.issue.GetDone() {
		f.issue.Result = &operation.Operation_Response{Response: observationTestAny(t, f.issued)}
	}
	replies := map[string]struct {
		query url.Values
		body  []byte
	}{
		createWorkloadServiceAccountPath: {
			query: url.Values{"accountId": {federationAccount}, "filter": {`name = "iori-` + testApp + `"`}, "pageSize": {"2"}},
			body:  federationTestJSON(t, f.list),
		},
		federationPath + "/operations":              {query: url.Values{"pageSize": {"20"}}, body: federationTestJSON(t, f.ops)},
		nativeKanameOperationsPath + federationSAOp: {body: federationTestJSON(t, f.creation)},
		federationPath:                            {body: federationTestJSON(t, f.live)},
		federationPath + "/keys":                  {query: url.Values{"pageSize": {"20"}}, body: federationTestJSON(t, f.keys)},
		nativeKanameOperationsPath + federationOp: {body: federationTestJSON(t, f.issue)},
	}
	return func(w http.ResponseWriter, req *http.Request) {
		reply, ok := replies[req.URL.Path]
		if !ok || req.Method != http.MethodGet || req.URL.RawQuery != reply.query.Encode() ||
			req.Header.Get("Authorization") != "Bearer "+nativeBearer || req.Header.Get("Cookie") != "" {
			t.Errorf("unexpected recovery request method, path, query or credential: %s %s", req.Method, req.URL.Path)
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply.body)
	}
}

func TestObserveWorkloadEnrollmentReadsOriginalEventsAtPinnedOrigin(t *testing.T) {
	fixture := newWorkloadObservationTestFixture(t)
	handler := fixture.handler(t)
	var mu sync.Mutex
	var calls []string
	client := observationTestVerifier(t, func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		calls = append(calls, req.URL.Path)
		mu.Unlock()
		handler(w, req)
	})
	wantAccount := WorkloadServiceAccountTicket{OperationID: federationSAOp, ServiceAccountID: federationSVA}
	account, err := client.ObserveWorkloadEnrollment(t.Context(), fixture.expected, nativeBearer)
	if err != nil || account != wantAccount {
		t.Fatalf("account = %+v, err = %v", account, err)
	}
	wantIssue := ObservedWorkloadFederationIssuance{
		OperationID: federationOp, ClientID: federationClient, ExpiresAt: fixture.issued.GetKey().GetExpiresAt().AsTime(),
		ServiceAccountID: federationSVA, ServiceAccountOperationID: federationSAOp,
	}
	issue, err := client.ObserveWorkloadFederationIssuance(t.Context(), fixture.expected, observationTestAudience, nativeBearer)
	if err != nil || issue != wantIssue {
		t.Fatalf("issuance = %+v, err = %v", issue, err)
	}

	mu.Lock()
	defer mu.Unlock()
	accountReads := []string{
		createWorkloadServiceAccountPath, federationPath + "/operations",
		nativeKanameOperationsPath + federationSAOp, federationPath,
	}
	wantCalls := slices.Concat(accountReads, accountReads, []string{federationPath + "/keys", nativeKanameOperationsPath + federationOp})
	if !slices.Equal(calls, wantCalls) {
		t.Fatalf("reads = %v, want %v", calls, wantCalls)
	}
}

func TestObserveWorkloadEnrollmentRejectsIncompleteOrUncorroboratedAccounts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*workloadObservationTestFixture)
	}{
		{"missing candidate", func(f *workloadObservationTestFixture) { f.list.ServiceAccounts = nil }},
		{"ambiguous candidate", func(f *workloadObservationTestFixture) {
			f.list.ServiceAccounts = append(f.list.ServiceAccounts, proto.CloneOf(f.live))
		}},
		{"truncated candidate list", func(f *workloadObservationTestFixture) { f.list.NextPageToken = "continued" }},
		{"truncated operation list", func(f *workloadObservationTestFixture) { f.ops.NextPageToken = "continued" }},
		{"other account in name list", func(f *workloadObservationTestFixture) {
			f.list.ServiceAccounts[0].AccountId = "acc1123456789abcdefg"
		}},
		{"mutable marker added later", func(f *workloadObservationTestFixture) { f.created.Labels = nil }},
		{"operation owned by another human", func(f *workloadObservationTestFixture) {
			f.ops.Operations[0].PrincipalId, f.ops.Operations[0].CreatedBy = "usr1123456789abcdefg", "usr1123456789abcdefg"
		}},
		{"exact operation owned by another human", func(f *workloadObservationTestFixture) {
			f.creation.PrincipalId, f.creation.CreatedBy = "usr1123456789abcdefg", "usr1123456789abcdefg"
		}},
		{"duplicate operation", func(f *workloadObservationTestFixture) {
			f.ops.Operations = append(f.ops.Operations, proto.CloneOf(f.ops.Operations[0]))
		}},
		{"operation ID mismatch", func(f *workloadObservationTestFixture) { f.creation.Id = federationOp }},
		{"pending creation", func(f *workloadObservationTestFixture) { f.creation.Done = false }},
		{"creation precedes reservation", func(f *workloadObservationTestFixture) {
			f.creation.CreatedAt = timestamppb.New(f.expected.ReservationCreatedAt.Add(-time.Second))
		}},
		{"marker removed on live SA", func(f *workloadObservationTestFixture) { f.live.Labels = nil }},
		{"live SA disabled", func(f *workloadObservationTestFixture) { f.live.Enabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadObservationTestFixture(t)
			tc.change(fixture)
			client := observationTestVerifier(t, fixture.handler(t))
			got, err := client.ObserveWorkloadEnrollment(t.Context(), fixture.expected, nativeBearer)
			if !errors.Is(err, ErrNativeWorkloadEnrollmentRejected) || got != (WorkloadServiceAccountTicket{}) {
				t.Fatalf("account = %+v, err = %v", got, err)
			}
		})
	}
}

func TestObserveWorkloadFederationIssuanceRejectsUnboundOrInactiveKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*workloadObservationTestFixture)
	}{
		{"unreadable or revoked key", func(f *workloadObservationTestFixture) { f.keys.Keys = nil }},
		{"key for another SA", func(f *workloadObservationTestFixture) { f.keys.Keys[0].SvaId = "sva1123456789abcdefg" }},
		{"key for another application", func(f *workloadObservationTestFixture) { f.keys.Keys[0].Name = "another-app" }},
		{"key from another registrant", func(f *workloadObservationTestFixture) { f.keys.Keys[0].CreatedByUserId = "usr1123456789abcdefg" }},
		{"live key without reservation marker", func(f *workloadObservationTestFixture) { f.keys.Keys[0].Labels = nil }},
		{"ambiguous reservation key", func(f *workloadObservationTestFixture) {
			duplicate := proto.CloneOf(f.keys.Keys[0])
			duplicate.Id = "soc1123456789abcdefg"
			f.keys.Keys = append(f.keys.Keys, duplicate)
		}},
		{"issue missing from caller's operation history", func(f *workloadObservationTestFixture) {
			f.ops.Operations = f.ops.Operations[:1]
		}},
		{"historical key without reservation marker", func(f *workloadObservationTestFixture) { f.issued.Key.Labels = nil }},
		{"pending issue", func(f *workloadObservationTestFixture) { f.issue.Done = false }},
		{"issue for another audience", func(f *workloadObservationTestFixture) { f.issued.Audiences = []string{"urn:other"} }},
		{"issue with extra audience", func(f *workloadObservationTestFixture) {
			f.issued.Audiences = append(f.issued.Audiences, "urn:other")
		}},
		{"expiry mismatch", func(f *workloadObservationTestFixture) {
			f.keys.Keys[0].ExpiresAt = timestamppb.New(f.issued.Key.ExpiresAt.AsTime().Add(time.Minute))
		}},
		{"expired key", func(f *workloadObservationTestFixture) {
			f.keys.Keys[0].ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
			f.issued.Key.ExpiresAt = proto.CloneOf(f.keys.Keys[0].ExpiresAt)
		}},
		{"returned secret", func(f *workloadObservationTestFixture) { f.issued.Secret = nativeBearer }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadObservationTestFixture(t)
			tc.change(fixture)
			client := observationTestVerifier(t, fixture.handler(t))
			got, err := client.ObserveWorkloadFederationIssuance(t.Context(), fixture.expected, observationTestAudience, nativeBearer)
			if !errors.Is(err, ErrNativeWorkloadEnrollmentRejected) || got != (ObservedWorkloadFederationIssuance{}) ||
				strings.Contains(err.Error(), nativeBearer) {
				t.Fatalf("unexpected treatment of unverified issue: %+v, %v", got, err)
			}
		})
	}
}

func TestObserveWorkloadEnrollmentRejectsUnverifiedCoordinatesBeforeSendingBearer(t *testing.T) {
	client := observationTestVerifier(t, func(w http.ResponseWriter, req *http.Request) {
		t.Error("invalid reservation coordinates reached Kaname")
		http.NotFound(w, req)
	})
	for _, change := range []func(*NativeWorkloadEnrollmentObservation){
		func(e *NativeWorkloadEnrollmentObservation) { e.AccountID = "other" },
		func(e *NativeWorkloadEnrollmentObservation) { e.ApplicationID += `" OR true` },
		func(e *NativeWorkloadEnrollmentObservation) { e.SubjectID = "service_account:" + federationSVA },
		func(e *NativeWorkloadEnrollmentObservation) { e.ReservationOperationID = federationSAOp },
		func(e *NativeWorkloadEnrollmentObservation) { e.ReservationCreatedAt = time.Time{} },
	} {
		expected := newWorkloadObservationTestFixture(t).expected
		change(&expected)
		if _, err := client.ObserveWorkloadEnrollment(t.Context(), expected, nativeBearer); !errors.Is(err, ErrNativeWorkloadEnrollmentRejected) {
			t.Fatal("unverified coordinates were accepted")
		}
	}
}

func observationTestVerifier(t *testing.T, handler http.HandlerFunc) *WorkloadEnrollmentVerifier {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{observationTestOrigin},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	client, err := NewWorkloadEnrollmentVerifier("https://"+observationTestOrigin, roots, defaultRequestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)

	// Real TLS and HTTP over an in-memory connection keep the test on the
	// verifier's normal read path without opening a listener.
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{
		{Certificate: [][]byte{der}, PrivateKey: privateKey},
	}}
	client.transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != observationTestOrigin+":443" {
			return nil, fmt.Errorf("unexpected recovery origin %q", address)
		}
		clientConn, serverConn := net.Pipe()
		_ = serverConn.SetDeadline(time.Now().Add(defaultRequestTimeout))
		go func() {
			defer serverConn.Close()
			peer := tls.Server(serverConn, serverConfig)
			if peer.HandshakeContext(ctx) != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(peer))
			if err != nil {
				return
			}
			defer req.Body.Close()
			recorder := httptest.NewRecorder()
			handler(recorder, req)
			response := recorder.Result()
			defer response.Body.Close()
			response.Close = true
			_ = response.Write(peer)
		}()
		return clientConn, nil
	}
	return client
}

func TestObserveWorkloadEnrollmentBoundsOperationPagination(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lastPage  int
		wantPages int
	}{
		{"candidate on second page", 2, 2},
		{"incomplete within page budget", 0, workloadObservationMaxPages},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadObservationTestFixture(t)
			fallback := fixture.handler(t)
			updating := observationTestAny(t, &iamv1.UpdateServiceAccountMetadata{
				AccountId: federationAccount, ServiceAccountId: federationSVA,
			})
			pages := make(map[string][]byte)
			for page := 1; page <= tc.wantPages; page++ {
				var cursor string
				if page != 1 {
					cursor = fmt.Sprintf("cursor-%d", page)
				}
				list := new(iamv1.ListServiceAccountOperationsResponse)
				if page == tc.lastPage {
					list = fixture.ops
				} else {
					list.NextPageToken = fmt.Sprintf("cursor-%d", page+1)
					for index := range workloadObservationPageSize {
						list.Operations = append(list.Operations, &operation.Operation{
							Id:            fmt.Sprintf("iop%017d", page*workloadObservationPageSize+index),
							PrincipalType: "user", PrincipalId: observationTestUser, CreatedBy: observationTestUser, Metadata: updating,
						})
					}
				}
				pages[cursor] = federationTestJSON(t, list)
			}
			var mu sync.Mutex
			var reads int
			client := observationTestVerifier(t, func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != federationPath+"/operations" {
					fallback(w, req)
					return
				}
				mu.Lock()
				reads++
				mu.Unlock()
				query := req.URL.Query()
				body := pages[query.Get("pageToken")]
				if body == nil || req.Method != http.MethodGet ||
					query.Get("pageSize") != "20" || req.Header.Get("Authorization") != "Bearer "+nativeBearer {
					t.Error("operation history query exceeded its scope")
					http.NotFound(w, req)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			})
			ticket, err := client.ObserveWorkloadEnrollment(t.Context(), fixture.expected, nativeBearer)
			if tc.lastPage != 0 {
				if err != nil || ticket.OperationID != federationSAOp || ticket.ServiceAccountID != federationSVA {
					t.Fatalf("paged proof did not recover the account: %+v, %v", ticket, err)
				}
			} else if !errors.Is(err, ErrNativeWorkloadEnrollmentRejected) || ticket != (WorkloadServiceAccountTicket{}) {
				t.Fatalf("incomplete history produced a ticket: %+v, %v", ticket, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if reads != tc.wantPages {
				t.Fatalf("read %d history pages, want %d", reads, tc.wantPages)
			}
		})
	}
}
