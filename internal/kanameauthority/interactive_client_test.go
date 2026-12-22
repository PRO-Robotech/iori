// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	testEnrollmentPrefix   = "spiffe://kaname.test/ns/prt-kaname/sa/"
	testEnrollmentEdge     = "spiffe://kaname.test/ns/prt-iori/sa/kacho-api-gateway"
	testEnrollmentIssuer   = "https://127.0.0.1:9096"
	testEnrollmentAudience = "https://iori.test"
	testEnrollmentID       = "ic-0123456789abcdefg"
	testEnrollmentOAuthID  = "oic-0123456789abcdefg"
	redactEnrollmentError  = "test-only upstream payload marker"
)

var testEnrollmentSecret = base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func TestInteractiveClientBrowserEnrollmentProfile(t *testing.T) {
	const browserCallback = "https://iori-console.prt-iori.svc.cluster.local/console/oauth/callback"
	const cliCallback = "https://portal.test/cli/v1/oauth/callback"
	const browserName = "iori-gateway-browser"
	const browserAudience = "https://iori-api.prt-iori.svc.cluster.local"
	for _, tc := range []struct {
		name, client, purpose, callback, audience string
		valid                                     bool
	}{
		{"browser", browserName, "browser", browserCallback, browserAudience, true},
		{"browser name swap", "iori-cli-primary", "browser", browserCallback, browserAudience, false},
		{"browser purpose swap", browserName, "primary", browserCallback, browserAudience, false},
		{"browser callback swap", browserName, "browser", cliCallback, browserAudience, false},
		{"browser origin swap", browserName, "browser", "https://portal.test" + cliportal.BrowserOAuthCallbackPath, browserAudience, false},
		{"browser callback query", browserName, "browser", browserCallback + "?x=1", browserAudience, false},
		{"browser audience swap", browserName, "browser", browserCallback, testEnrollmentAudience, false},
		{"primary", "iori-cli-primary", "primary", cliCallback, testEnrollmentAudience, true},
		{"primary with browser callback", "iori-cli-primary", "primary", browserCallback, browserAudience, false},
		{"operator", "iori-portal-test", "", cliCallback, testEnrollmentAudience, true},
		{"operator with browser callback", "iori-portal-test", "", browserCallback, browserAudience, false},
		{"operator with reserved name", browserName, "", cliCallback, testEnrollmentAudience, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels := map[string]string{"iori-attempt": "test-attempt"}
			if tc.purpose != "" {
				labels["iori-enrollment-purpose"] = tc.purpose
			}
			spec := InteractiveClientSpec{Name: tc.client, RedirectURI: tc.callback, Audience: tc.audience, Labels: labels}
			if err := spec.validate(); (err == nil) != tc.valid {
				t.Fatalf("unexpected profile validation result: %v", err)
			}
		})
	}

	spec := InteractiveClientSpec{Name: browserName, RedirectURI: browserCallback, Audience: browserAudience,
		Labels: map[string]string{"iori-enrollment-purpose": "browser"}}
	client := &iamv1.InteractiveClient{
		Id: testEnrollmentID, ClientId: testEnrollmentOAuthID, Name: browserName, Labels: spec.Labels,
		RedirectUris: []string{browserCallback}, Audiences: []string{browserAudience},
		GrantTypes: []string{"authorization_code", "refresh_token"}, Status: iamv1.InteractiveClient_ACTIVE,
		TokenEndpointAuthMethod: "client_secret_basic",
	}
	if !spec.matches(client, testEnrollmentID, testEnrollmentOAuthID) {
		t.Fatal("confidential browser readback was rejected")
	}
	client.TokenEndpointAuthMethod = "none"
	if spec.matches(client, testEnrollmentID, testEnrollmentOAuthID) {
		t.Fatal("public browser readback was accepted")
	}
}

func TestBootstrapMetadataCarriesExactPrincipal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "ambient", "x-kacho-principal-type", "user",
		"x-kacho-principal-id", "another-caller")
	scoped := bootstrapMetadata(ctx, bootstrapPrincipalID)
	md, _ := metadata.FromOutgoingContext(scoped)
	principal, kind := md.Get("x-kacho-principal-id"), md.Get("x-kacho-principal-type")
	if len(md) != 2 || len(principal) != 1 || principal[0] != bootstrapPrincipalID || len(kind) != 1 || kind[0] != "service_account" {
		t.Fatal("bootstrap metadata must contain only the confirmed service account type and ID")
	}
	wantDeadline, _ := ctx.Deadline()
	if got, ok := scoped.Deadline(); !ok || !got.Equal(wantDeadline) {
		t.Fatal("bootstrap metadata lost the caller's deadline")
	}
}

func TestInteractiveClientEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name           string
		mode           string
		selectAudience bool
		createCode     codes.Code
		want           error
		stage          string
		confirmation   int32
		creates        int32
		reads          int32
	}{
		{name: "mint confirm create verify", confirmation: 2, creates: 1, reads: 2},
		{name: "select an explicit audience", selectAudience: true, confirmation: 2, creates: 1, reads: 2},
		{name: "selected audience changed before get", mode: "audience drift", selectAudience: true,
			want: ErrInteractiveClientOutcomeUnknown, stage: "profile mismatch", confirmation: 1, creates: 1, reads: 1},
		{name: "wrong signed audience", mode: "audience", want: errBootstrapIdentity, stage: "bootstrap claims"},
		{name: "different authenticated actor", mode: "actor", want: errBootstrapIdentity, stage: "WhoAmI", confirmation: 1},
		{name: "authenticated without administrative relation", mode: "no admin", want: errBootstrapIdentity, stage: "WhoAmI", confirmation: 1},
		{name: "identity endpoint redirect", mode: "redirect", want: errBootstrapIdentity, stage: "WhoAmI", confirmation: 1},
		{name: "already existing name", createCode: codes.AlreadyExists, want: ErrInteractiveClientExists, confirmation: 1, creates: 1},
		{name: "permission refused", createCode: codes.PermissionDenied, want: ErrInteractiveClientNotCreated, confirmation: 1, creates: 1},
		{name: "authentication refused", createCode: codes.Unauthenticated, want: ErrInteractiveClientNotCreated, confirmation: 1, creates: 1},
		{name: "input refused", createCode: codes.InvalidArgument, want: ErrInteractiveClientNotCreated, confirmation: 1, creates: 1},
		{name: "unavailable creation", createCode: codes.Unavailable, want: ErrInteractiveClientOutcomeUnknown, confirmation: 1, creates: 1},
		{name: "canceled creation", createCode: codes.Canceled, want: ErrInteractiveClientOutcomeUnknown, confirmation: 1, creates: 1},
		{name: "creation deadline", createCode: codes.DeadlineExceeded, want: ErrInteractiveClientOutcomeUnknown, confirmation: 1, creates: 1},
		{name: "internal creation error", createCode: codes.Internal, want: ErrInteractiveClientOutcomeUnknown, confirmation: 1, creates: 1},
		{name: "refusal in operation", mode: "failed operation", want: ErrInteractiveClientOutcomeUnknown, stage: "Create operation", confirmation: 1, creates: 1},
		{name: "missing live response secret", mode: "empty secret", want: ErrInteractiveClientOutcomeUnknown, stage: "profile mismatch", confirmation: 1, creates: 1},
		{name: "client changed before get", mode: "drift", want: ErrInteractiveClientOutcomeUnknown, stage: "profile mismatch", confirmation: 1, creates: 1, reads: 1},
		{name: "get refused", mode: "read error", want: ErrInteractiveClientOutcomeUnknown, stage: "Get readback", confirmation: 1, creates: 1, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, wire := newInteractiveClientFixture(t, tc.mode, tc.selectAudience, tc.createCode)
			client, err := OpenInteractiveClient(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })

			// The provisioner discards metadata supplied by its caller.
			ctx := metadata.AppendToOutgoingContext(t.Context(), "x-kacho-principal-id", "untrusted", "authorization", "untrusted")
			result, err := client.Create(ctx, wire.spec)
			defer clear(result.ClientSecret)
			if !errors.Is(err, tc.want) || err != nil && strings.Contains(err.Error(), redactEnrollmentError) {
				t.Fatalf("unexpected error class: %v", err)
			}
			if code, ok := InteractiveClientCreateStatus(err); code != tc.createCode || ok != (tc.createCode != codes.OK) {
				t.Fatalf("unexpected Create RPC status: %v, %v", code, ok)
			}
			if stage := InteractiveClientFailureStage(err); stage != tc.stage {
				t.Fatalf("unexpected enrollment failure stage %q (want %q)", stage, tc.stage)
			}
			if tc.want != nil {
				if result.ID != "" || result.ClientID != "" || len(result.ClientSecret) != 0 {
					t.Fatal("failed enrollment returned credential material")
				}
			} else {
				if result.ID != testEnrollmentID || result.ClientID != testEnrollmentOAuthID || string(result.ClientSecret) != testEnrollmentSecret {
					t.Fatal("successful enrollment did not deliver the expected credentials")
				}
				if strings.Contains(fmt.Sprintf("%#v", result), testEnrollmentSecret) {
					t.Fatal("formatted result exposed credential material")
				}
				if err := client.Verify(ctx, wire.spec, result.ID, result.ClientID); err != nil {
					t.Fatalf("previously delivered receipt did not verify: %v", err)
				}
			}
			if wire.confirmations.Load() != tc.confirmation || wire.creates.Load() != tc.creates || wire.reads.Load() != tc.reads {
				t.Fatal("unexpected identity confirmation, mutation or readback calls")
			}
		})
	}
}

func TestPrepareInteractiveClientCreateSnapshotsAndRunsOnce(t *testing.T) {
	config, wire := newInteractiveClientFixture(t, "", true, codes.OK)
	client, err := OpenInteractiveClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	spec := wire.spec
	spec.Labels = maps.Clone(spec.Labels)
	create, finish, err := client.PrepareCreate(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if wire.mints.Load() != 1 || wire.confirmations.Load() != 1 || wire.creates.Load() != 0 || wire.reads.Load() != 0 {
		t.Fatal("preparation did not stop after Mint and WhoAmI")
	}
	spec.Labels["iori-attempt"] = "changed-after-preparation"

	type result struct {
		credentials InteractiveClientCredentials
		err         error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for range cap(results) {
		go func() {
			<-start
			credentials, err := create()
			results <- result{credentials: credentials, err: err}
		}()
	}
	close(start)
	var successes int
	for range cap(results) {
		got := <-results
		if got.err == nil {
			successes++
			if got.credentials.ID != testEnrollmentID || got.credentials.ClientID != testEnrollmentOAuthID ||
				string(got.credentials.ClientSecret) != testEnrollmentSecret {
				t.Error("the successful invocation did not deliver the expected credentials")
			}
			clear(got.credentials.ClientSecret)
			continue
		}
		if !errors.Is(got.err, errInteractiveCreateUsed) || !emptyInteractiveCredentials(got.credentials) {
			t.Errorf("parallel invocation did not reject credential delivery: %v", got.err)
		}
	}
	if successes != 1 || wire.mints.Load() != 1 || wire.confirmations.Load() != 1 || wire.creates.Load() != 1 || wire.reads.Load() != 1 {
		t.Fatal("prepared action did not create and read back exactly once")
	}
	credentials, err := create()
	if !errors.Is(err, errInteractiveCreateUsed) || !emptyInteractiveCredentials(credentials) {
		t.Fatalf("repeated invocation did not reject credential delivery: %v", err)
	}
	for rpc, remaining := range map[string]time.Duration{
		"Mint":   time.Duration(wire.mintDeadline.Load()),
		"Create": time.Duration(wire.createDeadline.Load()),
		"Get":    time.Duration(wire.readDeadline.Load()),
	} {
		if remaining <= callTimeout || remaining > 21*time.Second {
			t.Errorf("%s did not receive a longer, bounded deadline: %v", rpc, remaining)
		}
	}
}

func TestPrepareInteractiveClientCreateStopsOnCancellation(t *testing.T) {
	for _, mode := range []string{"cancel parent", "release preparation", "close provisioner"} {
		t.Run(mode, func(t *testing.T) {
			config, wire := newInteractiveClientFixture(t, "", false, codes.OK)
			client, err := OpenInteractiveClient(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			create, finish, err := client.PrepareCreate(ctx, wire.spec)
			if err != nil {
				t.Fatal(err)
			}
			defer finish()
			switch mode {
			case "cancel parent":
				cancel()
			case "release preparation":
				finish()
			case "close provisioner":
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			}
			credentials, err := create()
			if !errors.Is(err, ErrInteractiveClientNotCreated) || !emptyInteractiveCredentials(credentials) {
				t.Fatalf("abandoned preparation did not refuse credential delivery: %v", err)
			}
			if wire.mints.Load() != 1 || wire.confirmations.Load() != 1 || wire.creates.Load() != 0 || wire.reads.Load() != 0 {
				t.Fatal("abandoned preparation issued Create or Get")
			}
		})
	}
}

func TestPrepareInteractiveClientCreateRefusesUnconfirmedActor(t *testing.T) {
	for _, tc := range []struct {
		mode, stage   string
		confirmations int32
	}{
		{mode: "mint error", stage: "Mint"},
		{mode: "audience", stage: "bootstrap claims"},
		{mode: "actor", stage: "WhoAmI", confirmations: 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			config, wire := newInteractiveClientFixture(t, tc.mode, false, codes.OK)
			client, err := OpenInteractiveClient(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			create, finish, err := client.PrepareCreate(t.Context(), wire.spec)
			if create != nil || finish != nil || !errors.Is(err, ErrInteractiveClientNotCreated) ||
				InteractiveClientFailureStage(err) != tc.stage || strings.Contains(err.Error(), redactEnrollmentError) {
				t.Fatalf("unconfirmed preparation did not fail safely: %v", err)
			}
			if wire.mints.Load() != 1 || wire.confirmations.Load() != tc.confirmations || wire.creates.Load() != 0 || wire.reads.Load() != 0 {
				t.Fatal("unconfirmed preparation made unexpected RPCs")
			}
		})
	}
}

func emptyInteractiveCredentials(credentials InteractiveClientCredentials) bool {
	return credentials.ID == "" && credentials.ClientID == "" && len(credentials.ClientSecret) == 0
}

func TestInteractiveClientEnrollmentRejectsUntrustedConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*InteractiveClientConfig)
	}{
		{name: "seeder offered as edge", change: func(c *InteractiveClientConfig) { c.Edge.TLS = c.Mint.TLS }},
		{name: "unexpected edge pin", change: func(c *InteractiveClientConfig) { c.Edge.PeerURI = testEnrollmentPrefix + "other" }},
		{name: "unexpected edge namespace", change: func(c *InteractiveClientConfig) { c.EdgeNamespace = "prt-kaname" }},
		{name: "identity for a different issuer host", change: func(c *InteractiveClientConfig) { c.IdentityURL = "https://other.test/iam/v1/me" }},
		{name: "insecure identity TLS", change: func(c *InteractiveClientConfig) { c.IdentityTLS.InsecureSkipVerify = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, _ := newInteractiveClientFixture(t, "", false, codes.OK)
			tc.change(&config)
			client, err := OpenInteractiveClient(config)
			if err == nil || client != nil {
				t.Fatal("accepted an untrusted installation profile")
			}
		})
	}
}

type interactiveClientFixture struct {
	iamv1.UnimplementedInternalBootstrapTokenServiceServer
	iamv1.UnimplementedInternalInteractiveClientServiceServer
	*testing.T
	spec                                       InteractiveClientSpec
	issued                                     *iamv1.MintBootstrapTokenResponse
	mode                                       string
	selectedAudience                           string
	createCode                                 codes.Code
	mints, confirmations, creates, reads       atomic.Int32
	mintDeadline, createDeadline, readDeadline atomic.Int64
}

func newInteractiveClientFixture(t *testing.T, mode string, selectAudience bool, createCode codes.Code) (InteractiveClientConfig, *interactiveClientFixture) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	ca := newTestCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		namespace := "prt-kaname"
		if name == "kacho-api-gateway" {
			namespace = "prt-iori"
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), KeyUsage: x509.KeyUsageDigitalSignature,
			NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			URIs: []*url.URL{{Scheme: "spiffe", Host: "kaname.test", Path: "/ns/" + namespace + "/sa/" + name}}}
		if usage == x509.ExtKeyUsageServerAuth {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		return newTestCertificate(t, template, &ca)
	}
	serverCert := issue(2, "kacho-kaname", x509.ExtKeyUsageServerAuth)
	seeder := issue(3, "kacho-bootstrap-seeder", x509.ExtKeyUsageClientAuth)
	edge := issue(4, "kacho-api-gateway", x509.ExtKeyUsageClientAuth)
	audience := testEnrollmentIssuer
	if mode == "audience" {
		audience = "https://different.test"
	}
	fixture := &interactiveClientFixture{T: t, mode: mode, createCode: createCode,
		spec:   InteractiveClientSpec{Name: "iori-portal-test", RedirectURI: "https://portal.test/cli/v1/oauth/callback", Audience: testEnrollmentAudience, Labels: map[string]string{"iori-attempt": "test-attempt"}},
		issued: testBootstrapToken(t, now, audience),
	}
	if selectAudience {
		fixture.selectedAudience = "https://second-audience.test"
		fixture.spec.Audience = fixture.selectedAudience
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12})))
	iamv1.RegisterInternalBootstrapTokenServiceServer(server, fixture)
	iamv1.RegisterInternalInteractiveClientServiceServer(server, fixture)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	identity := httptest.NewUnstartedServer(http.HandlerFunc(fixture.identity))
	identity.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}
	identity.StartTLS()
	t.Cleanup(identity.Close)
	peer := func(client tls.Certificate) Peer {
		return Peer{Address: listener.Addr().String(), PeerURI: testEnrollmentPrefix + "kacho-kaname",
			TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{client}}}
	}
	return InteractiveClientConfig{
		SelectAudience: selectAudience, Mint: peer(seeder), Edge: peer(edge), EdgeNamespace: "prt-iori", IdentityURL: identity.URL + bootstrapIdentityPath,
		IdentityTLS: &tls.Config{RootCAs: roots}, Issuer: testEnrollmentIssuer, BootstrapAudience: testEnrollmentIssuer}, fixture
}

func testBootstrapToken(t *testing.T, now time.Time, audience string) *iamv1.MintBootstrapTokenResponse {
	t.Helper()
	expiry := now.Add(time.Minute)
	claims, err := json.Marshal(map[string]any{"iss": testEnrollmentIssuer, "aud": []string{audience}, "sub": bootstrapPrincipalID,
		"iat": now.Unix(), "exp": expiry.Unix(), "kaname_principal_type": "service_account", "kaname_principal_id": bootstrapPrincipalID})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return &iamv1.MintBootstrapTokenResponse{
		AccessToken: encode([]byte(`{"typ":"at+jwt","alg":"EdDSA"}`)) + "." + encode(claims) + ".c2lnbmF0dXJl",
		TokenType:   "Bearer", PrincipalId: bootstrapPrincipalID, IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(expiry), ExpiresIn: 60,
	}
}

func (f *interactiveClientFixture) MintBootstrapToken(ctx context.Context, _ *iamv1.MintBootstrapTokenRequest) (*iamv1.MintBootstrapTokenResponse, error) {
	f.mints.Add(1)
	f.mintDeadline.Store(remainingInteractiveDeadline(ctx))
	assertCaller(f.T, ctx, testEnrollmentPrefix+"kacho-bootstrap-seeder")
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("authorization")) != 0 || len(md.Get("x-kacho-principal-id")) != 0 {
		f.Error("ambient caller metadata reached Mint")
	}
	if f.mode == "mint error" {
		return nil, status.Error(codes.Unavailable, redactEnrollmentError)
	}
	return f.issued, nil
}

func (f *interactiveClientFixture) identity(w http.ResponseWriter, r *http.Request) {
	f.confirmations.Add(1)
	if r.Method != http.MethodGet || r.URL.Path != bootstrapIdentityPath || r.Header.Get("Authorization") != "Bearer "+f.issued.GetAccessToken() {
		f.Error("identity confirmation did not use the minted credential at the exact endpoint")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.mode == "redirect" {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		return
	}
	subject := "service_account:" + bootstrapPrincipalID
	if f.mode == "actor" {
		subject = "service_account:another-service-account"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"subject": subject, "systemAdmin": f.mode != "no admin"})
}

func (f *interactiveClientFixture) Create(ctx context.Context, req *iamv1.CreateInteractiveClientRequest) (*operationpb.Operation, error) {
	f.creates.Add(1)
	f.createDeadline.Store(remainingInteractiveDeadline(ctx))
	f.assertActor(ctx)
	if req.GetName() != f.spec.Name || len(req.GetRedirectUris()) != 1 || req.GetRedirectUris()[0] != f.spec.RedirectURI ||
		len(req.GetPostLogoutRedirectUris()) != 0 || !maps.Equal(req.GetLabels(), f.spec.Labels) {
		f.Error("native create changed the enrollment profile")
	}
	if (req.Audience != nil) != (f.selectedAudience != "") || req.GetAudience() != f.selectedAudience {
		f.Error("native create did not preserve the configured audience selection mode")
	}
	if f.createCode != codes.OK {
		return nil, status.Error(f.createCode, redactEnrollmentError)
	}
	if f.mode == "failed operation" {
		return &operationpb.Operation{Id: "iop-fixture", Done: true, Result: &operationpb.Operation_Error{
			Error: status.New(codes.PermissionDenied, redactEnrollmentError).Proto(),
		}}, nil
	}
	secret := testEnrollmentSecret
	if f.mode == "empty secret" {
		secret = ""
	}
	response, err := anypb.New(&iamv1.CreateInteractiveClientResponse{InteractiveClient: f.client(), ClientSecret: secret})
	if err != nil {
		return nil, status.Error(codes.Internal, "test fixture response")
	}
	return &operationpb.Operation{Id: "iop-fixture", Done: true, Result: &operationpb.Operation_Response{Response: response}}, nil
}

func (f *interactiveClientFixture) Get(ctx context.Context, req *iamv1.GetInteractiveClientRequest) (*iamv1.InteractiveClient, error) {
	f.reads.Add(1)
	f.readDeadline.Store(remainingInteractiveDeadline(ctx))
	f.assertActor(ctx)
	if f.mode == "read error" {
		return nil, status.Error(codes.Unavailable, redactEnrollmentError)
	}
	if req.GetInteractiveClientId() != testEnrollmentID {
		return nil, status.Error(codes.NotFound, "test fixture ID")
	}
	client := f.client()
	if f.mode == "drift" {
		client.Labels = map[string]string{"iori-attempt": "other-attempt"}
	}
	if f.mode == "audience drift" {
		client.Audiences = []string{testEnrollmentAudience}
	}
	return client, nil
}

func remainingInteractiveDeadline(ctx context.Context) int64 {
	if deadline, ok := ctx.Deadline(); ok {
		return int64(time.Until(deadline))
	}
	return 0
}

func (f *interactiveClientFixture) client() *iamv1.InteractiveClient {
	return &iamv1.InteractiveClient{Id: testEnrollmentID, ClientId: testEnrollmentOAuthID, Name: f.spec.Name,
		Labels: f.spec.Labels, RedirectUris: []string{f.spec.RedirectURI}, Audiences: []string{f.spec.Audience},
		Status: iamv1.InteractiveClient_ACTIVE, GrantTypes: []string{"authorization_code", "refresh_token"}, TokenEndpointAuthMethod: "client_secret_basic"}
}

func (f *interactiveClientFixture) assertActor(ctx context.Context) {
	f.Helper()
	assertCaller(f.T, ctx, testEnrollmentEdge)
	md, _ := metadata.FromIncomingContext(ctx)
	ids, types := md.Get("x-kacho-principal-id"), md.Get("x-kacho-principal-type")
	if len(ids) != 1 || ids[0] != bootstrapPrincipalID || len(types) != 1 || types[0] != "service_account" || len(md.Get("authorization")) != 0 || f.confirmations.Load() == 0 {
		f.Error("native call lacked the authenticated bootstrap actor or received ambient credentials")
	}
}
