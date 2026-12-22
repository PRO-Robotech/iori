package access

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
)

func TestKanameExactAndFresh(t *testing.T) {
	ctx := WithTraceID(context.Background(), "request-123")
	ctx = metadata.AppendToOutgoingContext(ctx, "x-presented-principal", "user:fake")
	authority, fixture := newAuthority(t)
	actor, err := authority.Authenticate(ctx, fixture.bearer)
	if err != nil || actor.SubjectID != "user:usr1" || actor.ClientID != "portal" || actor.Level != 2 || !actor.ExpiresAt.After(time.Now()) {
		t.Fatalf("Authenticate returned actor %+v, error %v", actor, err)
	}
	fixture.allowed.Store(true)
	allowed, err := authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
	if err != nil || !allowed {
		t.Fatalf("first permission = %v, %v", allowed, err)
	}
	fixture.allowed.Store(false)
	allowed, err = authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
	if err != nil || allowed || fixture.checks.Load() != 2 {
		t.Fatalf("second permission = %v, %v, %d calls", allowed, err, fixture.checks.Load())
	}
	fixture.permissionFailure.Store(true)
	allowed, err = authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
	if !errors.Is(err, ErrUnavailable) || allowed || apierror.SourceOf(err) != apierror.SourceKaname {
		t.Fatalf("peer permission refusal = %v, %v", allowed, err)
	}
	actor.SubjectID = "user:other"
	if _, err := authority.Check(ctx, actor, "iori_environment:env1", "v_writespec"); !errors.Is(err, ErrUnauthenticated) || fixture.checks.Load() != 3 {
		t.Fatalf("modified actor reached authority, error %v", err)
	}
	fixture.revoked.Store(true)
	actor.SubjectID = "user:usr1"
	if allowed, err := authority.Check(ctx, actor, "iori_environment:env1", "v_writespec"); allowed ||
		!errors.Is(err, ErrUnauthenticated) || fixture.checks.Load() != 3 {
		t.Fatalf("late individual revocation reached permission authority: %v, %v", allowed, err)
	}
	if _, err := authority.Authenticate(ctx, fixture.bearer); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("individual revocation = %v", err)
	}
	if got := fixture.introspections.Load(); got != 6 {
		t.Fatalf("introspection calls = %d, want 6", got)
	}
	if got := fixture.sessionChecks.Load(); got != 6 {
		t.Fatalf("individual revocation calls = %d, want 6", got)
	}
}

func TestKanameHandshakeCutoffCancelsConcurrentIntrospection(t *testing.T) {
	const requests = 2
	cutoff := time.Now().Add(3 * time.Second).Truncate(time.Second)
	serverCertificate, serverLeaf := selfSignedTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    cutoff.Add(-time.Minute),
		NotAfter:     cutoff,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	})
	clientCertificate, clientCA := testCertificate(t)
	clientRoots, serverRoots := x509.NewCertPool(), x509.NewCertPool()
	clientRoots.AddCert(clientCA)
	serverRoots.AddCert(serverLeaf)

	awaitCutoff := time.NewTimer(time.Until(cutoff.Add(time.Second)))
	defer awaitCutoff.Stop()
	handshakes := make(chan struct{}, requests)
	allowHandshakes := make(chan struct{})
	bodyStarted := make(chan struct{}, requests)
	serverCanceled := make(chan struct{}, requests)
	bearer := testJWT(t, testClaims())
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || r.PostFormValue("token") != bearer || len(r.TLS.VerifiedChains) == 0 {
			t.Error("introspection did not receive the bearer over mTLS")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"active":`)
		w.(http.Flusher).Flush()
		bodyStarted <- struct{}{}
		select {
		case <-r.Context().Done():
			serverCanceled <- struct{}{}
		case <-t.Context().Done():
		}
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCertificate}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	clientTLS := &tls.Config{
		RootCAs: serverRoots, Certificates: []tls.Certificate{clientCertificate},
		VerifyConnection: func(tls.ConnectionState) error {
			handshakes <- struct{}{}
			// Both calls must have bound their HTTP contexts before either
			// handshake can shorten the generation deadline.
			select {
			case <-allowHandshakes:
				return nil
			case <-t.Context().Done():
				return t.Context().Err()
			}
		},
	}
	materialDeadline := cutoff.Add(time.Minute)
	authority := openTestAuthority(t, KanameConfig{
		IntrospectionURL: server.URL + introspectionPath, IAMAddress: server.Listener.Addr().String(),
		Issuer: testIssuer, Audience: testAudience, PortalClientID: "portal", Timeout: 10 * time.Second,
		ReadTLS: func() (KanameTLSMaterial, error) {
			return KanameTLSMaterial{Primary: clientTLS, Deadline: materialDeadline}, nil
		},
	})
	results := make(chan error, requests)
	for range requests {
		go func() {
			_, err := authority.Authenticate(t.Context(), bearer)
			results <- err
		}()
	}
	waitFor := func(events <-chan struct{}, description string) {
		t.Helper()
		for range requests {
			select {
			case <-events:
			case <-awaitCutoff.C:
				t.Fatal(description)
			}
		}
	}
	waitFor(handshakes, "both TLS handshakes did not start")
	close(allowHandshakes)
	waitFor(bodyStarted, "both introspection response bodies did not start")
	for range requests {
		select {
		case err := <-results:
			if !errors.Is(err, ErrUnavailable) || apierror.SourceOf(err) != apierror.SourceKaname || time.Now().Before(cutoff) {
				t.Fatalf("authentication returned %v at %v, expected Kaname unavailable at cutoff %v", err, time.Now(), cutoff)
			}
		case <-awaitCutoff.C:
			t.Fatal("authentication still reading the response after the TLS cutoff")
		}
	}
	waitFor(serverCanceled, "server did not observe cancellation of both introspection calls")
}

func TestKanameSeparateRevocationChannel(t *testing.T) {
	config, iam := testAuthorityConfig(t, testJWT(t, testClaims()))
	revocation := &testKaname{t: t}
	revocationServer := grpc.NewServer()
	iamv1.RegisterInternalSessionRevocationsServiceServer(revocationServer, revocation)
	t.Cleanup(revocationServer.Stop)
	endpoint, clientTLS := startAuthorityServer(t, revocationServer)
	config.RevocationAddress = endpoint.Listener.Addr().String()
	config.RevocationTLSConfig = clientTLS
	authority := openTestAuthority(t, config)

	ctx := WithTraceID(t.Context(), "request-123")
	ctx = metadata.AppendToOutgoingContext(ctx, "x-presented-principal", "user:fake")
	actor, err := authority.Authenticate(ctx, iam.bearer)
	if err != nil {
		t.Fatalf("authenticate through separate revocation channel: %v", err)
	}
	iam.allowed.Store(true)
	allowed, err := authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
	if err != nil || !allowed || iam.checks.Load() != 1 || iam.introspections.Load() != 2 ||
		revocation.sessionChecks.Load() != 2 || iam.sessionChecks.Load() != 0 || revocation.checks.Load() != 0 {
		t.Fatalf("authorities did not receive their separate calls: %v, %v", allowed, err)
	}

	revocation.revoked.Store(true)
	if err := authority.Revalidate(ctx, actor); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("independent revocation result = %v", err)
	}
	revocation.sessionFailure.Store(true)
	allowed, err = authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
	if allowed || !errors.Is(err, ErrUnavailable) || iam.checks.Load() != 1 ||
		revocation.sessionChecks.Load() != 4 || iam.sessionChecks.Load() != 0 {
		t.Fatalf("failed revocation endpoint did not stop permission check: %v, %v", allowed, err)
	}

	config.RevocationTLSConfig = clientTLS.Clone()
	config.RevocationTLSConfig.ServerName = "wrong-authority.example"
	mismatched := openTestAuthority(t, config)
	if _, err := mismatched.Authenticate(ctx, iam.bearer); !errors.Is(err, ErrUnavailable) ||
		revocation.sessionChecks.Load() != 4 || iam.sessionChecks.Load() != 0 {
		t.Fatalf("unverified revocation host reached authority or fallback: %v", err)
	}
}

func TestKanameRejectsIncompleteRevocationChannel(t *testing.T) {
	config, _ := testAuthorityConfig(t, testJWT(t, testClaims()))
	config.RevocationAddress = "revocation.example:443"
	config.RevocationTLSConfig = config.TLSConfig.Clone()
	for _, test := range []struct {
		name   string
		change func(*KanameConfig)
	}{
		{"missing address", func(c *KanameConfig) { c.RevocationAddress = "" }},
		{"URL", func(c *KanameConfig) { c.RevocationAddress = "https://revocation.example:443" }},
		{"zero port", func(c *KanameConfig) { c.RevocationAddress = "revocation.example:0" }},
		{"missing TLS", func(c *KanameConfig) { c.RevocationTLSConfig = nil }},
		{"unverified TLS", func(c *KanameConfig) { c.RevocationTLSConfig.InsecureSkipVerify = true }},
		{"missing explicit roots", func(c *KanameConfig) { c.RevocationTLSConfig.RootCAs = nil }},
		{"empty roots", func(c *KanameConfig) { c.RevocationTLSConfig.RootCAs = x509.NewCertPool() }},
		{"missing certificate", func(c *KanameConfig) { c.RevocationTLSConfig.Certificates = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := config
			bad.RevocationTLSConfig = config.RevocationTLSConfig.Clone()
			test.change(&bad)
			if authority, err := NewKaname(bad); err == nil {
				_ = authority.Close()
				t.Fatal("invalid separate revocation configuration passed")
			}
		})
	}
}

func TestKanameLateTokenCutoffAndAttemptExpiry(t *testing.T) {
	for _, test := range []struct {
		name       string
		claims     map[string]any
		jtiLookups int32
	}{
		{"human subject cutoff", testClaims(), 1},
		{"service-account key cutoff", serviceAccountClaims(), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority, fixture := newAuthorityFor(t, testJWT(t, test.claims))
			authority.serviceAccountClients["sack1"] = "sva1"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			actor, err := authority.Authenticate(ctx, fixture.bearer)
			if err != nil {
				t.Fatal(err)
			}
			fixture.introspectionReply.Store(&testReply{code: 200, body: `{"active":false}`})
			allowed, err := authority.Check(ctx, actor, "iori_environment:env1", "v_writespec")
			if allowed || !errors.Is(err, ErrUnauthenticated) || fixture.checks.Load() != 0 ||
				fixture.introspections.Load() != 2 || fixture.sessionChecks.Load() != test.jtiLookups {
				t.Fatalf("late inactive credential did not stop authorization: %v, %v", allowed, err)
			}
			cancel()
			allowed, err = authority.Check(context.Background(), actor, "iori_environment:env1", "v_writespec")
			if allowed || !errors.Is(err, ErrUnavailable) || fixture.introspections.Load() != 2 {
				t.Fatalf("ended origin request allowed credential reuse: %v, %v", allowed, err)
			}
		})
	}
}

func TestKanameRevalidateOriginalActor(t *testing.T) {
	authority, fixture := newAuthority(t)
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	actor, err := authority.Authenticate(request, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := authority.CredentialDigest(request, actor); err != nil || digest != sha256.Sum256([]byte(fixture.bearer)) ||
		fixture.introspections.Load() != 2 || fixture.checks.Load() != 0 {
		t.Fatalf("original actor digest verification = %v", err)
	}
	other, otherFixture := newAuthority(t)
	changed := actor
	changed.ClientID = "another-client"
	if err := authority.Revalidate(request, changed); !errors.Is(err, ErrUnauthenticated) || fixture.introspections.Load() != 2 {
		t.Fatalf("changed actor reached credential authority: %v", err)
	}
	if err := other.Revalidate(request, actor); !errors.Is(err, ErrUnauthenticated) || otherFixture.introspections.Load() != 0 {
		t.Fatalf("actor was accepted by an unbound admission: %v", err)
	}
	fixture.revoked.Store(true)
	if digest, err := authority.CredentialDigest(request, actor); !errors.Is(err, ErrUnauthenticated) ||
		digest != ([sha256.Size]byte{}) || fixture.sessionChecks.Load() != 3 {
		t.Fatalf("late Kaname revocation was ignored: %v", err)
	}
	cancel()
	if err := authority.Revalidate(t.Context(), actor); !errors.Is(err, ErrUnavailable) || fixture.introspections.Load() != 3 {
		t.Fatalf("ended attempt reached credential authority: %v", err)
	}
}

func TestKanameRevalidateInstallationController(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, serviceAccountClaims()))
	config.ServiceAccountClients = map[string]string{"sack1": "sva1"}
	authority := openTestAuthority(t, config)
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	// The private listener adds this flag after matching the verified peer profile.
	actor.InstallationController = true
	if err := authority.Revalidate(t.Context(), actor); err != nil || fixture.introspections.Load() != 2 {
		t.Fatalf("installation controller did not revalidate its original credential: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Actor)
	}{
		{"subject", func(a *Actor) { a.SubjectID = "service_account:sva2" }},
		{"client", func(a *Actor) { a.ClientID = "sack2" }},
		{"account", func(a *Actor) { a.AccountID = "acc2" }},
		{"level", func(a *Actor) { a.Level++ }},
		{"expiry", func(a *Actor) { a.ExpiresAt = a.ExpiresAt.Add(time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := actor
			tc.change(&changed)
			if err := authority.Revalidate(t.Context(), changed); !errors.Is(err, ErrUnauthenticated) || fixture.introspections.Load() != 2 {
				t.Fatalf("altered Kaname identity reached introspection: %v", err)
			}
		})
	}
}

func vaultPreflightOK(context.Context) error { return nil }

func TestKanameWithOriginalCredentialRequiresDirectAudience(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
	ordinary := openTestAuthority(t, config)
	direct, err := NewDirectKaname(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Close() })
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	ordinaryActor, err := ordinary.Authenticate(request, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	directActor, err := direct.Authenticate(request, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(fixture.bearer))
	wrongDigest := sha256.Sum256([]byte("another credential"))
	assertRejected := func(authority *DirectKaname, actor Actor, digest [sha256.Size]byte, want error) {
		t.Helper()
		err := authority.WithOriginalCredential(t.Context(), actor, digest, func(context.Context) error {
			t.Error("rejected credential reached preflight")
			return nil
		}, func(context.Context, []byte) error {
			t.Error("rejected credential reached the callback")
			return nil
		})
		if !errors.Is(err, want) {
			t.Fatalf("credential handoff error = %v, want %v", err, want)
		}
	}
	assertRejected(&DirectKaname{Kaname: ordinary}, ordinaryActor, digest, ErrUnavailable)
	assertRejected(direct, ordinaryActor, digest, ErrUnauthenticated)
	assertRejected(direct, directActor, wrongDigest, ErrUnauthenticated)

	var borrowed []byte
	preflightCompleted := false
	err = direct.WithOriginalCredential(request, directActor, digest, func(context.Context) error {
		preflightCompleted = true
		return nil
	}, func(_ context.Context, credential []byte) error {
		if !preflightCompleted || string(credential) != fixture.bearer {
			t.Error("callback did not receive the original credential after preflight")
		}
		borrowed = credential
		return nil
	})
	if err != nil || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatalf("fresh direct credential was not lent and cleared: %v", err)
	}

	cancel()
	assertRejected(direct, directActor, digest, ErrUnavailable)
	if fixture.introspections.Load() != 3 || fixture.sessionChecks.Load() != 3 {
		t.Fatal("only the successful handoff should revalidate the original credential")
	}
}

func TestKanameWithOriginalCredential(t *testing.T) {
	authority, fixture := newAuthority(t)
	deadline := time.Now().Add(30 * time.Second)
	request, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	actor, err := authority.Authenticate(request, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(fixture.bearer))
	shorter := deadline.Add(-10 * time.Second)
	operation, endOperation := context.WithDeadline(t.Context(), shorter)
	defer endOperation()
	for _, test := range []struct {
		ctx      context.Context
		deadline time.Time
	}{
		{context.Background(), deadline},
		{operation, shorter},
	} {
		var borrowed []byte
		calls := 0
		err := authority.withOriginalCredential(test.ctx, actor, digest, vaultPreflightOK, func(ctx context.Context, credential []byte) error {
			calls++
			if got, ok := ctx.Deadline(); !ok || !got.Equal(test.deadline) || string(credential) != fixture.bearer {
				t.Error("exchange did not receive the original credential with the exact deadline")
			}
			borrowed = credential
			credential[0] = 0
			return nil
		})
		if err != nil || calls != 1 || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
			t.Fatalf("original credential was not borrowed once and cleared: %v", err)
		}
	}
	if fixture.introspections.Load() != 3 || fixture.sessionChecks.Load() != 3 || fixture.checks.Load() != 0 {
		t.Fatal("credential handoff did not revalidate on each exchange")
	}
}

func TestKanameOriginalCredentialRejectsUnboundActors(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
	authority := openTestAuthority(t, config)
	other := openTestAuthority(t, config)
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(fixture.bearer))
	changed := actor
	changed.ClientID = "another-client"
	unbound := actor
	unbound.verification = nil
	expired := actor
	expired.ExpiresAt = time.Now().Add(-time.Second)
	expiredVerification := *actor.verification
	expiredVerification.actor.ExpiresAt = expired.ExpiresAt
	expired.verification = &expiredVerification
	for _, test := range []struct {
		name      string
		authority *Kaname
		actor     Actor
	}{
		{"changed actor", authority, changed},
		{"unverified actor", authority, unbound},
		{"expired actor", authority, expired},
		{"different authority instance", other, actor},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.authority.withOriginalCredential(t.Context(), test.actor, digest, vaultPreflightOK, func(context.Context, []byte) error {
				t.Error("credential was lent for an invalid actor")
				return nil
			})
			if !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("invalid actor outcome = %v", err)
			}
		})
	}
	if err := authority.withOriginalCredential(t.Context(), actor, digest, vaultPreflightOK, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("absent exchange callback outcome = %v", err)
	}
	if fixture.introspections.Load() != 1 || fixture.sessionChecks.Load() != 1 {
		t.Fatal("invalid exchange reached credential authority")
	}
}

func TestKanameOriginalCredentialRejectsLateRevocation(t *testing.T) {
	authority, fixture := newAuthority(t)
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(fixture.bearer))
	use := func(context.Context, []byte) error {
		t.Error("credential reached the exchange after revocation")
		return nil
	}
	fixture.revoked.Store(true)
	if err := authority.withOriginalCredential(t.Context(), actor, digest, vaultPreflightOK, use); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("late revocation outcome = %v", err)
	}
	fixture.sessionFailure.Store(true)
	if err := authority.withOriginalCredential(t.Context(), actor, digest, vaultPreflightOK, use); !errors.Is(err, ErrUnavailable) ||
		apierror.SourceOf(err) != apierror.SourceKaname {
		t.Fatalf("revocation dependency outcome = %v", err)
	}
	if fixture.introspections.Load() != 3 || fixture.sessionChecks.Load() != 3 || fixture.checks.Load() != 0 {
		t.Fatal("fresh authority was not consulted before both rejections")
	}
}

func TestKanameOriginalCredentialHonorsSourceCancellation(t *testing.T) {
	for _, stage := range []string{"before admission", "after admission", "in exchange"} {
		t.Run(stage, func(t *testing.T) {
			authority, fixture := newAuthority(t)
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			actor, err := authority.Authenticate(request, fixture.bearer)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(fixture.bearer))
			switch stage {
			case "before admission":
				cancel()
			case "after admission":
				revalidate := actor.verification.revalidate
				actor.verification.revalidate = func(ctx context.Context) error {
					err := revalidate(ctx)
					cancel()
					return err
				}
			}
			var borrowed []byte
			err = authority.withOriginalCredential(context.Background(), actor, digest, vaultPreflightOK, func(ctx context.Context, credential []byte) error {
				if stage != "in exchange" {
					t.Error("credential was lent after source cancellation")
					return nil
				}
				borrowed = credential
				cancel()
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					t.Error("source cancellation did not cancel the exchange context")
				}
				return nil
			})
			if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), fixture.bearer) {
				t.Fatal("ended source attempt did not return a neutral dependency failure")
			}
			if stage == "in exchange" && (len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed)))) {
				t.Fatal("cancelled exchange did not clear its credential buffer")
			}
		})
	}
}

type testVaultExchange func(context.Context, []byte, VaultExchangeRequest) (VaultExchangeResponse, error)

func (f testVaultExchange) ExchangeVaultGrant(ctx context.Context, credential []byte, proofs VaultExchangeRequest) (VaultExchangeResponse, error) {
	return f(ctx, credential, proofs)
}

func TestKanameVaultExchangeUsesOnlyInstalledTransport(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
	proofs := VaultExchangeRequest{MetadataJWS: "metadata-proof", RoleJWS: "role-proof"}
	want := VaultExchangeResponse{JWT: "issued-grant", ExpiresAt: time.Now().Add(time.Second)}
	var borrowed []byte
	preflights, calls := 0, 0
	config.VaultExchange = testVaultExchange(func(ctx context.Context, credential []byte, got VaultExchangeRequest) (VaultExchangeResponse, error) {
		calls++
		outgoing, _ := metadata.FromOutgoingContext(ctx)
		if preflights != 1 || string(credential) != fixture.bearer || got != proofs || len(outgoing) != 0 {
			t.Error("transport did not receive the original credential and its exact proofs after preflight")
		}
		borrowed = credential
		return want, nil
	})
	authority := openTestAuthority(t, config)
	if _, exposed := reflect.TypeOf(authority).MethodByName("WithOriginalCredential"); exposed {
		t.Fatal("ordinary access authority exposes a raw credential callback")
	}
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	copyCredential := actor.verification.credentialCopy
	actor.verification.credentialCopy = func() []byte {
		if preflights != 1 {
			t.Error("credential buffer was created before preflight")
		}
		return copyCredential()
	}
	ctx := metadata.AppendToOutgoingContext(t.Context(), "x-presented-principal", "user:fake")
	response, err := authority.ExchangeVaultGrant(ctx, actor, actor.verification.digest, proofs, func(context.Context) error {
		preflights++
		return nil
	})
	if err != nil || response != want || calls != 1 || preflights != 1 {
		t.Fatalf("Vault exchange did not return the installed transport result: %v", err)
	}
	if len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("transport credential buffer was not cleared")
	}
	for _, material := range []any{proofs, response} {
		encoded, err := json.Marshal(material)
		if err != nil || bytes.Contains(encoded, []byte(proofs.MetadataJWS)) || bytes.Contains(encoded, []byte(proofs.RoleJWS)) ||
			bytes.Contains(encoded, []byte(response.JWT)) {
			t.Fatal("exchange material was exposed through JSON")
		}
	}
}

func TestKanameVaultExchangeStopsBeforeTransport(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
	config.VaultExchange = testVaultExchange(func(context.Context, []byte, VaultExchangeRequest) (VaultExchangeResponse, error) {
		t.Error("transport reached before valid admission and preflight")
		return VaultExchangeResponse{}, nil
	})
	authority := openTestAuthority(t, config)
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	digest := actor.verification.digest
	wrongDigest := digest
	wrongDigest[0] ^= 1
	preflightErr := errors.New("intent changed before exchange")
	for _, test := range []struct {
		name      string
		digest    [sha256.Size]byte
		preflight func(context.Context) error
		want      error
	}{
		{"wrong digest", wrongDigest, func(context.Context) error {
			t.Error("wrong digest reached preflight")
			return nil
		}, ErrUnauthenticated},
		{"missing preflight", digest, nil, ErrUnavailable},
		{"preflight rejection", digest, func(context.Context) error { return preflightErr }, preflightErr},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, err := authority.ExchangeVaultGrant(t.Context(), actor, test.digest, VaultExchangeRequest{}, test.preflight)
			if err != test.want || response != (VaultExchangeResponse{}) {
				t.Fatalf("exchange was not rejected at the expected boundary: %v", err)
			}
		})
	}
	var changed []byte
	actor.verification.credentialCopy = func() []byte {
		changed = []byte(fixture.bearer)
		changed[0] ^= 1
		return changed
	}
	response, err := authority.ExchangeVaultGrant(t.Context(), actor, digest, VaultExchangeRequest{}, vaultPreflightOK)
	if err != ErrUnauthenticated || response != (VaultExchangeResponse{}) || len(changed) == 0 ||
		!bytes.Equal(changed, make([]byte, len(changed))) {
		t.Fatal("digest mismatch in the actual credential buffer did not close exchange and clear the bytes")
	}
	config.VaultExchange = nil
	withoutTransport := openTestAuthority(t, config)
	if _, err := withoutTransport.ExchangeVaultGrant(t.Context(), actor, digest, VaultExchangeRequest{}, vaultPreflightOK); err != ErrUnavailable {
		t.Fatal("exchange without an installed transport did not fail closed")
	}
	config.VaultExchange = testVaultExchange(nil)
	if _, err := NewKaname(config); err == nil {
		t.Fatal("typed nil transport was accepted")
	}
}

func TestKanameVaultExchangeDoesNotReturnSensitiveTransportErrors(t *testing.T) {
	config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
	var transportErr error
	var borrowed []byte
	config.VaultExchange = testVaultExchange(func(_ context.Context, credential []byte, _ VaultExchangeRequest) (VaultExchangeResponse, error) {
		borrowed = credential
		return VaultExchangeResponse{JWT: "unexpected-token"}, errors.Join(transportErr, errors.New(string(credential)))
	})
	authority := openTestAuthority(t, config)
	actor, err := authority.Authenticate(t.Context(), fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{ErrUnauthenticated, ErrVaultExchangeDenied, ErrUnavailable} {
		transportErr = want
		if want == ErrUnavailable {
			transportErr = errors.New("failed exchange")
		}
		response, err := authority.ExchangeVaultGrant(t.Context(), actor, actor.verification.digest, VaultExchangeRequest{}, vaultPreflightOK)
		if err != want || response != (VaultExchangeResponse{}) || len(borrowed) == 0 ||
			!bytes.Equal(borrowed, make([]byte, len(borrowed))) {
			t.Fatal("transport failure did not produce a neutral result and clear the token")
		}
	}
}

func TestKanameVaultExchangeChecksCancellationAroundTransport(t *testing.T) {
	for _, stage := range []string{"preflight", "transport"} {
		t.Run(stage, func(t *testing.T) {
			config, fixture := testAuthorityConfig(t, testJWT(t, testClaims()))
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			config.VaultExchange = testVaultExchange(func(context.Context, []byte, VaultExchangeRequest) (VaultExchangeResponse, error) {
				calls++
				cancel()
				return VaultExchangeResponse{JWT: "late-result"}, nil
			})
			authority := openTestAuthority(t, config)
			actor, err := authority.Authenticate(request, fixture.bearer)
			if err != nil {
				t.Fatal(err)
			}
			response, err := authority.ExchangeVaultGrant(context.Background(), actor, actor.verification.digest, VaultExchangeRequest{}, func(context.Context) error {
				if stage == "preflight" {
					cancel()
				}
				return nil
			})
			if err != ErrUnavailable || response != (VaultExchangeResponse{}) || (calls == 1) != (stage == "transport") {
				t.Fatal("cancelled source was allowed through the exchange boundary")
			}
		})
	}
}

func TestKanameChecksStoredInitiatorWithCurrentCredential(t *testing.T) {
	ctx := WithTraceID(t.Context(), "request-123")
	authority, fixture := newAuthority(t)
	fixture.initiatorQuestion.Store(projectInitiatorQuestion)
	fixture.allowed.Store(true)
	actor, err := authority.Authenticate(ctx, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := authority.CheckProjectEditor(ctx, actor, "user:creator-1", "project-1")
	if err != nil || !allowed || fixture.checks.Load() != 1 {
		t.Fatalf("stored initiator decision = %v, %v", allowed, err)
	}
	fixture.revoked.Store(true)
	allowed, err = authority.CheckProjectEditor(ctx, actor, "user:creator-1", "project-1")
	if !errors.Is(err, ErrUnauthenticated) || allowed || fixture.checks.Load() != 1 {
		t.Fatalf("revoked provisioner attempted stored-subject access: %v, %v", allowed, err)
	}
}

const (
	projectInitiatorQuestion int32 = iota + 1
	environmentInitiatorQuestion
	controllerTargetQuestion
	initiatorApplicationID = "iap-00000000000000001"
	targetControllerID     = "sva00000000000000001"
	targetEnvironmentID    = "ien-00000000000000001"
)

func TestKanameChecksEnvironmentReserverWithCurrentCredential(t *testing.T) {
	ctx := WithTraceID(t.Context(), "request-123")
	authority, fixture := newAuthority(t)
	fixture.initiatorQuestion.Store(environmentInitiatorQuestion)
	fixture.allowed.Store(true)
	actor, err := authority.Authenticate(ctx, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := authority.CheckEnvironmentReserver(ctx, actor, "user:creator-1", initiatorApplicationID)
	if err != nil || !allowed || fixture.checks.Load() != 1 {
		t.Fatalf("stored Environment reserver decision = %v, %v", allowed, err)
	}
	fixture.revoked.Store(true)
	allowed, err = authority.CheckEnvironmentReserver(ctx, actor, "user:creator-1", initiatorApplicationID)
	if !errors.Is(err, ErrUnauthenticated) || allowed || fixture.checks.Load() != 1 {
		t.Fatalf("revoked provisioner attempted Environment reserver check: %v, %v", allowed, err)
	}
}

func TestKanameChecksSelectedControllerWithOriginalOperator(t *testing.T) {
	ctx := WithTraceID(t.Context(), "request-123")
	authority, fixture := newAuthority(t)
	fixture.initiatorQuestion.Store(controllerTargetQuestion)
	fixture.allowed.Store(true)
	actor, err := authority.Authenticate(ctx, fixture.bearer)
	if err != nil {
		t.Fatal(err)
	}

	allowed, err := authority.CheckControllerTarget(ctx, actor, targetControllerID, "project-1", targetEnvironmentID)
	if err != nil || !allowed || fixture.checks.Load() != 4 {
		t.Fatalf("controller decision = %v, %v", allowed, err)
	}
	fixture.controllerDenyAt.Store(8)
	allowed, err = authority.CheckControllerTarget(ctx, actor, targetControllerID, "project-1", targetEnvironmentID)
	if err != nil || allowed || fixture.checks.Load() != 8 {
		t.Fatalf("missing report grant returned %v, %v", allowed, err)
	}
	fixture.revoked.Store(true)
	allowed, err = authority.CheckControllerTarget(ctx, actor, targetControllerID, "project-1", targetEnvironmentID)
	if !errors.Is(err, ErrUnauthenticated) || allowed || fixture.checks.Load() != 8 {
		t.Fatalf("revoked operator made a controller decision: %v, %v", allowed, err)
	}
	allowed, err = authority.CheckControllerTarget(ctx, actor, "user:foreign", "project-1", targetEnvironmentID)
	if !errors.Is(err, ErrUnavailable) || allowed || fixture.checks.Load() != 8 {
		t.Fatalf("invalid controller subject made a decision: %v, %v", allowed, err)
	}
}

func TestKanameIntrospectionFailures(t *testing.T) {
	authority, fixture := newAuthority(t)
	for _, test := range []struct {
		name   string
		code   int
		body   string
		expect error
	}{
		{"inactive", 200, `{"active":false}`, ErrUnauthenticated},
		{"unavailable", 503, `{"error":"introspection_unavailable"}`, ErrUnavailable},
		{"client certificate rejected", 401, `{"error":"client_certificate_required"}`, ErrUnavailable},
		{"redirect", 307, "", ErrUnavailable},
		{"no decision", 200, `{}`, ErrUnavailable},
		{"null decision", 200, `{"active":null}`, ErrUnavailable},
		{"duplicate decision", 200, `{"active":false,"active":true}`, ErrUnavailable},
		{"trailing data", 200, `{"active":true} {}`, ErrUnavailable},
		{"oversized reply", 200, strings.Repeat(" ", maxAuthorityReply) + `{"active":true}`, ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture.introspectionReply.Store(&testReply{code: test.code, body: test.body})
			_, err := authority.Authenticate(t.Context(), fixture.bearer)
			if !errors.Is(err, test.expect) {
				t.Fatalf("authentication error = %v, want %v", err, test.expect)
			}
			if test.expect == ErrUnavailable && apierror.SourceOf(err) != apierror.SourceKaname {
				t.Fatal("unavailable introspection lost its dependency source")
			}
		})
	}
	if fixture.sessionChecks.Load() != 0 || fixture.redirects.Load() != 0 {
		t.Fatal("authentication consulted another endpoint after an unusable introspection reply")
	}
	fixture.introspectionReply.Store(&testReply{code: 200, body: `{"active":true}`})
	fixture.sessionFailure.Store(true)
	if _, err := authority.Authenticate(context.Background(), fixture.bearer); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable session lookup = %v", err)
	}
}

func TestKanameRejectsUnusableProfiles(t *testing.T) {
	authority, fixture := newAuthority(t)
	for _, test := range []struct {
		name  string
		claim string
		value any
	}{
		{"issuer", "iss", "https://different.example"},
		{"audience", "aud", []string{"https://otherproduct.example"}},
		{"client", "client_id", "another-client"},
		{"principal", "kaname_principal_type", "group"},
		{"subject mismatch", "sub", "usr2"},
		{"wildcard subject", "kaname_principal_id", "*"},
		{"ACR", "acr", "99"},
		{"auth time", "auth_time", nil},
		{"JTI", "jti", nil},
		{"expiry", "exp", time.Now().Add(-time.Minute).Unix()},
		{"sender constraint", "cnf", map[string]string{"jkt": "proof"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := testClaims()
			claims[test.claim] = test.value
			if _, err := authority.Authenticate(context.Background(), testJWT(t, claims)); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("authentication error = %v, want unauthenticated", err)
			}
		})
	}
	if fixture.introspections.Load() != 0 {
		t.Fatal("invalid profile reached Kaname")
	}
}

func TestKanameDirectAudienceProfile(t *testing.T) {
	const excluded = "https://excluded.example"
	for _, test := range []struct {
		name    string
		aud     any
		act     json.RawMessage
		direct  bool
		regular bool
	}{
		{name: "scalar", aud: testAudience, direct: true, regular: true},
		{name: "singleton", aud: []string{testAudience}, direct: true, regular: true},
		{name: "multiple", aud: []string{testAudience, "https://other.example"}, regular: true},
		{name: "duplicate", aud: []string{testAudience, testAudience}, regular: true},
		{name: "excluded", aud: []string{testAudience, excluded}},
		{name: "null audience", aud: nil},
		{name: "wrong", aud: "https://other.example"},
		{name: "delegated", aud: testAudience, act: json.RawMessage(`{"sub":"delegate"}`), regular: true},
		{name: "null act", aud: testAudience, act: json.RawMessage(`null`), regular: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := testClaims()
			claims["aud"] = test.aud
			if test.act != nil {
				claims["act"] = test.act
			}
			config, fixture := testAuthorityConfig(t, testJWT(t, claims))
			config.ExcludedAudience = excluded
			for _, mode := range []struct {
				name  string
				exact bool
				admit bool
			}{
				{name: "direct", exact: true, admit: test.direct},
				{name: "regular", admit: test.regular},
			} {
				t.Run(mode.name, func(t *testing.T) {
					config.RequireDirectAudience = mode.exact
					authority := openTestAuthority(t, config)
					calls := fixture.introspections.Load()
					actor, err := authority.Authenticate(t.Context(), fixture.bearer)
					if mode.admit {
						if err != nil || fixture.introspections.Load() != calls+1 {
							t.Fatalf("permitted audience did not reach introspection: %v", err)
						}
						want := ""
						if test.direct {
							want = testAudience
						}
						if actor.DirectAudience != want {
							t.Fatalf("verified direct audience = %q, want %q", actor.DirectAudience, want)
						}
					} else if !errors.Is(err, ErrUnauthenticated) || fixture.introspections.Load() != calls {
						t.Fatalf("invalid profile was not rejected locally: %v", err)
					}
				})
			}
		})
	}
}

func TestKanameServiceAccountRequiresExactClientBinding(t *testing.T) {
	jwt := testJWT(t, serviceAccountClaims())
	authority := &Kaname{kanameProfile: kanameProfile{issuer: testIssuer, audience: testAudience, portalClientID: "portal"}}
	if _, _, err := authority.candidate(jwt, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unconfigured service account = %v", err)
	}
	authority.serviceAccountClients = map[string]string{"sack1": "sva2"}
	if _, _, err := authority.candidate(jwt, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("mismatched service account = %v", err)
	}
	authority.serviceAccountClients["sack1"] = "sva1"
	actor, jti, err := authority.candidate(jwt, nil)
	if err != nil || jti != "" || actor.SubjectID != "service_account:sva1" || actor.ClientID != "sack1" || actor.AccountID != "acc1" || actor.Level != 0 {
		t.Fatalf("service account profile = %+v, JTI %q, error %v", actor, jti, err)
	}
	for _, account := range []string{"", "acc2", " account"} {
		claims := serviceAccountClaims()
		claims["kaname_active_account"] = account
		if _, _, err := authority.candidate(testJWT(t, claims), nil); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("mismatched service account scope accepted: %v", err)
		}
	}
}

type testReply struct {
	code int
	body string
}

type testKaname struct {
	iamv1.UnimplementedInternalIAMServiceServer
	iamv1.UnimplementedInternalSessionRevocationsServiceServer

	t                  *testing.T
	bearer             string
	introspectionReply atomic.Pointer[testReply]
	allowed            atomic.Bool
	revoked            atomic.Bool
	permissionFailure  atomic.Bool
	initiatorQuestion  atomic.Int32
	controllerDenyAt   atomic.Int32
	sessionFailure     atomic.Bool
	introspections     atomic.Int32
	sessionChecks      atomic.Int32
	checks             atomic.Int32
	redirects          atomic.Int32
}

func (k *testKaname) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	call := k.checks.Add(1)
	wantSubject, wantObject, wantRelation := "user:usr1", "iori_environment:env1", "v_writespec"
	switch k.initiatorQuestion.Load() {
	case migrationQuestion:
		wantSubject, wantObject, wantRelation = "user:"+migrationUser, "iori_database:"+migrationSource, "v_migratedatabase"
	case imageImportQuestion:
		wantSubject, wantObject, wantRelation = "user:"+imageImportUser, "iori_application:"+initiatorApplicationID, "v_publishimagerepository"
	case catalogAccountViewerQuestion:
		wantSubject, wantObject, wantRelation = "user:usr1", "account:acc00000000000000001", "viewer"
	case catalogAccountQuestion:
		wantSubject, wantObject, wantRelation = "user:usr1", "account:acc1", "editor"
	case projectInitiatorQuestion:
		wantSubject, wantObject, wantRelation = "user:creator-1", "project:project-1", "editor"
	case environmentInitiatorQuestion:
		wantSubject, wantObject, wantRelation = "user:creator-1", "iori_application:"+initiatorApplicationID, "v_reserveenvironment"
	case controllerTargetQuestion:
		objects := []string{"project:project-1", "iori_environment:" + targetEnvironmentID,
			"iori_environment:" + targetEnvironmentID, "iori_environment:" + targetEnvironmentID}
		relations := []string{"v_get", "v_readcontrollertarget", "v_reportassignmentbarrier", "v_reportstatus"}
		index := (call - 1) % 4
		wantSubject, wantObject, wantRelation = "service_account:"+targetControllerID, objects[index], relations[index]
	}
	if req.SubjectId != wantSubject || req.Object != wantObject || req.Relation != wantRelation ||
		req.Consistency != iamv1.CheckRequest_HIGHER_CONSISTENCY || req.TraceId != "request-123" ||
		len(metadata.ValueFromIncomingContext(ctx, "x-presented-principal")) != 0 {
		k.t.Error("permission question did not preserve its exact subject, object, relation, trace and consistency")
		return nil, status.Error(codes.InvalidArgument, "unexpected check")
	}
	if k.permissionFailure.Load() {
		return nil, status.Error(codes.PermissionDenied, "peer has no profile for this call")
	}
	return &iamv1.CheckResponse{Allowed: k.allowed.Load() && k.controllerDenyAt.Load() != call}, nil
}

func (k *testKaname) IsRevoked(ctx context.Context, req *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	k.sessionChecks.Add(1)
	if req.TokenJti != "tok1" || len(metadata.ValueFromIncomingContext(ctx, "x-presented-principal")) != 0 {
		k.t.Error("session revocation question used the wrong JTI")
		return nil, status.Error(codes.InvalidArgument, "unexpected JTI")
	}
	if k.sessionFailure.Load() {
		return nil, status.Error(codes.Internal, "store unavailable")
	}
	return &iamv1.IsRevokedResponse{Revoked: k.revoked.Load()}, nil
}

func (k *testKaname) serveIntrospection(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/redirect-target" {
		k.redirects.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	k.introspections.Add(1)
	if r.URL.Path != introspectionPath || r.Method != http.MethodPost ||
		len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
		r.ParseForm() != nil || r.PostFormValue("token") != k.bearer {
		k.t.Error("introspection did not receive the exact bearer over mTLS as a form post")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply := k.introspectionReply.Load()
	if reply.code == http.StatusTemporaryRedirect {
		w.Header().Set("Location", "/redirect-target")
	}
	w.WriteHeader(reply.code)
	_, _ = io.WriteString(w, reply.body)
}

const testAudience = "https://iori.example"
const testIssuer = "https://kaname.example"

func newAuthority(t *testing.T) (*Kaname, *testKaname) {
	t.Helper()
	return newAuthorityFor(t, testJWT(t, testClaims()))
}

func newAuthorityFor(t *testing.T, bearer string) (*Kaname, *testKaname) {
	t.Helper()
	config, fixture := testAuthorityConfig(t, bearer)
	return openTestAuthority(t, config), fixture
}

func testAuthorityConfig(t *testing.T, bearer string) (KanameConfig, *testKaname) {
	t.Helper()
	fixture := &testKaname{t: t, bearer: bearer}
	fixture.introspectionReply.Store(&testReply{code: 200, body: `{"active":true}`})
	grpcServer := grpc.NewServer()
	iamv1.RegisterInternalIAMServiceServer(grpcServer, fixture)
	iamv1.RegisterInternalSessionRevocationsServiceServer(grpcServer, fixture)
	t.Cleanup(grpcServer.Stop)
	server, clientTLS := startAuthorityServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcServer.ServeHTTP(w, r)
			return
		}
		fixture.serveIntrospection(w, r)
	}))
	return KanameConfig{
		IntrospectionURL: server.URL + introspectionPath,
		IAMAddress:       server.Listener.Addr().String(),
		Issuer:           testIssuer,
		Audience:         testAudience,
		PortalClientID:   "portal",
		TLSConfig:        clientTLS,
		Timeout:          2 * time.Second,
	}, fixture
}

func startAuthorityServer(t *testing.T, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	clientCertificate, clientCA := testCertificate(t)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientCA)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	return server, &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{clientCertificate}}
}

func openTestAuthority(t *testing.T, config KanameConfig) *Kaname {
	t.Helper()
	authority, err := NewKaname(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authority.Close() })
	return authority
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	return selfSignedTestCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	})
}

func selfSignedTestCertificate(t *testing.T, template *x509.Certificate) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: leaf}, leaf
}

func testClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                   testIssuer,
		"aud":                   []string{testAudience},
		"sub":                   "usr1",
		"client_id":             "portal",
		"kaname_principal_type": "user",
		"kaname_principal_id":   "usr1",
		"jti":                   "tok1",
		"acr":                   "2",
		"auth_time":             now.Add(-time.Minute).Unix(),
		"exp":                   now.Add(time.Minute).Unix(),
	}
}

func serviceAccountClaims() map[string]any {
	claims := testClaims()
	claims["sub"] = "sva1"
	claims["kaname_principal_type"] = "service_account"
	claims["kaname_principal_id"] = "sva1"
	claims["kaname_sa_key_id"] = "sack1"
	claims["kaname_external_id"] = "sack1"
	claims["kaname_account_id"] = "acc1"
	claims["kaname_active_account"] = "acc1"
	delete(claims, "client_id")
	delete(claims, "acr")
	delete(claims, "auth_time")
	return claims
}

func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"test"}`)) + "." +
		encode(body) + "." + encode([]byte("placeholder signature for test authority"))
}
