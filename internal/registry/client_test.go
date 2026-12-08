package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	requestedDigest = "sha256:" + strings.Repeat("a", 64)
	configDigest    = "sha256:" + strings.Repeat("b", 64)
	childDigest     = "sha256:" + strings.Repeat("c", 64)
	statementDigest = "sha256:" + strings.Repeat("d", 64)
	testAddress     = store.Address{AccountID: "acc1", ProjectID: "prj1", ApplicationID: "iap-1", EnvironmentID: "ien-1"}
)

func TestCheckGroupsOwnersAndPreservesLaunchPresence(t *testing.T) {
	primary := newOwner(t, "registry-one")
	secondary := newOwner(t, "registry-two")
	client := newClient(t, testConfig(primary, secondary))
	application := testApplication("registry1.example", "registry2.example:5443", "registry1.example")
	application.Components[0].Args = &ioriv1.StringValues{}
	application.Components[2].Command = &ioriv1.StringValues{Values: []string{"/bin/worker"}}
	application.Components[2].Args = &ioriv1.StringValues{Values: []string{"--flag", ""}}
	ctx := context.Background()
	if failed, usableUntil, err := client.CheckWithEvidence(ctx, testEnv(), application); failed != "" || !usableUntil.IsZero() || err != nil {
		t.Fatalf("base CheckWithEvidence = %q, %s, %v", failed, usableUntil, err)
	}
	one, two := <-primary.requests, <-secondary.requests
	if len(one.Items) != 2 || one.Items[0].ComponentID != "alpha" || one.Items[1].ComponentID != "gamma" ||
		len(two.Items) != 1 || two.Items[0].ComponentID != "beta" || one.RequestID == two.RequestID {
		t.Fatal("expected distinct requests grouped by configured registry")
	}
	for _, request := range []manifestRequest{one, two} {
		if request.TrustedBuild != nil {
			t.Fatal("base profile sent a trusted-build policy")
		}
		for _, item := range request.Items {
			if item.Repository != "team/image" || item.Digest != requestedDigest {
				t.Fatal("request lost canonical repository and digest")
			}
		}
	}
	if one.Items[0].Command != nil || one.Items[0].Args == nil || one.Items[0].Args.Values == nil ||
		len(one.Items[0].Args.Values) != 0 || two.Items[0].Command != nil || two.Items[0].Args != nil ||
		!slices.Equal(one.Items[1].Command.Values, []string{"/bin/worker"}) ||
		!slices.Equal(one.Items[1].Args.Values, []string{"--flag", ""}) {
		t.Fatal("request changed the omitted, empty or populated command/args")
	}
	primary.plan.Store(&responsePlan{edit: func(reply *manifestReply) {
		reply.Results[0] = manifestResult{ItemID: reply.Results[0].ItemID, Result: "missing_or_mismatch"}
		slices.Reverse(reply.Results)
	}})
	if failed, err := client.Check(ctx, testEnv(), application); failed != "alpha" || err != nil {
		t.Fatalf("fresh Check = %q, %v", failed, err)
	}
	if next := <-primary.requests; next.RequestID == one.RequestID {
		t.Fatal("new check reused its request ID")
	}
	secondary.plan.Store(&responsePlan{edit: func(reply *manifestReply) {
		reply.Results[0] = manifestResult{ItemID: reply.Results[0].ItemID, Result: "unavailable"}
	}})
	if failed, err := client.Check(ctx, testEnv(), application); failed != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("known absence combined with an unavailable result = %q, %v", failed, err)
	}
}

func TestCheckRejectsUnapprovedSelectionBeforeTransport(t *testing.T) {
	owner := newOwner(t, "registry-one")
	client := newClient(t, testConfig(owner, nil))
	ctx := context.Background()
	if failed, err := client.Check(ctx, testEnv(), testApplication("tenant-selected.example")); failed != "alpha" || err != nil {
		t.Fatalf("unapproved registry = %q, %v", failed, err)
	}
	env := testEnv()
	env.Platforms = []string{"linux/arm64/v8"}
	if failed, err := client.Check(ctx, env, testApplication("registry1.example")); failed != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfigured environment platform = %q, %v", failed, err)
	}
	if owner.calls.Load() != 0 {
		t.Fatal("an unapproved request reached the metadata authority")
	}
}

func TestNewRejectsSharedRegistryIDAcrossHosts(t *testing.T) {
	owner := newOwner(t, "registry-one")
	config := testConfig(owner, nil)
	config.Registries["foreign-registry.example"] = owner.config
	if client, err := New(config); err == nil {
		client.Close()
		t.Fatal("two registry hosts were bound to the same registry identity")
	}
}

func TestCheckRejectsIncompleteOrContradictoryResults(t *testing.T) {
	owner := newOwner(t, "registry-one")
	client := newClient(t, testConfig(owner, nil))
	application := testApplication("registry1.example", "registry1.example")
	for _, test := range []struct {
		name string
		edit func(*manifestReply)
	}{
		{"version", func(reply *manifestReply) { reply.Version++ }},
		{"correlation", func(reply *manifestReply) { reply.RequestID += "x" }},
		{"installation", func(reply *manifestReply) { reply.InstallationID += "x" }},
		{"address", func(reply *manifestReply) { reply.Address.ProjectID += "x" }},
		{"registry", func(reply *manifestReply) { reply.RegistryID += "x" }},
		{"platform profile", func(reply *manifestReply) { reply.PlatformProfileID += "x" }},
		{"unexpected trusted-build policy", func(reply *manifestReply) {
			reply.TrustedBuild = &TrustedBuildPolicy{ID: "build", Revision: "p1"}
		}},
		{"extra result", func(reply *manifestReply) { reply.Results = append(reply.Results, reply.Results[1]) }},
		{"missing result", func(reply *manifestReply) { reply.Results = reply.Results[:1] }},
		{"duplicate item", func(reply *manifestReply) { reply.Results[1].ItemID = reply.Results[0].ItemID }},
		{"unknown item", func(reply *manifestReply) { reply.Results[0].ItemID = "unknown" }},
		{"unknown outcome", func(reply *manifestReply) { reply.Results[0].Result = "unexpected" }},
		{"negative with effects", func(reply *manifestReply) { reply.Results[0].Result = "missing_or_mismatch" }},
		{"wrong digest", func(reply *manifestReply) { reply.Results[0].Digest = pointer(childDigest) }},
		{"non OCI type", func(reply *manifestReply) { reply.Results[0].MediaType = pointer("application/json") }},
		{"stale measurement", func(reply *manifestReply) { reply.Results[0].MeasuredAt = pointer(stamp(time.Now().Add(-time.Hour))) }},
		{"future measurement", func(reply *manifestReply) { reply.Results[0].MeasuredAt = pointer(stamp(time.Now().Add(time.Hour))) }},
		{"missing platform", func(reply *manifestReply) { reply.Results[0].Platforms = nil }},
		{"wrong platform", func(reply *manifestReply) { reply.Results[0].Platforms[0].Architecture = "arm64" }},
		{"missing variant", func(reply *manifestReply) { reply.Results[0].Platforms[0].Variant = nil }},
		{"wrong manifest", func(reply *manifestReply) { reply.Results[0].Platforms[0].ManifestDigest = childDigest }},
		{"no config digest", func(reply *manifestReply) { reply.Results[0].Platforms[0].ConfigDigest = "" }},
		{"argv invalid", func(reply *manifestReply) { reply.Results[0].Platforms[0].ArgvValid = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.plan.Store(&responsePlan{edit: test.edit})
			if failed, err := client.Check(context.Background(), testEnv(), application); failed != "" || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("invalid authority reply = %q, %v", failed, err)
			}
		})
	}
}

func TestCheckStrictTransportAndNoDiagnosticsLeak(t *testing.T) {
	owner := newOwner(t, "registry-one")
	client := newClient(t, testConfig(owner, nil))
	application := testApplication("registry1.example")
	application.Components[0].Command = &ioriv1.StringValues{Values: []string{"sensitive-launch-value"}}
	for _, test := range []struct {
		name string
		plan responsePlan
	}{
		{"unauthorized transport", responsePlan{status: 401, body: `{"error":"sensitive-launch-value"}`}},
		{"redirect", responsePlan{status: 307}},
		{"duplicate field", responsePlan{raw: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
		}}},
		{"case variant", responsePlan{raw: func(b []byte) []byte { return bytes.Replace(b, []byte(`"itemId"`), []byte(`"ItemId"`), 1) }}},
		{"unknown field", responsePlan{raw: func(b []byte) []byte { return append([]byte(`{"secret":"sensitive-launch-value",`), b[1:]...) }}},
		{"null field", responsePlan{raw: func(b []byte) []byte { return bytes.Replace(b, []byte(`"variant":""`), []byte(`"variant":null`), 1) }}},
		{"trailing value", responsePlan{raw: func(b []byte) []byte { return append(b, []byte(` {}`)...) }}},
		{"oversized body", responsePlan{body: strings.Repeat(" ", maxResponseBody+1)}},
		{"wrong media type", responsePlan{contentType: "text/plain"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.plan.Store(&test.plan)
			failed, err := client.Check(context.Background(), testEnv(), application)
			if failed != "" || !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "sensitive-launch-value") ||
				strings.Contains(err.Error(), requestedDigest) || strings.Contains(err.Error(), owner.config.Endpoint) {
				t.Fatalf("authority error leaked data or did not close the attempt: %q, %v", failed, err)
			}
		})
	}
	if owner.redirects.Load() != 0 {
		t.Fatal("client followed a redirect with the request body")
	}
}

func TestCheckUsesPinnedEnvironmentProfileAndTrustedBuild(t *testing.T) {
	owner := newOwner(t, "registry-one")
	cfg := testConfig(owner, nil)
	cfg.Profiles["trusted"] = PlatformProfile{
		Platforms:    []string{"linux/arm64/v8", "linux/amd64"},
		TrustedBuild: &TrustedBuildPolicy{ID: "builder", Revision: "p2"},
	}
	cfg.EnvironmentProfiles = map[store.Address]string{testAddress: "trusted"}
	client := newClient(t, cfg)
	env := testEnv()
	env.Platforms = []string{"linux/amd64", "linux/arm64/v8"}
	env.TrustedBuild = store.TrustedBuildPolicy{ID: "builder", Revision: "p2"}
	application := testApplication("registry1.example")
	usableUntil := time.Now().Add(time.Minute)
	indexAndProvenance := func(reply *manifestReply) {
		reply.Results[0].MediaType = pointer(imageIndexType)
		reply.Results[0].Platforms[0].ManifestDigest = childDigest
		reply.Results[0].Platforms = append(reply.Results[0].Platforms, platformResult{
			OS: "linux", Architecture: "arm64", Variant: pointer("v8"), ManifestDigest: statementDigest, ConfigDigest: configDigest, ArgvValid: true,
		})
		reply.Results[0].Provenance = &provenance{
			PolicyID: "builder", PolicyRevision: "p2", SubjectDigest: requestedDigest, Outcome: "verified",
			EvaluatedAt: stamp(time.Now().Add(-time.Second)), AttestationDigest: statementDigest,
			UsableUntil: stamp(usableUntil), VerificationRef: pointer("ref-1"),
		}
	}
	owner.plan.Store(&responsePlan{edit: indexAndProvenance})
	if failed, until, err := client.CheckWithEvidence(t.Context(), env, application); failed != "" || err != nil ||
		!until.After(time.Now()) || until.UTC().After(usableUntil.UTC()) {
		t.Fatalf("valid trusted build = %q, %s, %v", failed, until, err)
	}
	if request := <-owner.requests; request.PlatformProfileID != "trusted" || !sameTrustedBuild(request.TrustedBuild, cfg.Profiles["trusted"].TrustedBuild) {
		t.Fatal("configured profile or policy was missing from the request")
	}
	for _, test := range []struct {
		name string
		edit func(*manifestResult)
	}{
		{"missing provenance", func(result *manifestResult) { result.Provenance = nil }},
		{"old policy", func(result *manifestResult) { result.Provenance.PolicyRevision = "p1" }},
		{"wrong subject digest", func(result *manifestResult) { result.Provenance.SubjectDigest = childDigest }},
		{"bad attestation digest", func(result *manifestResult) { result.Provenance.AttestationDigest = "bad" }},
		{"unverified", func(result *manifestResult) { result.Provenance.Outcome = "unknown" }},
		{"expired", func(result *manifestResult) { result.Provenance.UsableUntil = stamp(time.Now().Add(-time.Millisecond)) }},
		{"duplicate platform", func(result *manifestResult) { result.Platforms[1] = result.Platforms[0] }},
		{"index child digest equals index", func(result *manifestResult) { result.Platforms[1].ManifestDigest = requestedDigest }},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.plan.Store(&responsePlan{edit: func(reply *manifestReply) {
				indexAndProvenance(reply)
				test.edit(&reply.Results[0])
			}})
			if failed, err := client.Check(context.Background(), env, application); failed != "" || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("mismatched trusted build = %q, %v", failed, err)
			}
		})
	}
}

func TestTrustedBuildDecisionExpiry(t *testing.T) {
	requested := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	const lifetime = 3 * time.Second
	const fresh = 500 * time.Millisecond
	profile := PlatformProfile{
		Platforms:    []string{"linux/amd64"},
		TrustedBuild: &TrustedBuildPolicy{ID: "build", Revision: "p1"},
	}
	for _, tc := range []struct {
		name            string
		evaluatedOffset time.Duration
		receivedOffset  time.Duration
		ownerExpiry     time.Time
		wantOffset      time.Duration
	}{
		{"owner clock ahead", 4 * time.Second, fresh, requested.Add(4*time.Second + lifetime), lifetime},
		{"owner clock behind", -time.Second, fresh, requested.Add(-time.Second + lifetime), 2 * time.Second},
		{"stale evaluation", -clockSkew - time.Nanosecond, fresh, requested.Add(lifetime), 0},
		{"elapsed request lifetime", 4 * time.Second, lifetime, requested.Add(4*time.Second + lifetime), 0},
		{"absolute expiry reached", -time.Second, 2 * time.Second, requested.Add(-time.Second + lifetime), 0},
		{"lifetime beyond duration range", 0, fresh, requested.AddDate(300, 0, 0), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			received := requested.Add(tc.receivedOffset)
			result := manifestResult{
				ItemID: "item", Result: ociConfirmed, Digest: pointer(requestedDigest), MediaType: pointer(imageManifestType),
				MeasuredAt: pointer(stamp(received)),
				Platforms: []platformResult{{
					OS: "linux", Architecture: "amd64", Variant: pointer(""),
					ManifestDigest: requestedDigest, ConfigDigest: configDigest, ArgvValid: true,
				}},
				Provenance: &provenance{
					PolicyID: "build", PolicyRevision: "p1", SubjectDigest: requestedDigest, Outcome: "verified",
					EvaluatedAt: stamp(requested.Add(tc.evaluatedOffset)), AttestationDigest: statementDigest,
					UsableUntil: stamp(tc.ownerExpiry),
				},
			}
			deadline, err := result.verify(requestedDigest, profile, requested, received)
			if tc.wantOffset == 0 {
				if !deadline.IsZero() || !errors.Is(err, ErrUnavailable) {
					t.Fatalf("invalid trust expiry = %s, %v", deadline, err)
				}
				return
			}
			if want := requested.Add(tc.wantOffset); err != nil || !deadline.Equal(want) {
				t.Fatalf("trust expiry = %s, %v, want %s", deadline, err, want)
			}
		})
	}
}

func TestCheckWithEvidenceRejectsDriftBeforeTransport(t *testing.T) {
	owner := newOwner(t, "registry-one")
	application := testApplication("registry1.example")
	p1 := &TrustedBuildPolicy{ID: "build", Revision: "p1"}
	owner.plan.Store(&responsePlan{edit: func(reply *manifestReply) { reply.TrustedBuild = p1 }})
	for _, tc := range []struct {
		name       string
		configured *TrustedBuildPolicy
		catalog    store.TrustedBuildPolicy
	}{
		{"both registry participants stale", p1, store.TrustedBuildPolicy{ID: "build", Revision: "p2"}},
		{"client generic and catalog trusted", nil, store.TrustedBuildPolicy{ID: "build", Revision: "p1"}},
		{"client trusted and catalog generic", p1, store.TrustedBuildPolicy{}},
		{"different policy ID", p1, store.TrustedBuildPolicy{ID: "other", Revision: "p1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := testConfig(owner, nil)
			profile := config.Profiles[config.DefaultProfileID]
			profile.TrustedBuild = tc.configured
			config.Profiles[config.DefaultProfileID] = profile
			client := newClient(t, config)
			environment := testEnv()
			environment.TrustedBuild = tc.catalog
			if failed, until, err := client.CheckWithEvidence(t.Context(), environment, application); failed != "" || !until.IsZero() || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("catalog policy mismatch = %q, %s, %v", failed, until, err)
			}
			if owner.calls.Load() != 0 {
				t.Fatal("catalog policy mismatch reached the owner")
			}
		})
	}
}

func TestCheckWithEvidenceCorrelatesNegativeReply(t *testing.T) {
	owner := newOwner(t, "registry-one")
	config := testConfig(owner, nil)
	profile := config.Profiles[config.DefaultProfileID]
	profile.TrustedBuild = &TrustedBuildPolicy{ID: "build", Revision: "p1"}
	config.Profiles[config.DefaultProfileID] = profile
	client := newClient(t, config)
	environment := testEnv()
	environment.TrustedBuild = store.TrustedBuildPolicy{ID: "build", Revision: "p1"}
	application := testApplication("registry1.example")
	for _, tc := range []struct {
		name string
		ack  *TrustedBuildPolicy
		want string
	}{
		{"installed epoch confirms negative", profile.TrustedBuild, "alpha"},
		{"different epoch is unavailable", &TrustedBuildPolicy{ID: "build", Revision: "p2"}, ""},
		{"missing epoch is unavailable", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner.plan.Store(&responsePlan{edit: func(reply *manifestReply) {
				reply.TrustedBuild = tc.ack
				reply.Results[0] = manifestResult{ItemID: reply.Results[0].ItemID, Result: ociMismatch}
			}})
			failed, until, err := client.CheckWithEvidence(t.Context(), environment, application)
			if failed != tc.want || !until.IsZero() || (tc.want == "" && !errors.Is(err, ErrUnavailable)) || (tc.want != "" && err != nil) {
				t.Fatalf("negative result = %q, %s, %v", failed, until, err)
			}
		})
	}
}

type responsePlan struct {
	status      int
	contentType string
	body        string
	edit        func(*manifestReply)
	raw         func([]byte) []byte
}

type ownerFixture struct {
	t         *testing.T
	config    RegistryConfig
	requests  chan manifestRequest
	plan      atomic.Pointer[responsePlan]
	calls     atomic.Int32
	redirects atomic.Int32
}

func newOwner(t *testing.T, id string) *ownerFixture {
	t.Helper()
	f := &ownerFixture{t: t, config: RegistryConfig{ID: id}, requests: make(chan manifestRequest, 64)}
	f.plan.Store(&responsePlan{})
	certificate, ca := clientCA(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(ca)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: serverRoots, MinVersion: tls.VersionTLS12}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(server.Certificate())
	f.config.Endpoint = server.URL + checkManifestPath
	f.config.TLSConfig = &tls.Config{RootCAs: clientRoots, Certificates: []tls.Certificate{certificate}}
	return f
}

func (f *ownerFixture) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/redirect-target" {
		f.redirects.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.calls.Add(1)
	var request manifestRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if r.URL.Path != checkManifestPath || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || decoder.Decode(&request) != nil ||
		request.Version != 1 || request.InstallationID != "install-1" || request.Address != addressFromStore(testAddress) ||
		request.RegistryID != f.config.ID || !wireID.MatchString(request.RequestID) {
		f.t.Error("unexpected scope, request format or TLS identity")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.requests <- request
	plan := f.plan.Load()
	if plan.status == http.StatusTemporaryRedirect {
		w.Header().Set("Location", "/redirect-target")
	}
	contentType := plan.contentType
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	status := plan.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if plan.body != "" {
		_, _ = w.Write([]byte(plan.body))
		return
	}
	reply := manifestReply{
		Version: request.Version, RequestID: request.RequestID, InstallationID: request.InstallationID, Address: request.Address,
		RegistryID: request.RegistryID, PlatformProfileID: request.PlatformProfileID, TrustedBuild: request.TrustedBuild,
		TrustedBuildDigest: request.TrustedBuildDigest,
	}
	for _, item := range request.Items {
		reply.Results = append(reply.Results, manifestResult{
			ItemID: item.ItemID, Result: "confirmed", Digest: pointer(item.Digest),
			MediaType: pointer(imageManifestType), MeasuredAt: pointer(stamp(time.Now())),
			Platforms: []platformResult{{OS: "linux", Architecture: "amd64", Variant: pointer(""),
				ManifestDigest: item.Digest, ConfigDigest: configDigest, ArgvValid: true}},
		})
	}
	if plan.edit != nil {
		plan.edit(&reply)
	}
	payload, err := json.Marshal(reply)
	if err != nil {
		f.t.Error(err)
		return
	}
	if plan.raw != nil {
		payload = plan.raw(payload)
	}
	_, _ = w.Write(payload)
}

func clientCA(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, config, config, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private}, ca
}

func testConfig(primary, secondary *ownerFixture) Config {
	registries := map[string]RegistryConfig{"registry1.example": primary.config}
	if secondary != nil {
		registries["registry2.example:5443"] = secondary.config
	}
	return Config{
		InstallationID: "install-1", Timeout: 2 * time.Second, Registries: registries, DefaultProfileID: "initial",
		Profiles: map[string]PlatformProfile{"initial": {Platforms: []string{"linux/amd64"}}},
	}
}

func newClient(t *testing.T, configuration Config) *Client {
	t.Helper()
	client, err := New(configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func testEnv() store.Environment {
	return store.Environment{Address: testAddress, Platforms: []string{"linux/amd64"}}
}

func testApplication(hosts ...string) *ioriv1.ApplicationSpec {
	ids := []string{"alpha", "beta", "gamma"}
	spec := &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	for i, host := range hosts {
		spec.Components = append(spec.Components, &ioriv1.ComponentSpec{ComponentId: ids[i], Image: host + "/team/image@" + requestedDigest})
	}
	return spec
}

func pointer(value string) *string { return &value }
func stamp(value time.Time) string { return value.UTC().Format(wireTimeLayout) }
