// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllerreport"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const joinedEffectReporterClient = "effect-reporter-client"

// The caller installs the public half of the physical Effect owner's barrier
// key. The fixture has no access to the matching private signer.
type joinedEffectActivationPins struct {
	Audience, Issuer, KeyID string
	PublicKey               ed25519.PublicKey
}

func openJoinedEffectSignedActivation(t *testing.T, seed joinedEffectServiceSeed, pins joinedEffectActivationPins) *joinedEffectServiceFixture {
	t.Helper()
	target := store.FenceTarget{Kind: "workloads", TargetID: seed.targetID}
	_, digest, valid := store.CanonicalFenceTargets(seed.targets)
	if !valid || !slices.Equal(seed.targets, []store.FenceTarget{target}) || digest != seed.scope.ProtectedTargetsDigest {
		t.Fatal("signed activation requires the installed single workload target")
	}
	return openJoinedEffectServiceFixture(t, seed, pins.verifier(t, target.TargetID))
}

func (pins joinedEffectActivationPins) verifier(t *testing.T, targetID string) *fenceproof.Verifier {
	t.Helper()
	verifier, err := fenceproof.NewVerifier(pins.Audience, []fenceproof.TrustedKey{{
		Issuer: pins.Issuer, KeyID: pins.KeyID, PublicKey: pins.PublicKey,
		Scopes: []fenceproof.Scope{{Kind: "workloads", TargetID: targetID, Mechanism: "fenced_at_owner"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

// ActivationVerifier enrolls the separately authenticated reporter on the
// same private ingress as Effect's GetTarget and Guard's observation exchange.
func (f *joinedEffectServiceFixture) ActivationVerifier(t *testing.T, guardURI, effectURI, reporterURI string) (ControllerVerifier, ControllerProfile, ControllerProfile) {
	t.Helper()
	if f.ActivationCredentials.expiresAt.IsZero() || reporterURI == "" {
		t.Fatal("signed activation requires an installed reporter profile")
	}
	return f.verifier(t, guardURI, effectURI, reporterURI)
}

// startJoinedEffectActivationAPI exposes the stock private RPCs for a
// separately started Effect process and barrier-reporting controller.
func startJoinedEffectActivationAPI(t *testing.T, fixture *joinedEffectServiceFixture, cert tls.Certificate, roots *x509.CertPool,
	guardURI, effectURI, reporterURI string,
) string {
	t.Helper()
	verifier, _, _ := fixture.ActivationVerifier(t, guardURI, effectURI, reporterURI)
	_, origin := startJoinedEffectPrivateAPI(t, cert, roots, fixture.Controller, verifier, nil)
	return origin
}

type joinedEffectActivationCredentials struct {
	Guard, Effect, Reporter string
	expiresAt               time.Time
}

// The controlled IAM fixture enrolls three exact credentials. The claims also
// satisfy the stock outbound controller credential check, which reads the
// owner-only bearer file without substituting a different principal.
func newJoinedEffectActivationCredentials(t *testing.T, account, audience string) joinedEffectActivationCredentials {
	t.Helper()
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signingKey)
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(10 * time.Minute)
	encode := base64.RawURLEncoding.EncodeToString
	header := encode([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	sign := func(client string) string {
		payload, err := json.Marshal(map[string]any{
			"sub": joinedEffectController, "aud": audience, "iat": now.Unix(), "exp": expiry.Unix(),
			"kaname_principal_id": joinedEffectController, "kaname_principal_type": "service_account",
			"kaname_account_id": account, "kaname_active_account": account, "client_id": client,
		})
		if err != nil {
			t.Fatal("cannot encode the native activation test credential")
		}
		input := header + "." + encode(payload)
		return input + "." + encode(ed25519.Sign(signingKey, []byte(input)))
	}
	return joinedEffectActivationCredentials{
		Guard: sign(joinedEffectGuardClient), Effect: sign(joinedEffectOwnerClient), Reporter: sign(joinedEffectReporterClient),
		expiresAt: expiry,
	}
}

func (c joinedEffectActivationCredentials) authenticate(bearer, account string) (access.Actor, error) {
	if bearer == "" || !time.Now().Before(c.expiresAt) {
		return access.Actor{}, access.ErrUnauthenticated
	}
	var client string
	switch bearer {
	case c.Guard:
		client = joinedEffectGuardClient
	case c.Effect:
		client = joinedEffectOwnerClient
	case c.Reporter:
		client = joinedEffectReporterClient
	default:
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: joinedEffectSubject, ClientID: client, AccountID: account, ExpiresAt: c.expiresAt}, nil
}

func TestNativeGuardSignedEffectReporterPermissions(t *testing.T) {
	ctx := t.Context()
	address := joinedEffectDefaultSeed(t).scope.Address
	authority := &joinedEffectServiceAuthority{address: address}
	authority.activation = newJoinedEffectActivationCredentials(t, address.AccountID, authority.Audience())
	reporter, err := authority.Authenticate(ctx, authority.activation.Reporter)
	if err != nil {
		t.Fatal(err)
	}

	check := func(authority *joinedEffectServiceAuthority, object, relation string, want bool) {
		t.Helper()
		allowed, err := authority.Check(ctx, reporter, object, relation)
		if err != nil || allowed != want {
			t.Fatalf("reporter %s on %s: got %t (%v), want %t", relation, object, allowed, err, want)
		}
	}
	project := "project:" + address.ProjectID
	environment := "iori_environment:" + address.EnvironmentID
	check(&joinedEffectServiceAuthority{address: address}, project, "v_get", false)
	check(authority, project, "v_get", true)
	check(authority, environment, "v_reportassignmentbarrier", true)
	check(authority, environment, "v_readcontrollertarget", false)
	authority.revoked.Store(true)
	check(authority, project, "v_get", false)
}

func TestNativeGuardSignedEffectActivationIngress(t *testing.T) {
	if os.Getenv("IORI_DL01_SOCKET") == "" {
		t.Skip("requires the isolated PostgreSQL DL01 fixture")
	}
	ctx := t.Context()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	seed := joinedEffectDefaultSeed(t)
	pins := joinedEffectActivationPins{Audience: "installed-barrier", Issuer: "effect-owner", KeyID: "effect-key", PublicKey: public}
	fixture := openJoinedEffectSignedActivation(t, seed, pins)
	ca := issueCertificate(t, 1, nil, 0)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	const reporterURI = "spiffe://site.test/effect-reporter"
	api := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth, joinedEffectPeer(t, joinedAPI))
	effect := issueCertificate(t, 3, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, joinedEffectAuth))
	reporter := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, reporterURI))
	origin := startJoinedEffectActivationAPI(t, fixture, api, roots, joinedGuard, joinedEffectAuth, reporterURI)

	effectTransport := controllerreport.Config{
		Origin: origin, PeerURI: joinedAPI, ControllerID: joinedEffectController, AccountID: fixture.Address.AccountID,
		PrivateAudience: fixture.authority.Audience(), RootCAs: roots, ClientCertificate: effect, Timeout: 3 * time.Second,
		Credential: func(ctx context.Context) (string, error) { return fixture.ActivationCredentials.Effect, ctx.Err() },
	}
	targets, err := controllertarget.Open(effectTransport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = targets.Close() })
	assertMode := func(want string) {
		t.Helper()
		target, err := targets.GetTarget(ctx, fixture.Address.EnvironmentID)
		if err != nil || target.GetTarget().GetMode() != want || target.GetPlanState() != "usable" ||
			target.GetTarget().GetGeneration() != fixture.Generation || target.GetTarget().GetRevision() != fixture.Revision ||
			target.GetProtectedTargetsDigest() != seed.scope.ProtectedTargetsDigest {
			t.Fatalf("GetTarget did not return the exact %s assignment: %v", want, err)
		}
	}
	assertMode("pending_barrier")

	openReports := func(config controllerreport.Config) *controllerreport.Client {
		t.Helper()
		client, err := controllerreport.Open(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	wrongRole := openReports(effectTransport)
	reportTransport := effectTransport
	reportTransport.ClientCertificate = reporter
	reportTransport.Credential = func(ctx context.Context) (string, error) { return fixture.ActivationCredentials.Reporter, ctx.Err() }
	reports := openReports(reportTransport)
	crossedTransport := reportTransport
	crossedTransport.ClientCertificate = effect
	crossed := openReports(crossedTransport)

	if delay := time.Until(fixture.requestedAt.Truncate(time.Millisecond).Add(time.Millisecond)); delay > 0 {
		if delay > time.Second {
			t.Fatal("the PostgreSQL assignment boundary is ahead of the fixture clock")
		}
		time.Sleep(delay)
	}
	now := time.Now().UTC()
	measured := fenceproof.Attempt{
		Address: fenceproof.Address(fixture.Address), Generation: fixture.Generation, Revision: fixture.Revision,
		TargetsDigest: seed.scope.ProtectedTargetsDigest, RequestedAt: fixture.requestedAt, ObservedAt: now.Truncate(time.Millisecond),
		Kind: "workloads", TargetID: fixture.TargetID, Mechanism: "fenced_at_owner", EvidenceRef: "fence-activation-ingress-test",
	}
	makeReport := func(private ed25519.PrivateKey) *ioriv1.ReportAssignmentBarrierRequest {
		t.Helper()
		signer, err := fenceproof.NewSigner(pins.Audience, pins.Issuer, pins.KeyID, private, []fenceproof.Scope{{
			Kind: measured.Kind, TargetID: measured.TargetID, Mechanism: measured.Mechanism,
		}})
		if err != nil {
			t.Fatal(err)
		}
		attestation, err := signer.Sign(now, measured)
		if err != nil {
			t.Fatal(err)
		}
		return &ioriv1.ReportAssignmentBarrierRequest{
			EnvironmentId: fixture.Address.EnvironmentID,
			Barrier: &ioriv1.BarrierRequest{
				AssignmentGeneration: measured.Generation, DesiredRevision: proto.Int64(measured.Revision),
				ProtectedTargetsDigest: measured.TargetsDigest, ObservedAt: timestamppb.New(measured.ObservedAt),
				Proofs: []*ioriv1.FenceProof{{
					Target:    &ioriv1.FenceTarget{Kind: measured.Kind, TargetId: measured.TargetID},
					Mechanism: measured.Mechanism, EvidenceRef: measured.EvidenceRef, Attestation: attestation,
				}},
			},
		}
	}
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(foreign)
	validReport := makeReport(key)
	if _, err := crossed.ReportAssignmentBarrier(ctx, validReport, "native-crossed-reporter"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("crossed reporter bearer and TLS identity returned %v", status.Code(err))
	}
	if _, err := wrongRole.ReportAssignmentBarrier(ctx, validReport, "native-effect-wrong-role"); status.Code(err) != codes.NotFound {
		t.Fatalf("Effect read identity reporting a barrier returned %v", status.Code(err))
	}
	mutationQuota, err := fixture.quota(ctx, true)
	if err != nil || mutationQuota.Present {
		t.Fatal("an unauthorized caller charged the PostgreSQL report quota")
	}

	_, err = reports.ReportAssignmentBarrier(ctx, makeReport(foreign), "native-foreign-fence-key")
	result := status.Convert(err)
	details := result.Details()
	if result.Code() != codes.InvalidArgument || len(details) != 2 {
		t.Fatalf("foreign Effect signing key returned %s with details %v", result.Code(), details)
	}
	info, _ := details[0].(*errdetails.ErrorInfo)
	badRequest, _ := details[1].(*errdetails.BadRequest)
	violations := badRequest.GetFieldViolations()
	if info.GetDomain() != apierror.Domain || info.GetReason() != "EVIDENCE_INVALID" ||
		len(violations) != 1 || violations[0].GetField() != "/barrier/proofs/0/attestation" || violations[0].GetReason() != "VALIDATION" {
		t.Fatalf("foreign Effect signing key did not return an attestation validation error: %v", details)
	}
	assertMode("pending_barrier")
	if _, err := reports.ReportAssignmentBarrier(ctx, validReport, "native-effect-activation"); err != nil {
		t.Fatalf("the pinned Effect proof did not activate the exact assignment: %v", err)
	}
	assertMode("active")
	var stored string
	address := fixture.Address
	err = fixture.admin.QueryRow(ctx, `SELECT evidence->'proofs'->0->>'attestation'
		FROM iori.assignment_activations WHERE account_id = $1 AND project_id = $2
		AND application_id = $3 AND environment_id = $4 AND generation = $5`,
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, fixture.Generation).Scan(&stored)
	if err != nil || stored != validReport.Barrier.Proofs[0].Attestation {
		t.Fatal("PostgreSQL did not store the exact verified Effect attestation")
	}
	mutationQuota, err = fixture.quota(ctx, true)
	if err != nil || !mutationQuota.Present || fixture.Counters().MutationQuotaDebits != 2 {
		t.Fatal("verified report attempts did not use the separate PostgreSQL mutation quota")
	}
}
