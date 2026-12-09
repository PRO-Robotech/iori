//go:build linux && amd64

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testobservation"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	joinedPlanReader     = "spiffe://site.test/plan-reader"
	joinedPlanEndpoint   = "spiffe://site.test/plan-owner"
	joinedPlanClaimPeer  = "spiffe://site.test/plan-claim"
	joinedPlanEffect     = "spiffe://site.test/plan-to-effect"
	joinedPlanReceipt    = "spiffe://site.test/plan-receipt"
	joinedProfileReader  = "spiffe://site.test/profile-reader"
	joinedProfileServer  = "spiffe://site.test/profile-owner"
	joinedProfileClaim   = "spiffe://site.test/profile-claim"
	joinedProfileReceipt = "spiffe://site.test/profile-receipt"
	joinedProfileStep    = 4
)

func TestJoinedScopedPlanNative(t *testing.T) {
	testJoinedScopedPlanNative(t, false)
}

func TestJoinedScopedProfileNative(t *testing.T) {
	testJoinedScopedPlanNative(t, true)
}

func testJoinedScopedPlanNative(t *testing.T, includeProfile bool) {
	t.Helper()
	if os.Getenv("IORI_TEST_NATIVE_EFFECT_KUBE_DIR") == "" {
		t.Skip("set IORI_TEST_NATIVE_EFFECT_KUBE_DIR to the isolated native K3s fixture")
	}
	if os.Getenv("IORI_DL01_SOCKET") == "" || os.Getenv("IORI_TEST_NATIVE_ETCD_DIR") == "" {
		t.Fatal("joined Plan requires PostgreSQL and etcd alongside K3s")
	}
	trace := &effectTrace{}
	etcd := testobservation.Open(t, joinedInstallation, 2)
	journal := joinedPlanJournal{effectJournalTrace{EtcdObservationJournal: etcd.Journal, trace: trace}}
	kube := openScopedNativeKube(t, nil, includeProfile)
	svc := openJoinedEffectService(t)
	plans := openJoinedNativePlanStore(t, svc, trace)
	key := workloadfence.Key{InstallationID: joinedInstallation, OwnerID: "effect-a", TargetID: svc.TargetID, Address: svc.Address}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok || key.TargetID != joinedSlot || kube.Object.Namespace != key.Address.AccountID || kube.ServiceAccount != key.Address.ApplicationID {
		t.Fatal("Plan, PostgreSQL and K3s fixtures must share the installed workload scope")
	}
	pair := workloadfence.Pair{Generation: svc.Generation, Revision: svc.Revision, TargetsDigest: digest}
	installedAt := time.Now().UTC().Add(-time.Minute)
	fence := workloadfence.Fence{Key: key, Pair: pair, Object: kube.Object, Sequence: 9, State: workloadfence.Open,
		Gate: kube.Gate, LastCommand: kube.Command, ControllerIdentity: joinedController,
		InstalledAt: installedAt, BarrierExpiresAt: installedAt.Add(time.Hour), BarrierDigest: scopedTestDigest}
	// Delivery pins the immutable fence identity. The Plan owner still has to
	// match it against both independently authorized Kubernetes observations.
	fenceBytes, err := json.Marshal(fence)
	if err != nil {
		t.Fatal(err)
	}
	fenceDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(fenceBytes))

	effectOwner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: joinedReceipt}
	planOwner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: joinedPlanReceipt}
	effectSigner, effectReceipt := joinedPlanReceiptPair(t, effectOwner, "effect-key", 30)
	planSigner, planReceipt := joinedPlanReceiptPair(t, planOwner, "plan-key", 31)
	layout := workloadobservation.PlanOpeningLayout{Before: 1, Material: 2, After: 3}
	profileLayout := workloadobservation.ProfileOpeningLayout{After: layout.After, Profile: joinedProfileStep}
	profileOwner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptProfileRole, Identity: joinedProfileReceipt}
	steps := []workloadobservation.ObservationStep{
		{Verifier: effectReceipt},
		{Verifier: planReceipt, Predecessors: []uint16{layout.Before}},
		{Verifier: effectReceipt, Predecessors: []uint16{layout.Material}},
	}
	var profileSigner *workloadobservation.OwnerReceiptSigner
	if includeProfile {
		var profileReceipt *workloadobservation.OwnerReceiptVerifier
		profileSigner, profileReceipt = joinedPlanReceiptPair(t, profileOwner, "profile-key", 34)
		steps = append(steps, workloadobservation.ObservationStep{Verifier: profileReceipt, Predecessors: []uint16{profileLayout.After}})
	}
	graph, err := workloadobservation.NewObservationGraph(joinedInstallation, joinedGuard, steps)
	if err != nil {
		t.Fatal(err)
	}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: joinedAPI, KeyID: "observation-key", Authority: etcd.Authority,
		Scope: workloadobservation.ObservationOpeningScopePin{Address: key.Address, ClusterID: kube.Object.ClusterID,
			ControllerID: joinedController, WorkloadTargetID: key.TargetID, ComponentID: joinedComponent}}
	openingKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, ed25519.SeedSize))
	openingSigner, err := workloadobservation.NewObservationOpeningSigner(trust, openingKey)
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	proofConfig := workloadgrant.Config{InstallationID: joinedInstallation, ClusterID: kube.Object.ClusterID,
		ProfileID: joinedProfile, ProfileDigest: scopedTestDigest, Endpoint: endpoint,
		Audience: "https://guard.example", OAuthIssuer: joinedOAuthIssuer, VaultAudience: joinedVaultAudience}
	deliveryKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, ed25519.SeedSize))
	deliveryRole := vaultgrant.RoleKey{Issuer: "https://delivery.example", KeyID: "delivery-key", Key: deliveryKey.Public().(ed25519.PublicKey)}
	delivery, err := workloadgrant.NewSigner(proofConfig, vaultgrant.SigningKey{Issuer: deliveryRole.Issuer, KeyID: deliveryRole.KeyID, Key: deliveryKey})
	if err != nil {
		t.Fatal(err)
	}
	newProofVerifier := func() *workloadgrant.Verifier {
		t.Helper()
		verifier, err := workloadgrant.NewVerifier(proofConfig, deliveryRole)
		if err != nil {
			t.Fatal(err)
		}
		return verifier
	}
	apiProofs, guardProofs, planProofs := newProofVerifier(), newProofVerifier(), newProofVerifier()
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: kube.Object.ClusterID, ComponentID: joinedComponent, ControllerID: joinedController,
		Endpoint: endpoint, Slots: 2, Targets: joinedEffectTargetReader{controller: svc.Controller, trace: trace}, Journal: journal, Graph: graph,
		RenderTarget: includeProfile,
		Selectors: func(target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([]string, error) {
			selection, err := scopedeffect.SelectionFor(key, target)
			if err != nil {
				return nil, err
			}
			effect, err := selection.Digest()
			if err != nil {
				return nil, err
			}
			material, err := workloadobservation.GuardSelectorDigest(layout.Material, planOwner, target, read)
			selectors := []string{effect, material, effect}
			if err != nil || !includeProfile {
				return selectors, err
			}
			profile, err := workloadobservation.GuardSelectorDigest(profileLayout.Profile, profileOwner, target, read)
			return append(selectors, profile), err
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ca := issueCertificate(t, 100, nil, 0)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	certificate := func(serial int64, usage x509.ExtKeyUsage, uri string) tls.Certificate {
		return issueCertificate(t, serial, &ca, usage, joinedEffectPeer(t, uri))
	}
	apiCert := certificate(101, x509.ExtKeyUsageServerAuth, joinedAPI)
	planServerCert := certificate(102, x509.ExtKeyUsageServerAuth, joinedPlanEndpoint)
	effectServerCert := certificate(103, x509.ExtKeyUsageServerAuth, joinedEffect)
	guardCert := certificate(104, x509.ExtKeyUsageClientAuth, joinedGuard)
	planReaderCert := certificate(105, x509.ExtKeyUsageClientAuth, joinedPlanReader)
	planClaimCert := certificate(106, x509.ExtKeyUsageClientAuth, joinedPlanClaimPeer)
	planEffectCert := certificate(107, x509.ExtKeyUsageClientAuth, joinedPlanEffect)
	effectAuthCert := certificate(108, x509.ExtKeyUsageClientAuth, joinedEffectAuth)
	var profileClaimCert tls.Certificate
	var profileClaimSlot *ScopedMetadataSlot
	if includeProfile {
		profileClaimCert = certificate(109, x509.ExtKeyUsageClientAuth, joinedProfileClaim)
		profileClaimSlot = &ScopedMetadataSlot{PeerURI: joinedProfileClaim, OwnerURI: joinedProfileReceipt,
			PeerKeySHA256: sha256.Sum256(profileClaimCert.Leaf.RawSubjectPublicKeyInfo)}
	}
	verifier, guardProfile, effectProfile := svc.Verifier(t, joinedGuard, joinedEffectAuth)
	guardSlot := &ScopedGuardSlot{Profile: guardProfile,
		Begin: func(ctx context.Context, compact string) (workloadobservation.GuardOpenings, error) {
			proof, err := apiProofs.VerifySignedMetadata(time.Now(), compact)
			if err != nil {
				return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
			}
			return coordinator.BeginSigned(ctx, proof, openingSigner)
		},
		Seal: func(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
			return coordinator.SealSigned(ctx, handle, openings, outcomes)
		},
	}
	ingress, err := NewScopedObservationHandler(verifier, func(ctx context.Context, target workloadobservation.ObservationTarget) error {
		trace.add("live-authorization")
		return svc.Controller.ConfirmScopedWorkloadObservation(ctx, service.ScopedWorkloadObservationTarget{
			Address: target.Scope.Address, ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID,
			AssignmentGeneration: target.Scope.AssignmentGeneration, SpecRevision: target.Scope.SpecRevision,
			NormalizationVersion: target.NormalizationVersion, SpecDigest: target.SpecDigest,
			ProtectedTargetsDigest: target.Scope.ProtectedTargetsDigest, TrustedBuildDigest: target.TrustedBuildDigest,
		})
	}, []ScopedObservationSlot{{ID: joinedSlot, Profile: effectProfile, Owner: effectOwner, Openings: openings, Signer: openingSigner,
		Journal: journal, Guard: guardSlot, Plan: &ScopedMetadataSlot{PeerURI: joinedPlanClaimPeer, OwnerURI: joinedPlanReceipt,
			PeerKeySHA256: sha256.Sum256(planClaimCert.Leaf.RawSubjectPublicKeyInfo)}, ProfileClaim: profileClaimSlot}})
	if err != nil {
		t.Fatal(err)
	}
	address, origin := startJoinedEffectPrivateAPI(t, apiCert, roots, svc.Controller, verifier, ingress)
	targetConn := privateClient(t, address, credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "localhost",
		Certificates: []tls.Certificate{guardCert}, MinVersion: tls.VersionTLS12}))
	baselineTarget, err := ioriv1.NewInternalControllerServiceClient(targetConn).GetTarget(
		metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+joinedEffectGuardBearer),
		&ioriv1.GetTargetRequest{EnvironmentId: key.Address.EnvironmentID},
	)
	if err != nil || baselineTarget.GetTarget().GetGeneration() != pair.Generation || baselineTarget.GetTarget().GetRevision() != pair.Revision ||
		baselineTarget.GetProtectedTargetsDigest() != pair.TargetsDigest {
		t.Fatalf("ordinary gRPC target did not match the installed native assignment: %v", err)
	}

	transport := func(origin, peer string, cert tls.Certificate) ownerhttp.Config {
		return ownerhttp.Config{Origin: origin, PeerURI: peer, RootCAs: roots, ClientCertificate: cert, Timeout: vaultkv.MaxOperationTime}
	}
	guardClient, err := NewObservationGuardClient(ObservationOwnerClientConfig{
		Owner: transport(origin, joinedAPI, guardCert), Slot: joinedSlot,
		Credential: func(context.Context) (string, error) { return joinedEffectGuardBearer, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	planClaims, err := NewObservationPlanClient(transport(origin, joinedAPI, planClaimCert), joinedSlot)
	if err != nil {
		t.Fatal(err)
	}
	effectClaims, err := NewObservationOwnerClient(ObservationOwnerClientConfig{
		Owner: transport(origin, joinedAPI, effectAuthCert), Slot: joinedSlot,
		Credential: func(context.Context) (string, error) { return joinedEffectOwnerBearer, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	late, err := scopedeffect.NewLateObservationAuthority(effectClaims, key, joinedController)
	if err != nil {
		t.Fatal(err)
	}
	physical := observedEffectBackend{Backend: kube.Backend, afterRead: func() { trace.add("kubernetes") }}
	effect, err := workloadfence.NewOwner(key, kube.Object, installedEffectFence{head: fence, trace: trace},
		physical, unusedEffectAuthority{}, joinedBarrierTrust(t, joinedSlot))
	if err != nil {
		t.Fatal(err)
	}
	effectReader, err := workloadfence.NewScopedObservationReader(effect, joinedController, late)
	if err != nil {
		t.Fatal(err)
	}
	effectHandler, err := scopedeffect.NewHandler(scopedeffect.Config{Key: key, OwnerURI: joinedReceipt,
		Callers: []scopedeffect.Caller{{PeerURI: joinedPlanEffect, Steps: []uint16{layout.Before, layout.After}}},
		Reader:  effectReader, Claims: effectClaims, Openings: openings, Signer: effectSigner, Timeout: vaultkv.MaxOperationTime})
	if err != nil {
		t.Fatal(err)
	}
	effectOrigin := startJoinedPlanHTTPS(t, effectHandler, effectServerCert, roots)
	effectClient, err := scopedeffect.NewClient(scopedeffect.ClientConfig{
		Transport: transport(effectOrigin, joinedEffect, planEffectCert), Key: key, OwnerURI: joinedReceipt, Openings: openings,
	})
	if err != nil {
		t.Fatal(err)
	}
	workloadToken := vaultgrant.ProtectedToken{Issuer: joinedOAuthIssuer, Audience: joinedVaultAudience,
		Digest: sha256.Sum256([]byte("joined Plan fixture workload bearer")),
		Actor: access.Actor{SubjectID: "service_account:joined-workload-account", ClientID: "joined-plan-workload-client",
			AccountID: key.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)},
	}
	req := joinedEffectReadRequest(endpoint, key, kube, baselineTarget, workloadToken)
	req.Approval.FenceInventoryDigest = fenceDigest
	saved := seedJoinedNativePlan(t, plans, key, pair, req.Approval)
	planHandler, err := scopedplan.NewHandler(scopedplan.HandlerConfig{Key: key, Layout: layout, OwnerURI: joinedPlanReceipt,
		CallerURI: joinedPlanReader, Proofs: planProofs, Openings: openings, Effect: effectClient, Claims: planClaims, Plans: plans,
		Signer: planSigner, Timeout: vaultkv.MaxOperationTime,
		Material: func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
			trace.add("plan-material")
			return plan.Scope == saved.Selection.Scope && plan.Target == saved.Selection.Target && plan.ProfileID == req.Approval.Scope.ProfileID &&
				plan.DirectDelivery != nil && plan.DirectDelivery.ConfigMap == "joined-plan-material" &&
				plan.DirectDelivery.MaterialDigest == req.Approval.Query.MaterialDigest, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	planOrigin := startJoinedPlanHTTPS(t, planHandler, planServerCert, roots)
	planClient, err := scopedplan.NewClient(scopedplan.ClientConfig{Transport: transport(planOrigin, joinedPlanEndpoint, planReaderCert),
		Key: key, Layout: layout, OwnerURI: joinedPlanReceipt, Proofs: newProofVerifier(), Openings: openings})
	if err != nil {
		t.Fatal(err)
	}
	var profileClient *scopedprofile.Client
	if includeProfile {
		profileClaims, err := NewObservationProfileClient(transport(origin, joinedAPI, profileClaimCert), joinedSlot)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
			ClusterID: kube.Object.ClusterID, Origin: kube.profileRelayURL, RootCAs: kube.profileRelayRoots, Timeout: vaultkv.MaxOperationTime,
			Credentials: func(ctx context.Context) (string, error) {
				trace.add("profile-kubernetes")
				return nativeKubeProfileRelayBearer, ctx.Err()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		profileHandler, err := scopedprofile.NewHandler(scopedprofile.HandlerConfig{Key: key, Layout: profileLayout,
			OwnerURI: joinedProfileReceipt, CallerURI: joinedProfileReader, Proofs: newProofVerifier(), Openings: openings,
			Identity: identity, Claims: profileClaims, Signer: profileSigner, Timeout: vaultkv.MaxOperationTime})
		if err != nil {
			t.Fatal(err)
		}
		profileOrigin := startJoinedPlanHTTPS(t, profileHandler, certificate(110, x509.ExtKeyUsageServerAuth, joinedProfileServer), roots)
		profileClient, err = scopedprofile.NewClient(scopedprofile.ClientConfig{
			Transport: transport(profileOrigin, joinedProfileServer, certificate(111, x509.ExtKeyUsageClientAuth, joinedProfileReader)),
			Key:       key, Layout: profileLayout, OwnerURI: joinedProfileReceipt, Proofs: newProofVerifier(), Openings: openings,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	before, err := svc.OrdinaryQuota(t.Context())
	if err != nil || !before.Present {
		t.Fatalf("ordinary quota baseline unavailable: %v", err)
	}
	counters := svc.Counters()
	req.StartedAt = time.Now().UTC().Truncate(time.Millisecond)
	req.Deadline = req.StartedAt.Add(vaultkv.MaxOperationTime)
	compact, err := delivery.Sign(time.Now(), req)
	if err != nil {
		t.Fatalf("sign exact installed Plan operation: %v", err)
	}
	verifiedReq, err := guardProofs.Verify(time.Now(), compact, workloadToken)
	if err != nil {
		t.Fatalf("Guard proof verification with original workload credential: %v", err)
	}
	opened, err := guardClient.Begin(t.Context(), compact)
	if err != nil {
		t.Fatalf("private Guard Begin: %v", err)
	}
	trace.expect(t, "opening-epoch", "guard-target", "begin")
	proofDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(compact)))
	window, err := openings.VerifyGuardOpeningsForRequest(time.Now(), opened, verifiedReq, proofDigest)
	if err != nil || window.Len() != len(steps) {
		t.Fatalf("Guard cannot verify the returned bracket: %v", err)
	}
	if includeProfile {
		render := window.RenderTarget()
		if window.Target().RenderTargetDigest == "" || render.GetCurrent().GetSpec() == nil ||
			render.GetCurrent().GetSpecDigest() != baselineTarget.GetCurrent().GetSpecDigest() {
			t.Fatal("Profile window lost the exact signed deployment render input")
		}
	}
	result, err := planClient.Read(t.Context(), compact, workloadobservation.PlanOpeningSet{
		Before: opened.Openings[layout.Before-1], Material: opened.Openings[layout.Material-1], After: opened.Openings[layout.After-1],
	})
	if err != nil || result == nil || result.Plan == nil {
		t.Fatalf("native Plan observation: %v", err)
	}
	if result.Plan.Scope != saved.Selection.Scope || result.Plan.Target != saved.Selection.Target ||
		result.Plan.ProfileID != saved.Selection.ProfileID || result.Plan.LaunchPlanDigest != req.Approval.Scope.LaunchPlanDigest ||
		!result.Plan.MeasuredAt.Equal(saved.ApprovedAt) || len(result.Plan.Render) != 1 || result.Plan.Render[0].Key != "feature" {
		t.Fatal("Plan readback did not preserve the canonical persisted approval")
	}
	if len(result.Outcomes) != 3 || result.Outcomes[0].Claim.Step != layout.Before || result.Outcomes[1].Claim.Step != layout.Material ||
		result.Outcomes[2].Claim.Step != layout.After {
		t.Fatal("Guard did not receive the complete ordered Plan bracket")
	}
	trace.expect(t, "claim", "fence", "kubernetes", "confirm", "live-authorization", "accepted", "fence",
		"plan-claim", "plan-postgres", "plan-material", "claim", "fence", "kubernetes", "confirm", "live-authorization", "accepted", "fence")
	outcomes := result.Outcomes
	if includeProfile {
		profileOpenings := workloadobservation.ProfileOpeningSet{After: opened.Openings[profileLayout.After-1],
			Profile: opened.Openings[profileLayout.Profile-1]}
		if _, outcome, err := profileClient.Read(t.Context(), compact, profileOpenings, outcomes[0]); !errors.Is(err, ownerhttp.ErrInvalidRequest) || outcome.Receipt != "" {
			t.Fatalf("Profile accepted an opening Effect receipt in place of the closing one: %v", err)
		}
		trace.expect(t)
		profile, outcome, err := profileClient.Read(t.Context(), compact, profileOpenings, outcomes[2])
		if err != nil || !profile.Matches || outcome.Claim.Step != profileLayout.Profile || outcome.Receipt == "" ||
			profile.Identity != (scopedprofile.Identity{ClusterID: kube.Object.ClusterID, AccountID: key.Address.AccountID,
				ApplicationID: key.Address.ApplicationID, NamespaceUID: kube.Object.NamespaceUID, ServiceAccountUID: kube.ServiceAccountUID}) {
			t.Fatalf("native scoped Profile identity did not match the Plan proof: %+v, %v", profile, err)
		}
		trace.expect(t, "profile-claim", "profile-kubernetes")
		outcomes = append(outcomes, outcome)
	}
	if err := window.VerifyOutcomes(time.Now(), outcomes); err != nil {
		t.Fatalf("Guard did not receive the complete verified observation graph: %v", err)
	}
	if ok, err := guardClient.Seal(t.Context(), opened.CloseHandle, outcomes); err != nil || !ok {
		t.Fatalf("native Guard Seal after Plan observation: %t, %v", ok, err)
	}
	trace.expect(t, "seal", "guard-target", "closing-epoch")
	if ok, err := guardClient.Seal(t.Context(), opened.CloseHandle, outcomes); ok || !errors.Is(err, ownerhttp.ErrUnavailable) {
		t.Fatalf("replayed Plan seal confirmed: %t, %v", ok, err)
	}
	trace.expect(t, "seal-conflict")
	finish := svc.Counters()
	if finish.QuotaDebits-counters.QuotaDebits != 2 || finish.EffectChecks-counters.EffectChecks != 4 || finish.DeniedChecks != counters.DeniedChecks {
		t.Fatalf("unexpected Guard quota or Effect authorization totals: before %+v, after %+v", counters, finish)
	}
	assertJoinedPlanPhysicalReads(t, kube, includeProfile)
	t.Log("native Plan approval under its restricted PostgreSQL login; two physical K3s reads and a single confirmed etcd seal")
	if includeProfile {
		t.Log("native Profile claimed the accepted closing Effect predecessor before reading Namespace and ServiceAccount identity")
	}
}

type joinedPlanJournal struct{ effectJournalTrace }

func (j joinedPlanJournal) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	claim, err := j.EtcdObservationJournal.ClaimAfterAcceptance(ctx, window, step, binding, predecessors)
	if err == nil {
		if step == joinedProfileStep {
			j.trace.add("profile-claim")
		} else {
			j.trace.add("plan-claim")
		}
	}
	return claim, err
}

func assertJoinedPlanPhysicalReads(t *testing.T, kube *scopedEffectNativeKube, includeProfile bool) {
	t.Helper()
	requests := kube.Requests()
	effect := []string{kube.namespacePath, kube.serviceAccountPath, kube.deploymentPath, kube.serviceAccountPath, kube.namespacePath}
	want := append(append([]string(nil), effect...), effect...)
	if includeProfile {
		want = append(want, kube.namespacePath, kube.serviceAccountPath, kube.namespacePath)
	}
	if len(requests) != len(want) {
		t.Fatalf("native observation issued %d Kubernetes requests, want %d", len(requests), len(want))
	}
	for i, request := range requests {
		role, suffix := "effect", ""
		if i >= 2*len(effect) {
			role, suffix = "profile", " role=profile"
		}
		if request.Role != role || request.Method != http.MethodGet || request.Path != want[i] || request.Status != http.StatusOK || request.AuditID == "" {
			t.Fatalf("unexpected native Kubernetes request %d: %+v", i+1, request)
		}
		t.Logf("native Effect GET %d %s status=%d auditID=%s%s", i+1, request.Path, request.Status, request.AuditID, suffix)
	}
}

func joinedPlanReceiptPair(t *testing.T, owner workloadobservation.ReceiptOwner, keyID string, seed byte) (*workloadobservation.OwnerReceiptSigner, *workloadobservation.OwnerReceiptVerifier) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	signer, err := workloadobservation.NewOwnerReceiptSigner(owner, keyID, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, keyID, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

type joinedPlanStore struct {
	*workloadplans.PostgresStore
	trace *effectTrace
}

func (s joinedPlanStore) FindApprovedWorkloadPlan(ctx context.Context, selection effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	plan, err := s.PostgresStore.FindApprovedWorkloadPlan(ctx, selection)
	if err == nil && plan != nil {
		s.trace.add("plan-postgres")
	}
	return plan, err
}

func openJoinedNativePlanStore(t *testing.T, svc *joinedEffectServiceFixture, trace *effectTrace) joinedPlanStore {
	t.Helper()
	const adminRole = "iori_dl01_admin"
	socket := svc.admin.Config().ConnConfig.Host
	cluster := joinedEffectPool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 Plan fixture required: %v", err)
	}
	joinedEffectExec(t, cluster, `DO $group$
		BEGIN
			PERFORM pg_advisory_xact_lock(20261205075400);
			IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_workload_plan_runtime') THEN
				CREATE ROLE iori_workload_plan_runtime NOLOGIN;
			END IF;
		END
	$group$`)
	database := "iori_d6_plan_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	role := database + "_login"
	quotedDB, quotedRole := pgx.Identifier{database}.Sanitize(), pgx.Identifier{role}.Sanitize()
	joinedEffectExec(t, cluster, "CREATE DATABASE "+quotedDB)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, statement := range []string{"DROP DATABASE " + quotedDB, "DROP ROLE IF EXISTS " + quotedRole} {
			if _, err := cluster.Exec(ctx, statement); err != nil {
				t.Errorf("remove isolated Plan fixture: %v", err)
			}
		}
	})
	joinedEffectExec(t, cluster, "CREATE ROLE "+quotedRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION IN ROLE iori_workload_plan_runtime")
	admin := joinedEffectPool(t, socket, adminRole, database)
	contract, err := os.ReadFile("../../deploy/postgresql/20261205075400_workload_plans.sql")
	if err != nil {
		t.Fatal(err)
	}
	joinedEffectExec(t, admin, string(contract), pgx.QueryExecModeSimpleProtocol)
	joinedEffectExec(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_plan_runtime")
	cfg := admin.Config()
	cfg.ConnConfig.User = role
	plans, err := workloadplans.OpenPostgresStore(t.Context(), cfg, svc.authority)
	if err != nil {
		t.Fatalf("open installed Plan store with its restricted login: %v", err)
	}
	t.Cleanup(plans.Close)
	return joinedPlanStore{PostgresStore: plans, trace: trace}
}

func seedJoinedNativePlan(t *testing.T, plans joinedPlanStore, key workloadfence.Key, pair workloadfence.Pair,
	approval workloadgrant.Approval) effectreadback.ApprovedWorkloadPlan {
	t.Helper()
	scope := approval.Scope
	data := fmt.Sprintf(`{
		"profileId":%q,"clusterId":%q,"namespaceUid":%q,"serviceAccountUid":%q,
		"vaultAuthMount":"","vaultRole":"","vaultAudience":%q,"aclDigest":%q,
		"launchPlanDigest":%q,"profileDigest":%q,
		"bindings":[{"kind":"config","id":"icf-00000000000000001","version":"1","slot":"FEATURE"}],
		"render":[{"slot":"FEATURE","envName":"FEATURE","vaultDataPath":"config/data/setting","vaultKvVersion":"1","key":"feature","fileName":"feature"}],
		"directDelivery":{"configMap":"joined-plan-material","materialDigest":%q,"subjectTokenAudience":%q,"federationTokenAudience":"https://federation.example"}
	}`, scope.ProfileID, scope.ClusterID, scope.NamespaceUID, scope.ServiceAccountUID, approval.VaultAudience, approval.ACLDigest,
		scope.LaunchPlanDigest, scope.ProfileDigest, approval.Query.MaterialDigest, approval.ProfileTokenAudience)
	saved, err := plans.PutApprovedWorkloadPlan(t.Context(), effectreadback.ApprovedWorkloadPlan{
		Selection: effectreadback.WorkloadProfileQuery{InstallationID: key.InstallationID, ComponentID: scope.ComponentID, ProfileID: scope.ProfileID,
			Scope: statusevidence.Scope{Address: key.Address, AssignmentGeneration: pair.Generation, SpecRevision: pair.Revision,
				ProtectedTargetsDigest: pair.TargetsDigest}, Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}},
		Data: json.RawMessage(data),
	})
	if err != nil || saved.ApprovedAt.IsZero() {
		t.Fatalf("persist canonical approved Plan under its runtime login: %v", err)
	}
	return saved
}

func startJoinedPlanHTTPS(t *testing.T, handler http.Handler, certificate tls.Certificate, roots *x509.CertPool) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
}
