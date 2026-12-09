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
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testobservation"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	joinedInstallation  = "installation-a"
	joinedController    = "controller"
	joinedAccount       = "account-a"
	joinedSlot          = "target-a"
	joinedComponent     = "web"
	joinedGuard         = "spiffe://site.test/guard"
	joinedEffect        = "spiffe://site.test/effect"
	joinedEffectAuth    = "spiffe://site.test/effect-admission"
	joinedAPI           = "spiffe://site.test/iori"
	joinedReceipt       = "spiffe://site.test/effect-receipt"
	joinedOAuthIssuer   = "https://kaname.example"
	joinedVaultAudience = "https://vault.example"
	joinedProfile       = "profile-a"
)

type effectTrace struct {
	mu     sync.Mutex
	events []string
}

func (r *effectTrace) add(event string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *effectTrace) expect(t *testing.T, want ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.events, want) {
		t.Fatalf("scoped Effect order %v, want %v", r.events, want)
	}
	r.events = nil
}

type effectJournalTrace struct {
	*walauthority.EtcdObservationJournal
	trace *effectTrace
}

func (j effectJournalTrace) ReadEpoch(ctx context.Context) (walauthority.ObservationEpoch, error) {
	epoch, err := j.EtcdObservationJournal.ReadEpoch(ctx)
	if err == nil {
		j.trace.add("opening-epoch")
	}
	return epoch, err
}

func (j effectJournalTrace) BeginAny(ctx context.Context, openings []walauthority.ObservationOpening,
	epoch walauthority.ObservationEpoch) (walauthority.ObservationWindow, error) {
	window, err := j.EtcdObservationJournal.BeginAny(ctx, openings, epoch)
	if err == nil {
		j.trace.add("begin")
	}
	return window, err
}

func (j effectJournalTrace) Claim(ctx context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, previous []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	value, err := j.EtcdObservationJournal.Claim(ctx, window, step, binding, previous)
	if err == nil {
		j.trace.add("claim")
	} else if errors.Is(err, walauthority.ErrObservationConflict) {
		j.trace.add("claim-conflict")
	}
	return value, err
}

func (j effectJournalTrace) Confirm(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	err := j.EtcdObservationJournal.Confirm(ctx, window, claim)
	if err == nil {
		j.trace.add("confirm")
	}
	return err
}

func (j effectJournalTrace) AcceptConfirmation(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	err := j.EtcdObservationJournal.AcceptConfirmation(ctx, window, claim)
	if err == nil {
		j.trace.add("accepted")
	}
	return err
}

func (j effectJournalTrace) SealConfirmedOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [32]byte, steps []uint16) error {
	err := j.EtcdObservationJournal.SealConfirmedOnce(ctx, window, claims, result, steps)
	if err == nil {
		j.trace.add("seal")
	} else if errors.Is(err, walauthority.ErrObservationConflict) {
		j.trace.add("seal-conflict")
	}
	return err
}

func (j effectJournalTrace) CheckObservationEpoch(ctx context.Context, window walauthority.ObservationWindow) error {
	err := j.EtcdObservationJournal.CheckObservationEpoch(ctx, window)
	if err == nil {
		j.trace.add("closing-epoch")
	}
	return err
}

// installedEffectFence supplies the pre-admitted fence head. This test
// exercises the observation window on real etcd and the Kubernetes read, and
// keeps installation of the workload fence and its WAL authority separate.
type installedEffectFence struct {
	head  workloadfence.Fence
	trace *effectTrace
}

func (f installedEffectFence) Read(_ context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
	if key != f.head.Key || command != "" {
		return workloadfence.Snapshot{}, errors.New("unexpected joined fence journal read")
	}
	f.trace.add("fence")
	head := f.head
	return workloadfence.Snapshot{Fence: &head, ReadAt: time.Now().UTC()}, nil
}

func (installedEffectFence) LatestCommitted(context.Context, workloadfence.Key, int64) (*workloadfence.Command, error) {
	return nil, errors.New("joined observation must not read command history")
}

func (installedEffectFence) CompareAndSwap(context.Context, int64, workloadfence.Fence, *workloadfence.Command) (workloadfence.Snapshot, error) {
	return workloadfence.Snapshot{}, errors.New("joined observation must not write the workload fence")
}

type observedEffectBackend struct {
	workloadfence.Backend
	afterRead func()
}

func (b observedEffectBackend) Read(ctx context.Context) (workloadfence.ObjectState, error) {
	state, err := b.Backend.Read(ctx)
	if err == nil {
		b.afterRead()
	}
	return state, err
}

func (observedEffectBackend) Apply(context.Context, workloadfence.Patch) error {
	return errors.New("joined observation must not dispatch a Kubernetes PATCH")
}

type unusedEffectAuthority struct{}

func (unusedEffectAuthority) AuthorizeGate(context.Context, workloadfence.GateAction, workloadfence.Key,
	workloadfence.Pair, string,
) error {
	return errors.New("scoped observation fell back to the ordinary gate authority")
}

func (unusedEffectAuthority) AuthorizeBaseAdmission(context.Context, workloadfence.Key, workloadfence.Pair,
	string,
) (workloadfence.BaseAdmission, error) {
	return workloadfence.BaseAdmission{}, errors.New("joined observation must not authorize a write")
}

func (unusedEffectAuthority) LoadChange(context.Context, workloadfence.Key, workloadfence.WorkRequest) (workloadfence.WorkloadChange, error) {
	return workloadfence.WorkloadChange{}, errors.New("joined observation must not load a command")
}

type joinedEffectTargetReader struct {
	controller *service.Controller
	trace      *effectTrace
}

func (joinedEffectTargetReader) BoundController() (string, string) {
	return joinedController, joinedAccount
}

func (r joinedEffectTargetReader) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	target, err := r.controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environment})
	if err == nil {
		r.trace.add("guard-target")
	}
	return target, err
}

func joinedEffectPeer(t *testing.T, id string) *url.URL {
	t.Helper()
	peer, err := url.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func startJoinedEffectPrivateAPI(t *testing.T, cert tls.Certificate, roots *x509.CertPool,
	controller *service.Controller, verifier ControllerVerifier, handler *ScopedObservationHandler,
) (string, string) {
	t.Helper()
	server, err := NewObservedWithScopedObservation(cert, roots, verifier, controller, controller.Operations(), nil, nil, handler)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return listener.Addr().String(), "https://" + net.JoinHostPort("localhost", port)
}

func joinedBarrierTrust(t *testing.T, target string) workloadfence.BarrierTrust {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	scopes := []fenceproof.Scope{{Kind: "workloads", TargetID: target, Mechanism: "fenced_at_owner"}}
	signer, err := fenceproof.NewSigner("barrier", "effect-fixture", "barrier-key", key, scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier("barrier", []fenceproof.TrustedKey{{
		Issuer: "effect-fixture", KeyID: "barrier-key", PublicKey: key.Public().(ed25519.PublicKey), Scopes: scopes,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return workloadfence.BarrierTrust{Signer: signer, Verifier: verifier}
}

func joinedEffectReadRequest(endpoint vaultkv.Endpoint, key workloadfence.Key, kube *scopedEffectNativeKube,
	target *ioriv1.ControllerTarget, token vaultgrant.ProtectedToken) workloadgrant.Request {
	now := time.Now().UTC().Truncate(time.Millisecond)
	address := key.Address
	return workloadgrant.Request{AttemptID: uuid.NewString(), StartedAt: now, Deadline: now.Add(vaultkv.MaxOperationTime),
		Endpoint: endpoint, Reference: workloaddelivery.Reference{Path: "config/data/setting", Version: "1"}, Keys: []string{"feature"}, Token: token,
		Approval: workloadgrant.Approval{
			Query: workloadgrant.ApprovalQuery{PodName: "joined-workload-pod", PodUID: uuid.NewString(), ProfileID: joinedProfile,
				LaunchPlanDigest: scopedTestDigest, MaterialDigest: scopedTestDigest},
			Scope: workloaddelivery.Scope{
				InstallationID: joinedInstallation, ClusterID: kube.Object.ClusterID,
				AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
				EnvironmentID: address.EnvironmentID, ComponentID: joinedComponent, NamespaceUID: kube.Object.NamespaceUID,
				ServiceAccountUID: kube.ServiceAccountUID, ProfileID: joinedProfile, ProfileDigest: scopedTestDigest,
				VaultNamespace: endpoint.Namespace, LaunchPlanDigest: scopedTestDigest,
				AssignmentGeneration: strconv.FormatInt(target.GetTarget().GetGeneration(), 10),
				Revision:             strconv.FormatInt(target.GetTarget().GetRevision(), 10),
			},
			AuditID: uuid.NewString(), PodOwnerUID: uuid.NewString(), RootControllerUID: kube.Object.UID,
			FenceTargetID: key.TargetID, ProtectedTargetsDigest: target.GetProtectedTargetsDigest(),
			FenceInventoryDigest: scopedTestDigest, ACLDigest: scopedTestDigest,
			Projection: vaultgrant.AppliedProjection{Revision: "1", Digest: scopedTestDigest}, ProfileTokenAudience: "https://profile.example",
			VaultAudience: joinedVaultAudience, ServiceAccountID: "joined-workload-account", ClientID: token.Actor.ClientID,
		},
	}
}

func TestJoinedScopedEffectNative(t *testing.T) {
	if os.Getenv("IORI_TEST_NATIVE_EFFECT_KUBE_DIR") == "" {
		t.Skip("set IORI_TEST_NATIVE_EFFECT_KUBE_DIR to the isolated native K3s fixture")
	}
	if os.Getenv("IORI_DL01_SOCKET") == "" || os.Getenv("IORI_TEST_NATIVE_ETCD_DIR") == "" {
		t.Fatal("joined Effect requires native PostgreSQL and etcd alongside K3s")
	}
	trace := &effectTrace{}
	etcd := testobservation.Open(t, joinedInstallation, 2)
	journal := effectJournalTrace{EtcdObservationJournal: etcd.Journal, trace: trace}
	kube := openScopedEffectNativeKube(t, nil)
	serviceFixture := openJoinedEffectService(t)
	key := workloadfence.Key{InstallationID: joinedInstallation, OwnerID: "effect-a", TargetID: serviceFixture.TargetID, Address: serviceFixture.Address}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok || key.TargetID != joinedSlot || key.Address.AccountID != joinedAccount || serviceFixture.ComponentID != joinedComponent ||
		kube.Object.Namespace != key.Address.AccountID || kube.ServiceAccount != key.Address.ApplicationID {
		t.Fatal("K3s, PostgreSQL and workload identity fixtures need the same installed slot")
	}
	pair := workloadfence.Pair{Generation: serviceFixture.Generation, Revision: serviceFixture.Revision, TargetsDigest: digest}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: joinedReceipt}
	receiptKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{20}, ed25519.SeedSize))
	receiptVerifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, "receipt-key", receiptKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	receiptSigner, err := workloadobservation.NewOwnerReceiptSigner(owner, "receipt-key", receiptKey)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := workloadobservation.NewObservationGraph(joinedInstallation, joinedGuard,
		[]workloadobservation.ObservationStep{{Verifier: receiptVerifier}})
	if err != nil {
		t.Fatal(err)
	}
	authorityTrust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: joinedAPI, KeyID: "observation-key",
		Authority: etcd.Authority, Scope: workloadobservation.ObservationOpeningScopePin{
			Address: key.Address, ClusterID: kube.Object.ClusterID, ControllerID: joinedController,
			WorkloadTargetID: joinedSlot, ComponentID: joinedComponent,
		},
	}
	openingKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, ed25519.SeedSize))
	signer, err := workloadobservation.NewObservationOpeningSigner(authorityTrust, openingKey)
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(authorityTrust, openingKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	proofConfig := workloadgrant.Config{InstallationID: joinedInstallation, ClusterID: kube.Object.ClusterID,
		ProfileID: joinedProfile, ProfileDigest: scopedTestDigest, Endpoint: endpoint,
		Audience: "https://guard.example", OAuthIssuer: joinedOAuthIssuer, VaultAudience: joinedVaultAudience}
	deliveryKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, ed25519.SeedSize))
	deliverySigning := vaultgrant.SigningKey{Issuer: "https://delivery.example", KeyID: "delivery-key", Key: deliveryKey}
	deliveryTrust := vaultgrant.RoleKey{Issuer: deliverySigning.Issuer, KeyID: deliverySigning.KeyID,
		Key: deliveryKey.Public().(ed25519.PublicKey)}
	delivery, err := workloadgrant.NewSigner(proofConfig, deliverySigning)
	if err != nil {
		t.Fatal(err)
	}
	guardProofs, err := workloadgrant.NewVerifier(proofConfig, deliveryTrust)
	if err != nil {
		t.Fatal(err)
	}
	apiProofs, err := workloadgrant.NewVerifier(proofConfig, deliveryTrust)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: kube.Object.ClusterID, ComponentID: joinedComponent, ControllerID: joinedController,
		Endpoint: endpoint, Slots: 2, Targets: joinedEffectTargetReader{controller: serviceFixture.Controller, trace: trace},
		Journal: journal, Graph: graph,
		Selectors: func(target workloadobservation.ObservationTarget, _ workloadobservation.GuardReadScope) ([]string, error) {
			selection, err := scopedeffect.SelectionFor(key, target)
			if err != nil {
				return nil, err
			}
			hash, err := selection.Digest()
			return []string{hash}, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ca := issueCertificate(t, 1, nil, 0)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	apiCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth, joinedEffectPeer(t, joinedAPI))
	effectCert := issueCertificate(t, 3, &ca, x509.ExtKeyUsageServerAuth, joinedEffectPeer(t, joinedEffect))
	guardCert := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, joinedGuard))
	effectAuthCert := issueCertificate(t, 5, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, joinedEffectAuth))
	verifier, guardProfile, effectProfile := serviceFixture.Verifier(t, joinedGuard, joinedEffectAuth)
	guardSlot := &ScopedGuardSlot{
		Profile: guardProfile,
		Begin: func(ctx context.Context, proof string) (workloadobservation.GuardOpenings, error) {
			verified, err := apiProofs.VerifySignedMetadata(time.Now(), proof)
			if err != nil {
				return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
			}
			opened, err := coordinator.BeginSigned(ctx, verified, signer)
			if errors.Is(err, walauthority.ErrObservationInvalid) {
				return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
			}
			return opened, err
		},
		Seal: func(ctx context.Context, handle string, results []workloadobservation.ObservationOutcome) (bool, error) {
			sealed, err := coordinator.SealSigned(ctx, handle, openings, results)
			if errors.Is(err, walauthority.ErrObservationInvalid) {
				return false, ErrObservationGuardDenied
			}
			return sealed, err
		},
	}
	handler, err := NewScopedObservationHandler(verifier, func(ctx context.Context, target workloadobservation.ObservationTarget) error {
		trace.add("live-authorization")
		return serviceFixture.Controller.ConfirmScopedWorkloadObservation(ctx, service.ScopedWorkloadObservationTarget{
			Address: target.Scope.Address, ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID,
			AssignmentGeneration: target.Scope.AssignmentGeneration, SpecRevision: target.Scope.SpecRevision,
			NormalizationVersion: target.NormalizationVersion, SpecDigest: target.SpecDigest,
			ProtectedTargetsDigest: target.Scope.ProtectedTargetsDigest, TrustedBuildDigest: target.TrustedBuildDigest,
		})
	}, []ScopedObservationSlot{{ID: joinedSlot, Profile: effectProfile, Owner: owner,
		Openings: openings, Signer: signer, Journal: journal, Guard: guardSlot}})
	if err != nil {
		t.Fatal(err)
	}
	address, origin := startJoinedEffectPrivateAPI(t, apiCert, roots, serviceFixture.Controller, verifier, handler)
	targetConn := privateClient(t, address, credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "localhost",
		Certificates: []tls.Certificate{guardCert}, MinVersion: tls.VersionTLS12}))
	baselineTarget, err := ioriv1.NewInternalControllerServiceClient(targetConn).GetTarget(
		metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+joinedEffectGuardBearer),
		&ioriv1.GetTargetRequest{EnvironmentId: key.Address.EnvironmentID},
	)
	if err != nil || baselineTarget.GetTarget().GetGeneration() != pair.Generation ||
		baselineTarget.GetTarget().GetRevision() != pair.Revision || baselineTarget.GetProtectedTargetsDigest() != pair.TargetsDigest {
		t.Fatalf("ordinary private gRPC target did not confirm the native fixture assignment: %v", err)
	}
	effectAdmission := ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: origin, PeerURI: joinedAPI, ClientCertificate: effectAuthCert, RootCAs: roots, Timeout: 2 * time.Second},
		Slot:  joinedSlot, Credential: func(context.Context) (string, error) { return joinedEffectOwnerBearer, nil },
	}
	claims, err := NewObservationOwnerClient(effectAdmission)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := NewObservationGuardClient(ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: origin, PeerURI: joinedAPI, ClientCertificate: guardCert, RootCAs: roots, Timeout: vaultkv.MaxOperationTime},
		Slot:  joinedSlot, Credential: func(context.Context) (string, error) { return joinedEffectGuardBearer, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongRole, err := NewObservationGuardClient(effectAdmission)
	if err != nil {
		t.Fatal(err)
	}
	late, err := scopedeffect.NewLateObservationAuthority(claims, key, joinedController)
	if err != nil {
		t.Fatal(err)
	}
	installedAt := time.Now().UTC().Add(-time.Minute)
	fence := workloadfence.Fence{Key: key, Pair: pair, Object: kube.Object, Sequence: 9, State: workloadfence.Open,
		Gate: kube.Gate, LastCommand: kube.Command, ControllerIdentity: joinedController,
		InstalledAt: installedAt, BarrierExpiresAt: installedAt.Add(time.Hour), BarrierDigest: scopedTestDigest}
	var revokeOnRead atomic.Bool
	physical := observedEffectBackend{Backend: kube.Backend, afterRead: func() {
		trace.add("kubernetes")
		if revokeOnRead.Load() {
			serviceFixture.Revoke(true)
		}
	}}
	effect, err := workloadfence.NewOwner(key, kube.Object, installedEffectFence{head: fence, trace: trace},
		physical, unusedEffectAuthority{}, joinedBarrierTrust(t, joinedSlot))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := workloadfence.NewScopedObservationReader(effect, joinedController, late)
	if err != nil {
		t.Fatal(err)
	}
	effectHandler, err := scopedeffect.NewHandler(scopedeffect.Config{Key: key, OwnerURI: joinedReceipt,
		Callers: []scopedeffect.Caller{{PeerURI: joinedGuard, Steps: []uint16{1}}}, Reader: reader,
		Claims: claims, Openings: openings, Signer: receiptSigner, Timeout: vaultkv.MaxOperationTime})
	if err != nil {
		t.Fatal(err)
	}
	effectServer := httptest.NewUnstartedServer(effectHandler)
	effectServer.TLS = &tls.Config{Certificates: []tls.Certificate{effectCert}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	effectServer.StartTLS()
	t.Cleanup(effectServer.Close)
	effectClient, err := scopedeffect.NewClient(scopedeffect.ClientConfig{
		Transport: ownerhttp.Config{Origin: strings.Replace(effectServer.URL, "127.0.0.1", "localhost", 1), PeerURI: joinedEffect,
			RootCAs: roots, ClientCertificate: guardCert, Timeout: vaultkv.MaxOperationTime},
		Key: key, OwnerURI: joinedReceipt, Openings: openings,
	})
	if err != nil {
		t.Fatal(err)
	}
	workloadToken := vaultgrant.ProtectedToken{Issuer: joinedOAuthIssuer, Audience: joinedVaultAudience,
		Digest: sha256.Sum256([]byte("joined fixture workload bearer")),
		Actor: access.Actor{SubjectID: "service_account:joined-workload-account", ClientID: "joined-workload-client",
			AccountID: key.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)},
	}
	open := func() (workloadobservation.GuardOpenings, workloadobservation.VerifiedGuardOpenings) {
		t.Helper()
		req := joinedEffectReadRequest(endpoint, key, kube, baselineTarget, workloadToken)
		proof, err := delivery.Sign(time.Now(), req)
		if err != nil {
			t.Fatal(err)
		}
		verifiedRequest, err := guardProofs.Verify(time.Now(), proof, workloadToken)
		if err != nil {
			t.Fatalf("guard failed to verify the original workload credential: %v", err)
		}
		if denied, err := wrongRole.Begin(t.Context(), proof); !errors.Is(err, ownerhttp.ErrUnavailable) ||
			denied.CloseHandle != "" || len(denied.Openings) != 0 {
			t.Fatalf("Effect used Guard lifecycle: %v", err)
		}
		trace.expect(t)
		opened, err := guard.Begin(t.Context(), proof)
		if err != nil {
			t.Fatalf("private Guard Begin failed: %v", err)
		}
		trace.expect(t, "opening-epoch", "guard-target", "begin")
		proofDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(proof)))
		verified, err := openings.VerifyGuardOpeningsForRequest(time.Now(), opened, verifiedRequest, proofDigest)
		if err != nil || verified.Len() != 1 {
			t.Fatalf("guard failed to authenticate the returned exact window: %v", err)
		}
		return opened, verified
	}

	readQuota := func() joinedEffectQuotaSnapshot {
		t.Helper()
		quota, err := serviceFixture.OrdinaryQuota(t.Context())
		if err != nil || !quota.Present {
			t.Fatalf("read ordinary quota for active assignment: %+v, %v", quota, err)
		}
		return quota
	}
	readQuota()
	start := serviceFixture.Counters()
	baselineReads := len(kube.Requests())
	before := baselineReads
	opened, observation := open()
	target, opening := observation.Target(), opened.Openings[0]
	quota := readQuota()
	result, outcome, err := effectClient.Read(t.Context(), opening, target, 1, nil)
	if err != nil || result.State != workloadfence.Open || outcome.Receipt == "" {
		t.Fatalf("native Effect observation: %+v, %v", result, err)
	}
	trace.expect(t, "claim", "fence", "kubernetes", "confirm", "live-authorization", "accepted", "fence")
	kube.AssertReadOrder(t, before)
	if _, _, err := effectClient.Read(t.Context(), opening, target, 1, nil); err == nil {
		t.Fatal("one-use opening permitted a repeated Effect read")
	}
	trace.expect(t, "claim-conflict")
	kube.AssertReadOrder(t, before)
	if got := readQuota(); got != quota {
		t.Fatalf("the Effect observation or its repeat changed ordinary quota from %+v to %+v", quota, got)
	}
	outcomes := []workloadobservation.ObservationOutcome{outcome}
	if err := observation.VerifyOutcomes(time.Now(), outcomes); err != nil {
		t.Fatalf("Guard rejected the signed Effect observation: %v", err)
	}
	if ok, err := guard.Seal(t.Context(), opened.CloseHandle, outcomes); err != nil || !ok {
		t.Fatalf("private Guard Seal failed: %t, %v", ok, err)
	}
	trace.expect(t, "seal", "guard-target", "closing-epoch")
	quota = readQuota()
	if ok, err := guard.Seal(t.Context(), opened.CloseHandle, outcomes); ok || !errors.Is(err, ownerhttp.ErrUnavailable) {
		t.Fatalf("replayed Guard Seal confirmed a closed window: %t, %v", ok, err)
	}
	trace.expect(t, "seal-conflict")
	if got := readQuota(); got != quota {
		t.Fatalf("the replayed Seal changed ordinary quota from %+v to %+v", quota, got)
	}

	before = len(kube.Requests())
	rejected, rejectedObservation := open()
	bad := rejected.Openings[0]
	quota = readQuota()
	revokeOnRead.Store(true)
	if current, receipt, err := effectClient.Read(t.Context(), bad, rejectedObservation.Target(), 1, nil); err == nil ||
		current != (scopedeffect.Result{}) || receipt != (workloadobservation.ObservationOutcome{}) {
		t.Fatal("a live IAM revocation after Kubernetes read exposed a signed result")
	}
	trace.expect(t, "claim", "fence", "kubernetes", "confirm", "live-authorization")
	kube.AssertReadOrder(t, before)
	if _, _, err := effectClient.Read(t.Context(), bad, rejectedObservation.Target(), 1, nil); err == nil {
		t.Fatal("the denied Effect window could be reopened")
	}
	trace.expect(t, "claim-conflict")
	kube.AssertReadOrder(t, before)
	if err := rejectedObservation.VerifyOutcomes(time.Now(), outcomes); !errors.Is(err, walauthority.ErrObservationInvalid) {
		t.Fatalf("Guard accepted a signed outcome from another window: %v", err)
	}
	if ok, err := guard.Seal(t.Context(), rejected.CloseHandle, outcomes); ok || err != nil {
		t.Fatalf("late-denied window closed using an authentic receipt from another window: %t, %v", ok, err)
	}
	trace.expect(t)
	if got := readQuota(); got != quota {
		t.Fatalf("late denial or its repeat changed ordinary quota from %+v to %+v", quota, got)
	}
	finish := serviceFixture.Counters()
	if finish.QuotaDebits-start.QuotaDebits != 3 || finish.DeniedChecks-start.DeniedChecks != 1 ||
		finish.EffectChecks-start.EffectChecks != 3 {
		t.Fatalf("unexpected guarded and scoped IAM/quota totals: before %+v after %+v", start, finish)
	}
	if reads := len(kube.Requests()) - baselineReads; reads != 10 {
		t.Fatalf("joined Guard and Effect issued %d native GETs, want two five-GET observations", reads)
	}
	t.Log("private h2 Guard Begin/Seal with native etcd and PostgreSQL; distinct Effect transport and two native Kubernetes reads")
}
