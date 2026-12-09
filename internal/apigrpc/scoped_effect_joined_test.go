//go:build linux && amd64

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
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

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testobservation"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	joinedInstallation = "installation-a"
	joinedController   = "controller"
	joinedAccount      = "account-a"
	joinedSlot         = "target-a"
	joinedComponent    = "web"
	joinedGuard        = "spiffe://site.test/guard"
	joinedEffect       = "spiffe://site.test/effect"
	joinedEffectAuth   = "spiffe://site.test/effect-admission"
	joinedAPI          = "spiffe://site.test/iori"
	joinedReceipt      = "spiffe://site.test/effect-receipt"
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
	targets ioriv1.InternalControllerServiceClient
	trace   *effectTrace
}

func (joinedEffectTargetReader) BoundController() (string, string) {
	return joinedController, joinedAccount
}

func (r joinedEffectTargetReader) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+joinedEffectGuardBearer))
	target, err := r.targets.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environment})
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

func joinedEffectReadRequest(endpoint vaultkv.Endpoint, key workloadfence.Key, object workloadfence.Object, pair workloadfence.Pair,
	serviceAccountUID string,
) workloadgrant.Request {
	now := time.Now().UTC().Truncate(time.Millisecond)
	address := key.Address
	return workloadgrant.Request{AttemptID: uuid.NewString(), StartedAt: now, Deadline: now.Add(vaultkv.MaxOperationTime),
		Endpoint: endpoint, Reference: workloaddelivery.Reference{Path: "config/data/setting", Version: "1"}, Keys: []string{"feature"},
		Approval: workloadgrant.Approval{FenceTargetID: key.TargetID, Scope: workloaddelivery.Scope{
			InstallationID: joinedInstallation, ClusterID: object.ClusterID,
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
			EnvironmentID: address.EnvironmentID, ComponentID: joinedComponent, NamespaceUID: object.NamespaceUID,
			ServiceAccountUID: serviceAccountUID, ProfileID: "profile-a", ProfileDigest: scopedTestDigest,
			LaunchPlanDigest: scopedTestDigest, AssignmentGeneration: strconv.FormatInt(pair.Generation, 10),
			Revision: strconv.FormatInt(pair.Revision, 10),
		}},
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
	ca := issueCertificate(t, 1, nil, 0)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	apiCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth, joinedEffectPeer(t, joinedAPI))
	effectCert := issueCertificate(t, 3, &ca, x509.ExtKeyUsageServerAuth, joinedEffectPeer(t, joinedEffect))
	guardCert := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, joinedGuard))
	effectAuthCert := issueCertificate(t, 5, &ca, x509.ExtKeyUsageClientAuth, joinedEffectPeer(t, joinedEffectAuth))
	verifier, _, effectProfile := serviceFixture.Verifier(t, joinedGuard, joinedEffectAuth)
	handler, err := NewScopedObservationHandler(verifier, func(ctx context.Context, target workloadobservation.ObservationTarget) error {
		trace.add("live-authorization")
		return serviceFixture.Controller.ConfirmScopedWorkloadObservation(ctx, service.ScopedWorkloadObservationTarget{
			Address: target.Scope.Address, ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID,
			AssignmentGeneration: target.Scope.AssignmentGeneration, SpecRevision: target.Scope.SpecRevision,
			NormalizationVersion: target.NormalizationVersion, SpecDigest: target.SpecDigest,
			ProtectedTargetsDigest: target.Scope.ProtectedTargetsDigest, TrustedBuildDigest: target.TrustedBuildDigest,
		})
	}, []ScopedObservationSlot{{ID: joinedSlot, Profile: effectProfile, Owner: owner,
		Openings: openings, Signer: signer, Journal: journal}})
	if err != nil {
		t.Fatal(err)
	}
	address, origin := startJoinedEffectPrivateAPI(t, apiCert, roots, serviceFixture.Controller, verifier, handler)
	targetConn := privateClient(t, address, credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "localhost",
		Certificates: []tls.Certificate{guardCert}, MinVersion: tls.VersionTLS12}))
	targets := joinedEffectTargetReader{targets: ioriv1.NewInternalControllerServiceClient(targetConn), trace: trace}
	claims, err := NewObservationOwnerClient(ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: origin, PeerURI: joinedAPI, ClientCertificate: effectAuthCert, RootCAs: roots, Timeout: 2 * time.Second},
		Slot:  joinedSlot, Credential: func(context.Context) (string, error) { return joinedEffectOwnerBearer, nil },
	})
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
	endpoint := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: kube.Object.ClusterID, ComponentID: joinedComponent, ControllerID: joinedController,
		Endpoint: endpoint, Slots: 2, Targets: targets, Journal: journal, Graph: graph,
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
	open := func() (workloadobservation.GuardObservation, string) {
		t.Helper()
		req := joinedEffectReadRequest(endpoint, key, kube.Object, pair, kube.ServiceAccountUID)
		observed, err := coordinator.Begin(t.Context(), req, scopedTestDigest)
		if err != nil {
			t.Fatal(err)
		}
		trace.expect(t, "guard-target")
		proof, err := signer.Sign(time.Now(), observed, 1)
		if err != nil {
			t.Fatal(err)
		}
		return observed, proof
	}

	readQuota := func() joinedEffectQuotaSnapshot {
		t.Helper()
		quota, err := serviceFixture.OrdinaryQuota(t.Context())
		if err != nil || !quota.Present {
			t.Fatalf("read ordinary quota for active assignment: %+v, %v", quota, err)
		}
		return quota
	}
	start := serviceFixture.Counters()
	before := len(kube.Requests())
	observation, proof := open()
	target := observation.Bound().Target()
	quota := readQuota()
	result, outcome, err := effectClient.Read(t.Context(), proof, target, 1, nil)
	if err != nil || result.State != workloadfence.Open || outcome.Receipt == "" {
		t.Fatalf("native Effect observation: %+v, %v", result, err)
	}
	trace.expect(t, "claim", "fence", "kubernetes", "confirm", "live-authorization", "fence")
	kube.AssertReadOrder(t, before)
	if _, _, err := effectClient.Read(t.Context(), proof, target, 1, nil); err == nil {
		t.Fatal("one-use opening permitted a repeated Effect read")
	}
	trace.expect(t, "claim-conflict")
	kube.AssertReadOrder(t, before)
	if got := readQuota(); got != quota {
		t.Fatalf("the Effect observation or its repeat changed ordinary quota from %+v to %+v", quota, got)
	}
	if ok, err := coordinator.SealAndCheckTarget(t.Context(), observation, []workloadobservation.ObservationOutcome{outcome}); err != nil || !ok {
		t.Fatalf("signed native observation failed to close: %t, %v", ok, err)
	}
	trace.expect(t, "guard-target")

	before = len(kube.Requests())
	rejected, bad := open()
	quota = readQuota()
	revokeOnRead.Store(true)
	if current, receipt, err := effectClient.Read(t.Context(), bad, rejected.Bound().Target(), 1, nil); err == nil ||
		current != (scopedeffect.Result{}) || receipt != (workloadobservation.ObservationOutcome{}) {
		t.Fatal("a live IAM revocation after Kubernetes read exposed a signed result")
	}
	trace.expect(t, "claim", "fence", "kubernetes", "confirm", "live-authorization")
	kube.AssertReadOrder(t, before)
	if _, _, err := effectClient.Read(t.Context(), bad, rejected.Bound().Target(), 1, nil); err == nil {
		t.Fatal("the denied Effect window could be reopened")
	}
	trace.expect(t, "claim-conflict")
	kube.AssertReadOrder(t, before)
	if got := readQuota(); got != quota {
		t.Fatalf("late denial or its repeat changed ordinary quota from %+v to %+v", quota, got)
	}
	finish := serviceFixture.Counters()
	if finish.QuotaDebits-start.QuotaDebits != 3 || finish.DeniedChecks-start.DeniedChecks != 1 ||
		finish.EffectChecks-start.EffectChecks != 3 {
		t.Fatalf("unexpected guarded and scoped IAM/quota totals: before %+v after %+v", start, finish)
	}
	t.Log("native Kubernetes metadata reads and etcd single-use reservations; PostgreSQL assignment with controlled IAM and registration")
}
