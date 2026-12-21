// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeActivationRequiresCurrentAcceptedRunOnBothSides(t *testing.T) {
	const peer = "spiffe://iori.test/owners/controller"
	const namespaceUID = "10000000-0000-4000-8000-000000000001"
	const creatorUID = "10000000-0000-4000-8000-000000000002"
	const activationID = "10000000-0000-4000-8000-000000000003"
	address := activeRunAddress{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	digest := "sha256:" + strings.Repeat("d", 64)
	cfg := NativeActivationConfig{InstallationID: "iori-mvp", ClusterID: "iori-kind", OwnerID: "native-jobs", TargetID: "native-jobs",
		ControllerID: "sva00000000000000001", PeerURI: peer, Timeout: 2 * time.Second}
	request := nativeActivationRequest{Version: 1, RequestID: "10000000-0000-4000-8000-000000000004", ClusterID: cfg.ClusterID,
		OwnerID: cfg.OwnerID, TargetID: cfg.TargetID, ControllerID: cfg.ControllerID, NamespaceUID: namespaceUID,
		Pair: pairWire{Generation: 1, Revision: 4, TargetsDigest: digest}, DefinitionDigest: digest,
		Key: activeRunKey{InstallationID: cfg.InstallationID, Address: address, ComponentID: "task", RunKey: "Run.first"}}
	witness := kubeobserve.JobAdmissionActivation{InstallationID: cfg.InstallationID, ClusterID: cfg.ClusterID, Namespace: address.AccountID,
		NamespaceUID: namespaceUID, ProfileDigest: digest, CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: creatorUID}
	var reads, observations, writes, approvalReads int
	var staleOnRead int
	var declaredMigration bool
	migration := workloaddelivery.JobMigrationSelection{DecisionID: "10000000-0000-4000-8000-000000000005", ApprovalDigest: digest}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	cfg.ReadMigrationApproval = func(_ context.Context, q NativeActivationQuery) (time.Time, error) {
		approvalReads++
		if q.MigrationApproval != migration || q.Gate != request.query().Gate || q.Key != request.query().Key || q.DefinitionDigest != digest {
			return time.Time{}, jobledger.ErrDenied
		}
		return expires, nil
	}
	targets := nativeActivationTargetsFunc(func(_ context.Context, got store.Address) (*ioriv1.ControllerTarget, error) {
		reads++
		if got != store.Address(address) {
			t.Fatal("activation read another Environment")
		}
		runKey := request.Key.RunKey
		if reads == staleOnRead {
			runKey = "Run.other"
		}
		component := &ioriv1.ComponentSpec{Kind: "job", ComponentId: request.Key.ComponentID, RunKey: &runKey}
		if declaredMigration {
			component.DatabaseMigration = &ioriv1.JobDatabaseMigration{EnvironmentId: "ien-0123456789abcdefh", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567"}
		}
		return &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(4),
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
			PlanState: "usable", ProtectedTargetsDigest: digest, ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: cfg.TargetID}},
			Current: &ioriv1.SpecSnapshot{Revision: 4, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{
				component}}, ComponentFingerprints: []*ioriv1.ComponentFingerprint{
				{ComponentId: request.Key.ComponentID, Fingerprint: digest}}},
			LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: cfg.ClusterID, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
		}, nil
	})
	publisher := nativeActivationPublisherFunc(func(ctx context.Context, namespace string, uid kubeobserve.UID,
		admit jobledger.AdmitJobActivation, confirm jobledger.AuthorizeJobActivation,
	) (jobledger.JobActivationReceipt, error) {
		if namespace != address.AccountID || string(uid) != namespaceUID {
			t.Fatal("activation writer received another namespace lifetime")
		}
		if err := admit(ctx); err != nil {
			return jobledger.JobActivationReceipt{}, err
		}
		observations++
		plan, err := confirm(ctx, witness)
		if err != nil {
			return jobledger.JobActivationReceipt{}, err
		}
		if declaredMigration && (plan.DecisionID != migration.DecisionID || plan.ApprovalDigest != digest || !expires.Equal(plan.ExpiresAt)) {
			t.Fatal("authenticated migration permit and expiry were not carried to the SQL publisher")
		}
		if !declaredMigration && (!plan.ExpiresAt.IsZero() || plan.DecisionID != "" || plan.ApprovalDigest != "") {
			t.Fatal("ordinary Job inherited a migration selection")
		}
		writes++
		if err := admit(ctx); err != nil {
			return jobledger.JobActivationReceipt{}, err
		}
		observations++
		if _, err := confirm(ctx, witness); err != nil {
			return jobledger.JobActivationReceipt{}, err
		}
		return jobledger.JobActivationReceipt{ID: activationID, Admission: witness}, nil
	})
	h, err := NewNativeActivationHandler(cfg, targets, publisher)
	if err != nil {
		t.Fatal(err)
	}
	post := func(query nativeActivationRequest, uri string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(query)
		if err != nil {
			t.Fatal(err)
		}
		body, err := jcs.Transform(raw)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, NativeActivationPath, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = activeRunTLS(t, uri)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	if out := post(request, "spiffe://iori.test/owners/other"); out.Code != http.StatusForbidden || reads != 0 || observations != 0 || writes != 0 {
		t.Fatal("unauthorized certificate reached the activation SQL authority")
	}
	changed := request
	changed.DefinitionDigest = "sha256:" + strings.Repeat("e", 64)
	if out := post(changed, peer); out.Code != http.StatusServiceUnavailable || reads != 1 || observations != 0 || writes != 0 {
		t.Fatal("unaccepted run reached coverage or SQL")
	}
	staleOnRead = reads + 2
	if out := post(request, peer); out.Code != http.StatusServiceUnavailable || reads != staleOnRead || observations != 1 || writes != 0 {
		t.Fatal("a target change during coverage reached SQL")
	}
	staleOnRead = reads + 3
	if out := post(request, peer); out.Code != http.StatusServiceUnavailable || reads != staleOnRead || observations != 2 || writes != 1 {
		t.Fatal("a target change during SQL reached post-commit coverage")
	}
	staleOnRead = reads + 4
	if out := post(request, peer); out.Code != http.StatusServiceUnavailable || reads != staleOnRead || observations != 4 || writes != 2 || strings.Contains(out.Body.String(), activationID) {
		t.Fatal("a target change during post-commit coverage returned a receipt")
	}
	reads, observations, writes = 0, 0, 0
	staleOnRead = 0
	out := post(request, peer)
	var reply nativeActivationReply
	if out.Code != http.StatusOK || !jwsv1.DecodeCanonical(out.Body.Bytes(), &reply) || reply.RequestID != request.RequestID ||
		reply.ActivationID != activationID || reply.ProfileDigest != digest || reads != 4 || observations != 2 || writes != 1 {
		t.Fatal("current Job admission was not bracketed by live authority")
	}
	withPermit := request
	withPermit.MigrationApproval = migration
	if out := post(withPermit, peer); out.Code == http.StatusOK || approvalReads != 0 || writes != 1 {
		t.Fatal("the caller could select the migration branch for an ordinary Job")
	}
	declaredMigration = true
	if out := post(request, peer); out.Code == http.StatusOK || approvalReads != 0 || writes != 1 {
		t.Fatal("omitting the permit turned a migration Job into an ordinary Job")
	}
	if out := post(withPermit, peer); out.Code != http.StatusOK || approvalReads != 2 || writes != 2 {
		t.Fatal("the current migration permit was not bound on both sides of activation")
	}
	expires = time.Now().UTC().Add(-time.Second)
	if out := post(withPermit, peer); out.Code == http.StatusOK || approvalReads != 3 || writes != 2 {
		t.Fatal("an expired migration approval reached the activation write")
	}
}

type nativeActivationTargetsFunc func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)

func (f nativeActivationTargetsFunc) ReadJobTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	return f(ctx, address)
}

type nativeActivationPublisherFunc func(context.Context, string, kubeobserve.UID, jobledger.AdmitJobActivation, jobledger.AuthorizeJobActivation) (jobledger.JobActivationReceipt, error)

func (f nativeActivationPublisherFunc) Activate(ctx context.Context, namespace string, uid kubeobserve.UID,
	admit jobledger.AdmitJobActivation, confirm jobledger.AuthorizeJobActivation,
) (jobledger.JobActivationReceipt, error) {
	return f(ctx, namespace, uid, admit, confirm)
}
