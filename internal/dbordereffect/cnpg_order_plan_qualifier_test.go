// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestCNPGOrderQualifierInstallsExactEvidenceAndApproval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the artifact publisher uses the Linux trusted-directory implementation")
	}
	f := newCNPGQualifierFixture(t)
	qualification, err := f.qualifier.Qualify(t.Context(), f.draft.Order)
	if err != nil || f.calls != cnpgResourceCount {
		t.Fatalf("could not qualify all four distinct native captures: %v", err)
	}
	if _, err := f.renderer.Load(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("qualification unexpectedly installed an approval: %v", err)
	}
	wire, err := EncodeCNPGQualifiedOrderApproval(qualification)
	if err != nil {
		t.Fatal(err)
	}
	qualification, err = DecodeCNPGQualifiedOrderApproval(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCNPGQualifiedOrderApproval(append(append([]byte(nil), wire...), '\n')); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("accepted noncanonical qualification wire: %v", err)
	}
	for range 2 {
		if err := f.installer.Install(t.Context(), qualification); err != nil {
			t.Fatal(err)
		}
	}
	if plan, err := f.renderer.Load(t.Context(), f.draft.Order); err != nil || len(plan.Objects) != cnpgResourceCount {
		t.Fatalf("renderer could not load qualified installed plan: %v", err)
	}
	evidencePath := filepath.Join(f.renderer.directory, f.draft.ApprovalFile+".evidence")
	stored, err := os.ReadFile(evidencePath)
	if err != nil || !bytes.Equal(stored, wire) {
		t.Fatal("signed native evidence was not installed beside the approval")
	}
	second, err := f.qualifier.Qualify(t.Context(), f.draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.installer.Install(t.Context(), second); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("distinct qualification replaced existing evidence: %v", err)
	}
	retained, err := os.ReadFile(evidencePath)
	if err != nil || !bytes.Equal(retained, stored) {
		t.Fatal("immutable evidence changed during a conflicting install")
	}
}

func TestCNPGOrderInstallerResumesPersistedEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the artifact publisher uses the Linux trusted-directory implementation")
	}
	f := newCNPGQualifierFixture(t)
	read := f.installer.verifier.readState
	var reads int
	f.installer.verifier.readState = func(ctx context.Context, order dborderowner.EffectOrder) (CNPGQualificationState, error) {
		reads++
		if reads == 2 {
			return CNPGQualificationState{}, dborderowner.ErrUnavailable
		}
		return read(ctx, order)
	}
	var issued int
	issue := func(ctx context.Context, order dborderowner.EffectOrder) (CNPGQualifiedOrderApproval, error) {
		issued++
		return f.qualifier.Qualify(ctx, order)
	}
	if err := f.installer.Ensure(t.Context(), f.draft.Order, issue); !errors.Is(err, dborderowner.ErrUnavailable) || issued != 1 {
		t.Fatalf("interrupted installation did not leave recoverable evidence: %v", err)
	}
	if _, err := f.renderer.Load(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("installed a plan after the independent check failed: %v", err)
	}
	f.installer.verifier.readState = read
	f.state.Closed = true
	if err := f.installer.Ensure(t.Context(), f.draft.Order, issue); !errors.Is(err, dborderowner.ErrDenied) || issued != 1 {
		t.Fatalf("pending evidence bypassed the current close fence: %v", err)
	}
	f.state.Closed = false
	for range 2 {
		if err := f.installer.Ensure(t.Context(), f.draft.Order, issue); err != nil || issued != 1 {
			t.Fatalf("retry did not finish with the original independent captures: %v", err)
		}
	}
	f.state.Closed = true
	if err := f.installer.Ensure(t.Context(), f.draft.Order, issue); !errors.Is(err, dborderowner.ErrDenied) || issued != 1 {
		t.Fatalf("a saved approval bypassed the order's live close fence: %v", err)
	}
	if plan, err := f.renderer.Load(t.Context(), f.draft.Order); err != nil || len(plan.Objects) != cnpgResourceCount {
		t.Fatalf("settled qualification did not load through the native renderer: %v", err)
	}
}

func TestCNPGOrderQualifierPinsAccountServerSecretBeforeDryRun(t *testing.T) {
	f := newCNPGQualifierFixtureWithTrust(t, true, true)
	tlsUID := f.state.TLSSecretUID
	f.state.TLSSecretUID = ""
	if _, err := f.qualifier.Qualify(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrDenied) || f.calls != 0 {
		t.Fatalf("an unresolved server Secret reached native dry-run: %v", err)
	}
	f.state.TLSSecretUID = tlsUID
	qualification, err := f.qualifier.Qualify(t.Context(), f.draft.Order)
	if err != nil || qualification.Approval.TLSSecretUID != tlsUID || qualification.State.TLSSecretUID != tlsUID {
		t.Fatalf("the approval did not seal the independently read UID: %v", err)
	}
	f.state.TLSSecretUID = uid(430)
	if err := f.installer.Install(t.Context(), qualification); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("a replaced server Secret passed installation: %v", err)
	}
	if runtime.GOOS == "linux" {
		f.state.TLSSecretUID = tlsUID
		if err := f.installer.Install(t.Context(), qualification); err != nil {
			t.Fatal(err)
		}
		loaded, err := f.renderer.Load(t.Context(), f.draft.Order)
		if err != nil || loaded.ServerTrust.TLSSecret.UID != tlsUID {
			t.Fatalf("installed approval failed to load the exact Secret UID: %v", err)
		}
	}
}

func TestCNPGOrderInstallerResumesLocallyPersistedLegacyHBAEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the artifact publisher uses the Linux trusted-directory implementation")
	}
	f := newCNPGQualifierFixtureWithTrust(t, true, false)
	order := f.draft.Order
	old, err := f.qualifier.Qualify(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	cfg := CNPGOrderPlanConfig{Profile: f.renderer.profile, ApprovedDirectory: f.renderer.directory, ApprovalKey: f.renderer.approvalKey}
	cfg.Profile.RestrictRuntimeHBA = true
	renderer, err := NewCNPGOrderPlanRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	install, err := NewCNPGOrderPlanInstaller(CNPGOrderPlanInstallerConfig{
		Renderer: renderer, Actor: f.installer.verifier.actor, CaptureKey: f.installer.verifier.captureKey, ReadState: f.installer.verifier.readState,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.state.ProfileDigest = renderer.profileDigest
	if err := install.Install(t.Context(), old); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("new install accepted a v1 issuer response: %v", err)
	}
	calls := 0
	issue := func(context.Context, dborderowner.EffectOrder) (CNPGQualifiedOrderApproval, error) {
		calls++
		return old, nil
	}
	if err := install.Ensure(t.Context(), order, issue); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
		t.Fatalf("new order accepted a v1 issuer response: %v", err)
	}
	path := filepath.Join(cfg.ApprovedDirectory, f.draft.ApprovalFile+".evidence")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unaccepted response persisted as a pending approval: %v", err)
	}
	saved, err := EncodeCNPGQualifiedOrderApproval(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, saved, 0600); err != nil {
		t.Fatal(err)
	}
	f.state.ProfileDigest = old.State.ProfileDigest
	if err := install.Ensure(t.Context(), order, issue); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
		t.Fatalf("saved evidence bypassed the current profile read: %v", err)
	}
	f.state.ProfileDigest = renderer.profileDigest
	f.state.Closed = true
	if err := install.Ensure(t.Context(), order, issue); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
		t.Fatalf("saved evidence bypassed the close fence: %v", err)
	}
	f.state.Closed = false
	f.state.TLSSecretUID = uid(430)
	if err := install.Ensure(t.Context(), order, issue); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
		t.Fatalf("saved evidence bypassed TLS Secret rotation: %v", err)
	}
	f.state.TLSSecretUID = old.State.TLSSecretUID
	for range 2 {
		if err := install.Ensure(t.Context(), order, issue); err != nil || calls != 1 {
			t.Fatalf("retry failed to publish the originally qualified plan: %v", err)
		}
	}
	plan, err := renderer.Load(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	spec := jsonObject(plan.Objects[cnpgClusterIndex].Object)["spec"].(map[string]any)
	if _, exists := spec["postgresql"].(map[string]any)["pg_hba"]; exists {
		t.Fatal("local legacy approval acquired new HBA rules")
	}
}

func TestCNPGOrderQualifierRejectsMismatchedAuthenticatedAudit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(map[string]any)
	}{
		{"live request", func(audit map[string]any) { audit["requestURI"] = "/apis/example?fieldValidation=Strict" }},
		{"actor mismatch", func(audit map[string]any) { audit["user"].(map[string]string)["uid"] = uid(991) }},
		{"different namespace", func(audit map[string]any) { audit["objectRef"].(map[string]string)["namespace"] = "other" }},
		{"missing policy result", func(audit map[string]any) { delete(audit, "annotations") }},
		{"different policy result", func(audit map[string]any) {
			for key := range audit["annotations"].(map[string]string) {
				audit["annotations"].(map[string]string)[key] = uid(992)
			}
		}},
		{"admission spent", func(audit map[string]any) {
			audit["annotations"].(map[string]string)["live.iori.example/"+AuditAnnotationKey] = "spent"
		}},
		{"foreign request body", func(audit map[string]any) {
			object := audit["requestObject"].(map[string]any)
			object["spec"].(map[string]any)["imageName"] = "unexpected"
			audit["requestObject"] = object
		}},
		{"substituted response UID", func(audit map[string]any) {
			object := jsonObject(audit["responseObject"].(json.RawMessage))
			object["metadata"].(map[string]any)["uid"] = uid(993)
			audit["responseObject"] = object
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGQualifierFixture(t)
			f.amendAudit = tc.amend
			if _, err := f.qualifier.Qualify(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrDenied) || f.calls != 1 {
				t.Fatalf("wrong audit authorized more work: calls=%d error=%v", f.calls, err)
			}
		})
	}
}

func TestCNPGOrderQualifierRejectsStateAndSignatureDrift(t *testing.T) {
	t.Run("stale saved revision never reaches dry-run transport", func(t *testing.T) {
		f := newCNPGQualifierFixture(t)
		f.state.Current.SpecRevision++
		if _, err := f.qualifier.Qualify(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrDenied) || f.calls != 0 {
			t.Fatalf("stale saved revision was used: calls=%d error=%v", f.calls, err)
		}
	})
	t.Run("configuration changed before signing", func(t *testing.T) {
		f := newCNPGQualifierFixture(t)
		f.changeProfileAfterCapture = true
		if _, err := f.qualifier.Qualify(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrDenied) || f.calls != cnpgResourceCount {
			t.Fatalf("changed installed profile was signed: calls=%d error=%v", f.calls, err)
		}
	})
	t.Run("invalid capture signature or stale install", func(t *testing.T) {
		f := newCNPGQualifierFixture(t)
		f.invalidCaptureSignature = true
		if _, err := f.qualifier.Qualify(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrDenied) || f.calls != 1 {
			t.Fatalf("untrusted collector evidence was accepted: calls=%d error=%v", f.calls, err)
		}
		f.invalidCaptureSignature = false
		qualified, err := f.qualifier.Qualify(t.Context(), f.draft.Order)
		if err != nil {
			t.Fatal(err)
		}
		f.state.Current.AssignmentGeneration++
		if err := f.installer.Install(t.Context(), qualified); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("signed approval survived a mismatching revision at install: %v", err)
		}
		if _, err := f.renderer.Load(t.Context(), f.draft.Order); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("stale approval was installed: %v", err)
		}
	})
}

type cnpgQualifierFixture struct {
	t                         *testing.T
	renderer                  *CNPGOrderPlanRenderer
	draft                     CNPGOrderPlanDraft
	native                    CNPGOrderPlanApproval
	qualifier                 *CNPGOrderPlanQualifier
	installer                 *CNPGOrderPlanInstaller
	state                     CNPGQualificationState
	collectorKey              ed25519.PrivateKey
	calls                     int
	amendAudit                func(map[string]any)
	invalidCaptureSignature   bool
	changeProfileAfterCapture bool
}

func newCNPGQualifierFixture(t *testing.T) *cnpgQualifierFixture {
	t.Helper()
	return newCNPGQualifierFixtureWithTrust(t, false, false)
}

func newCNPGQualifierFixtureWithTrust(t *testing.T, accountRoot, restrictHBA bool, enableMigration ...bool) *cnpgQualifierFixture {
	t.Helper()
	cfg, renderer, draft, approvalKey := cnpgOrderPlanFixture(t)
	if accountRoot {
		cfg.Profile.AccountCA = testCNPGAccountCA(cfg.Profile.Namespace)
		cfg.Profile.RestrictRuntimeHBA = restrictHBA
		var err error
		renderer, err = NewCNPGOrderPlanRenderer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		draft, err = renderer.draft(draft.Order, uid(420))
		if err != nil {
			t.Fatal(err)
		}
		if len(enableMigration) == 1 && enableMigration[0] {
			cfg.Profile.MigrationBootstrap = true
			evidence := testCNPGMigrationNativeObservation(t, cfg.Profile, draft.Order, draft.ServerTrust.TLSSecret, time.Now().UTC().Add(time.Hour))
			cfg.ReadMigration = func(_ context.Context, profile CNPGOrderPlanProfile, order dborderowner.EffectOrder) (CNPGMigrationNativeObservation, error) {
				if profile != cfg.Profile || order != draft.Order {
					t.Fatal("migration qualification escaped the accepted order")
				}
				return evidence, nil
			}
			renderer, err = NewCNPGOrderPlanRenderer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			draft, err = renderer.draftForEvidence(draft.Order, draft.ServerTrust.TLSSecret.UID, renderer.profileDigest, evidence, time.Now())
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	admission := dborderowner.Admission{Key: draft.Order.Key, Class: spec.DatabaseClassPostgresSmall, AttemptID: draft.Order.AttemptID,
		DecisionID: draft.Order.DecisionID, ControllerSubjectID: "service_account:external-owner", AssignmentGeneration: 1, SpecRevision: 2,
		SpecDigest: domainDigest("fixture", []byte("spec")), ProtectedTargetsDigest: domainDigest("fixture", []byte("protection"))}
	fixture := &cnpgQualifierFixture{t: t, renderer: renderer, draft: draft, collectorKey: key, native: cnpgOrderTestApproval(t, draft),
		state: CNPGQualificationState{Accepted: dborderowner.AcceptedOrder{Admission: admission, AcceptedAt: time.Now().UTC().Add(-time.Minute),
			EvidenceDigest: domainDigest("fixture", []byte("order acceptance"))}, Current: admission,
			Namespace: renderer.profile.Namespace, ProfileDigest: draft.ProfileDigest, TLSSecretUID: draft.ServerTrust.TLSSecret.UID}}
	actor := WriterIdentity{Username: "system:serviceaccount:db-infra:dry-run-qualifier", UID: uid(400)}
	readState := func(_ context.Context, _ dborderowner.EffectOrder) (CNPGQualificationState, error) {
		return fixture.state, nil
	}
	fixture.qualifier, err = NewCNPGOrderPlanQualifier(CNPGOrderPlanQualifierConfig{Renderer: renderer, ApprovalKey: approvalKey,
		CaptureKey: pub, Actor: actor, ReadState: readState, Capture: fixture.capture})
	if err != nil {
		t.Fatal(err)
	}
	fixture.installer, err = NewCNPGOrderPlanInstaller(CNPGOrderPlanInstallerConfig{Renderer: renderer, CaptureKey: pub,
		Actor: actor, ReadState: readState})
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *cnpgQualifierFixture) capture(_ context.Context, request CNPGQualificationRequest, raw []byte) (SignedCNPGQualificationCapture, error) {
	index := slices.Index(cnpgRegistryOrder[:], request.Operation)
	f.calls++
	if index < 0 || !bytes.Equal(raw, f.draft.Objects[index].Object) || request.RequestDigest != domainDigest("iori/database/cnpg/qualification-request/v1", raw) {
		f.t.Fatal("capture port received a different request body")
	}
	now := time.Now().UTC()
	capture := CNPGQualificationCapture{Request: request, StartedAt: now, FinishedAt: now, Status: 201, AuditID: uid(450 + f.calls),
		Response: f.native.Objects[index]}
	auditedRequest := jsonObject(raw)
	if request.Operation == dborderowner.CreateCluster {
		auditedRequest["spec"].(map[string]any)["enablePDB"] = true
	}
	audit := map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "Event", "auditID": capture.AuditID, "stage": "ResponseComplete",
		"level": "RequestResponse", "verb": "create", "requestURI": request.RequestURI(), "requestReceivedTimestamp": now, "stageTimestamp": now,
		"user": map[string]string{"username": request.Actor.Username, "uid": request.Actor.UID},
		"objectRef": map[string]string{"name": request.Target.Name, "namespace": request.Target.Namespace, "resource": request.Target.Resource,
			"apiGroup": cnpgGroup, "apiVersion": cnpgVersion},
		"annotations":   map[string]string{cnpgQualificationGuardMarker(request.Target.NamespaceUID, request.Actor.UID): request.Actor.UID},
		"requestObject": auditedRequest, "responseObject": capture.Response, "responseStatus": map[string]any{"code": 201}}
	if f.amendAudit != nil {
		f.amendAudit(audit)
	}
	var err error
	capture.Audit, err = json.Marshal(audit)
	if err != nil {
		f.t.Fatal(err)
	}
	message, err := CNPGQualificationCaptureMessage(capture)
	if err != nil {
		f.t.Fatal(err)
	}
	signature := ed25519.Sign(f.collectorKey, message)
	if f.invalidCaptureSignature {
		signature[0] ^= 1
	}
	if f.changeProfileAfterCapture && f.calls == cnpgResourceCount {
		f.state.ProfileDigest = domainDigest("fixture", []byte("new installed profile"))
	}
	return SignedCNPGQualificationCapture{Capture: capture, Signature: signature}, nil
}
