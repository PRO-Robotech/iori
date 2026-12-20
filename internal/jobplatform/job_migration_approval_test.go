// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstalledJobMigrationApprovalOverMTLS(t *testing.T) {
	fixture := newJobMigrationRPCFixture(t)
	route := fixture.handler(t)
	readConfig := pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanControllerURI, "", route)
	reader, err := NewJobMigrationApprovalReader(readConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writeConfig := pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanAPIURI, "", route)
	writer, err := NewJobMigrationApprovalWriter(writeConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	if _, err := reader.ReadJobMigrationApproval(t.Context(), fixture.target); !errors.Is(err, workloadplans.ErrJobMigrationApprovalNotFound) ||
		fixture.definitions.Load() != 2 || fixture.storage.reads.Load() != 1 {
		t.Fatalf("current unapproved Job returned %v", err)
	}
	if _, err := writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, fixture.evidence); err != nil ||
		fixture.definitions.Load() != 4 || fixture.storage.writes.Load() != 1 {
		t.Fatalf("API could not record the exact current approval: %v", err)
	}
	got, err := reader.ReadJobMigrationApproval(t.Context(), fixture.target)
	if err != nil || got.Selection != fixture.evidence.Selection || !bytes.Equal(got.Receipt, fixture.evidence.Receipt) {
		t.Fatalf("controller could not read the exact receipt: %v", err)
	}
	if _, err := writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, fixture.evidence); err != nil {
		t.Fatalf("exact authenticated replay failed: %v", err)
	}
	conflicting := fixture.approval
	conflicting.DecisionID = uuid.NewString()
	if _, err := writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, signJobMigrationRPCApproval(t, conflicting)); !errors.Is(err, jobledger.ErrConflict) {
		t.Fatalf("approval replacement returned %v", err)
	}

	input, _, err := makeJobMigrationApprovalInput(t.Context(), fixture.target)
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []struct {
		config    ownerhttp.Config
		path      string
		operation string
		input     any
	}{
		{readConfig, NativeJobMigrationApprovalWritePath, writeNativeJobMigrationApproval,
			jobMigrationApprovalPut{Target: input, Evidence: wireJobMigrationApproval(fixture.evidence)}},
		{writeConfig, NativeJobMigrationApprovalReadPath, readNativeJobMigrationApproval, input},
	} {
		denied.config.Path = denied.path
		client, err := New(denied.config, true)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		before := fixture.definitions.Load()
		if _, err := client.read(t.Context(), denied.operation, denied.input, false); !errors.Is(err, jobledger.ErrUnavailable) ||
			fixture.definitions.Load() != before {
			t.Fatalf("incorrect caller reached the Job authority for %s: %v", denied.path, err)
		}
	}
	if _, err := NewJobMigrationApprovalWriter(readConfig); !errors.Is(err, jobledger.ErrInvalid) {
		t.Fatalf("controller certificate could construct an API writer: %v", err)
	}
	if _, err := NewJobMigrationApprovalReader(writeConfig); !errors.Is(err, jobledger.ErrInvalid) {
		t.Fatalf("API certificate could construct a controller reader: %v", err)
	}
	unpinned := readConfig
	unpinned.PeerSPKISHA256 = [32]byte{}
	if _, err := NewJobMigrationApprovalReader(unpinned); !errors.Is(err, jobledger.ErrInvalid) {
		t.Fatalf("unpinned proxy was accepted: %v", err)
	}
	wrongPin := readConfig
	wrongPin.PeerSPKISHA256[0] ^= 1
	impostor, err := NewJobMigrationApprovalReader(wrongPin)
	if err != nil {
		t.Fatal(err)
	}
	defer impostor.Close()
	before := fixture.definitions.Load()
	if _, err := impostor.ReadJobMigrationApproval(t.Context(), fixture.target); !errors.Is(err, jobledger.ErrUnavailable) ||
		fixture.definitions.Load() != before {
		t.Fatalf("incorrect proxy server key reached the Job authority: %v", err)
	}
}

func TestInstalledJobMigrationApprovalRecoversOriginalDecisionAfterResponseLoss(t *testing.T) {
	fixture := newJobMigrationRPCFixture(t)
	writer, err := NewJobMigrationApprovalWriter(pinnedAuthorityHandlerConfig(t,
		installedJobPlanProxyURI, installedJobPlanAPIURI, "", fixture.handler(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	// First write reached WAL. The API restarted before it could reply.
	fixture.storage.saved = fixture.evidence
	retry := fixture.approval
	retry.IssuedAt = retry.IssuedAt.Add(time.Second)
	retry.ExpiresAt = retry.ExpiresAt.Add(time.Second)
	got, err := writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, signJobMigrationRPCApproval(t, retry))
	if err != nil || got.Selection != fixture.evidence.Selection || !bytes.Equal(got.Receipt, fixture.evidence.Receipt) ||
		fixture.storage.reads.Load() != 1 || fixture.definitions.Load() != 2 {
		t.Fatalf("lost response changed the original grant or skipped closing reads: %v", err)
	}
	for _, change := range []func(*dbordereffect.CNPGMigrationApproval){
		func(a *dbordereffect.CNPGMigrationApproval) { a.SubjectID = "user:usr00000000000000002" },
		func(a *dbordereffect.CNPGMigrationApproval) { a.DecisionID = uuid.NewString() },
		func(a *dbordereffect.CNPGMigrationApproval) {
			a.Target.Database.Resources.DatabaseUID = uuid.NewString()
		},
	} {
		other := retry
		change(&other)
		got, err = writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, signJobMigrationRPCApproval(t, other))
		if !errors.Is(err, jobledger.ErrConflict) || len(got.Receipt) != 0 {
			t.Fatalf("another decision recovered the saved grant: %v", err)
		}
	}
}

func TestInstalledJobMigrationApprovalExpiredDecisionOverMTLS(t *testing.T) {
	fixture := newJobMigrationRPCFixture(t)
	approval := fixture.approval
	approval.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	approval.IssuedAt = approval.ExpiresAt.Add(-time.Minute)
	fixture.storage.saved = signJobMigrationRPCApproval(t, approval)
	route := fixture.handler(t)
	reader, err := NewJobMigrationApprovalReader(pinnedAuthorityHandlerConfig(t,
		installedJobPlanProxyURI, installedJobPlanControllerURI, "", route))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := reader.ReadJobMigrationApproval(t.Context(), fixture.target)
	if !errors.Is(err, workloadplans.ErrJobMigrationApprovalExpired) || !errors.Is(err, jobledger.ErrDenied) || len(got.Receipt) != 0 {
		t.Fatalf("expired receipt was exposed or lost its typed denial: %v", err)
	}
	writer, err := NewJobMigrationApprovalWriter(pinnedAuthorityHandlerConfig(t,
		installedJobPlanProxyURI, installedJobPlanAPIURI, "", route))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	original := bytes.Clone(fixture.storage.saved.Receipt)
	got, err = writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, fixture.evidence)
	if !errors.Is(err, workloadplans.ErrJobMigrationApprovalExpired) || !errors.Is(err, jobledger.ErrDenied) ||
		len(got.Receipt) != 0 || !bytes.Equal(original, fixture.storage.saved.Receipt) {
		t.Fatalf("retry of an expired decision lost its typed denial or changed the saved receipt: %v", err)
	}
}

func TestInstalledJobMigrationApprovalRejectsWrongTargetAndExpiredRequest(t *testing.T) {
	fixture := newJobMigrationRPCFixture(t)
	route := fixture.handler(t)
	config := pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanAPIURI, NativeJobMigrationApprovalWritePath, route)
	client, err := New(config, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for _, test := range []struct {
		name  string
		alter func(*jobMigrationApprovalPut)
	}{
		{"expired exchange", func(input *jobMigrationApprovalPut) {
			input.Target.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
		}},
		{"unbounded exchange", func(input *jobMigrationApprovalPut) {
			input.Target.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
		}},
		{"closed gate", func(input *jobMigrationApprovalPut) { input.Target.Gate.Open = false }},
		{"foreign controller", func(input *jobMigrationApprovalPut) {
			input.Target.Gate.ControllerID = "sva00000000000000002"
		}},
		{"foreign environment", func(input *jobMigrationApprovalPut) {
			input.Target.Key.Address.EnvironmentID = "ien-00000000000000003"
			input.Target.Gate.Scope.Address.EnvironmentID = input.Target.Key.Address.EnvironmentID
		}},
		{"stale definition", func(input *jobMigrationApprovalPut) { input.Target.DefinitionDigest = jobDigest }},
		{"expired permit", func(input *jobMigrationApprovalPut) {
			expired := fixture.approval
			expired.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(-time.Second)
			expired.IssuedAt = expired.ExpiresAt.Add(-time.Minute)
			input.Evidence = wireJobMigrationApproval(signJobMigrationRPCApproval(t, expired))
		}},
		{"changed Kaname registration", func(input *jobMigrationApprovalPut) {
			foreign := fixture.approval
			foreign.Target.Database.RegisteredVersion = databaseidentity.RegisteredVersion(foreign.IssuedAt.Add(-2 * time.Minute))
			input.Evidence = wireJobMigrationApproval(signJobMigrationRPCApproval(t, foreign))
		}},
		{"different database request", func(input *jobMigrationApprovalPut) {
			foreign := fixture.approval
			database := &foreign.Target.Database
			database.Order.Key.RequestID = "other"
			scope := database.Order.Key.Scope
			address := scope.Address
			database.SourceID = databaseidentity.SourceID(scope.InstallationID, address.AccountID, address.ProjectID,
				address.ApplicationID, address.EnvironmentID, database.Order.Key.RequestID)
			input.Evidence = wireJobMigrationApproval(signJobMigrationRPCApproval(t, foreign))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input, _, err := makeJobMigrationApprovalInput(t.Context(), fixture.target)
			if err != nil {
				t.Fatal(err)
			}
			packet := jobMigrationApprovalPut{Target: input, Evidence: wireJobMigrationApproval(fixture.evidence)}
			test.alter(&packet)
			if _, err := client.read(t.Context(), writeNativeJobMigrationApproval, packet, false); !errors.Is(err, jobledger.ErrDenied) ||
				fixture.storage.writes.Load() != 0 {
				t.Fatalf("invalid write reached storage: %v", err)
			}
		})
	}
	input, _, err := makeJobMigrationApprovalInput(t.Context(), fixture.target)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustJSON(t, request{Version: wireVersion, Operation: writeNativeJobMigrationApproval, Nonce: "invalid",
		Input: jobMigrationApprovalPut{Target: input, Evidence: wireJobMigrationApproval(fixture.evidence)}})
	if _, err := client.owner.Post(t.Context(), raw); err == nil || fixture.storage.writes.Load() != 0 {
		t.Fatalf("write with invalid nonce reached storage: %v", err)
	}
}

func TestInstalledJobMigrationApprovalRechecksCurrentStateAfterStorage(t *testing.T) {
	for _, name := range []string{"write", "existing", "absent"} {
		t.Run(name, func(t *testing.T) {
			fixture := newJobMigrationRPCFixture(t)
			if name == "existing" {
				fixture.storage.saved = fixture.evidence
			}
			fixture.storage.withdraw = &fixture.withdrawn
			route := fixture.handler(t)
			var err error
			var got workloadplans.JobMigrationApprovalEvidence
			if name == "write" {
				writer, createErr := NewJobMigrationApprovalWriter(
					pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanAPIURI, "", route))
				if createErr != nil {
					t.Fatal(createErr)
				}
				defer writer.Close()
				got, err = writer.ConfirmJobMigrationApproval(t.Context(), fixture.target, fixture.evidence)
			} else {
				reader, createErr := NewJobMigrationApprovalReader(
					pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanControllerURI, "", route))
				if createErr != nil {
					t.Fatal(createErr)
				}
				defer reader.Close()
				got, err = reader.ReadJobMigrationApproval(t.Context(), fixture.target)
			}
			if !errors.Is(err, jobledger.ErrDenied) || len(got.Receipt) != 0 || fixture.definitions.Load() != 2 {
				t.Fatalf("withdrawal escaped the post-storage definition read: %v", err)
			}
		})
	}
}

func TestJobMigrationApprovalClientRejectsAResponseForAnotherNonce(t *testing.T) {
	fixture := newJobMigrationRPCFixture(t)
	fixture.storage.saved = fixture.evidence
	route := fixture.handler(t)
	var cached []byte
	var mu sync.Mutex
	replay := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if len(cached) == 0 {
			recorder := httptest.NewRecorder()
			route.ServeHTTP(recorder, r)
			cached = bytes.Clone(recorder.Body.Bytes())
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cached)
	})
	reader, err := NewJobMigrationApprovalReader(
		pinnedAuthorityHandlerConfig(t, installedJobPlanProxyURI, installedJobPlanControllerURI, "", replay))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := reader.ReadJobMigrationApproval(ctx, fixture.target); err != nil {
		t.Fatalf("fresh answer failed: %v", err)
	}
	if got, err := reader.ReadJobMigrationApproval(ctx, fixture.target); !errors.Is(err, jobledger.ErrUnavailable) || len(got.Receipt) != 0 {
		t.Fatalf("previous response was accepted for a new exchange: %v", err)
	}
}

type jobMigrationRPCFixture struct {
	query       controllertarget.JobPlanQuery
	target      workloadplans.JobMigrationApprovalTarget
	approval    dbordereffect.CNPGMigrationApproval
	evidence    workloadplans.JobMigrationApprovalEvidence
	storage     migrationApprovalRPCStore
	definitions atomic.Int32
	withdrawn   atomic.Bool
}

func newJobMigrationRPCFixture(t *testing.T) *jobMigrationRPCFixture {
	t.Helper()
	query, _ := testQuery(t)
	address := query.Key.Address
	address.AccountID, address.ProjectID = "acc00000000000000001", "prj00000000000000001"
	query.Gate.Scope = jobledger.Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: address}
	query.Gate.ControllerID = "sva00000000000000001"
	query.Gate.Pair.Generation, query.Gate.Pair.Revision = 1, 1<<53+1
	query.ProtectedTargets, query.Gate.Pair.TargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	query.Key.InstallationID, query.Key.Address = query.Gate.Scope.InstallationID, address
	dbAddress := address
	dbAddress.EnvironmentID = "ien-00000000000000002"
	now := time.Now().UTC().Truncate(time.Second)
	desired := proto.CloneOf(query.Current.GetSpec())
	desired.Components[0].DatabaseMigration = &ioriv1.JobDatabaseMigration{EnvironmentId: dbAddress.EnvironmentID, RequestId: "postgres", RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute))}
	normalized, err := spec.NormalizeV1(desired, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	query.DefinitionDigest = normalized.ComponentFingerprints[query.Key.ComponentID]
	query.Current.Spec, query.Current.SpecDigest, query.Current.Revision = normalized.Spec, normalized.Digest, query.Gate.Pair.Revision
	query.Current.ComponentFingerprints[0].Fingerprint = query.DefinitionDigest
	target := workloadplans.JobMigrationApprovalTarget{Selection: workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key},
		DefinitionDigest: query.DefinitionDigest}

	databaseScope := dborderowner.Scope{InstallationID: query.Key.InstallationID, Address: dbAddress}
	namespace := dbordereffect.NamespaceTarget{Scope: databaseScope, ClusterID: "iori-kind", Namespace: "database", NamespaceUID: uuid.NewString()}
	approval := dbordereffect.CNPGMigrationApproval{SubjectID: "user:usr00000000000000001", DecisionID: uuid.NewString(),
		IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute),
		Target: dbordereffect.CNPGMigrationTarget{
			Job: dbordereffect.CNPGMigrationJob{Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest,
				SpecDigest: normalized.Digest, ImageDigest: jobDigest},
			Database: dbordereffect.CNPGMigrationDatabase{
				Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: databaseScope, RequestID: "postgres"},
					AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
				Namespace: namespace,
				Resources: dborderowner.Resources{ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID,
					DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
				SourceID: databaseidentity.SourceID(databaseScope.InstallationID, dbAddress.AccountID, dbAddress.ProjectID,
					dbAddress.ApplicationID, dbAddress.EnvironmentID, "postgres"),
				RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute)), SourceRevision: "1",
				SourceDigest: jobDigest, ProviderPlanDigest: jobDigest,
			},
		}}
	return &jobMigrationRPCFixture{query: query, target: target, approval: approval, evidence: signJobMigrationRPCApproval(t, approval)}
}

func (f *jobMigrationRPCFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	scope, key := f.query.Gate.Scope, f.query.Key
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: "iori-kind", AccountID: scope.Address.AccountID,
		ApplicationID: scope.Address.ApplicationID, NamespaceUID: kubeobserve.UID(uuid.NewString()), ServiceAccountUID: kubeobserve.UID(uuid.NewString())}
	read, _, err := NewInstalledJobPlanOwner(InstalledJobPlanOwnerConfig{
		ControllerID: f.query.Gate.ControllerID, ControllerHomeAccountID: "acc00000000000000002",
		ReaderURI: installedJobPlanControllerURI, PublisherURI: installedJobPlanControllerURI,
		DeliveryReaderURIs: []string{"spiffe://test.example/jobs/delivery"},
		KubernetesVersion:  ProtectedKindJobTemplateKubernetesVersion, Timeout: time.Second,
		Plans: planOwnerTestStore{}, MigrationApprovals: &f.storage,
		Resolve: func(_ context.Context, selection InstalledJobPlanSelection) (InstalledJobPlanScope, error) {
			if selection.Scope != scope || selection.ComponentID != key.ComponentID {
				return InstalledJobPlanScope{}, jobledger.ErrDenied
			}
			return InstalledJobPlanScope{Identity: identity, Renderer: new(deploymentrender.JobRenderer),
				Material: func(context.Context, *effectreadback.WorkloadPlan) (bool, error) { return false, nil },
				Definitions: planDefinitionFunc(func(_ context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (controllertarget.JobPlanQuery, error) {
					f.definitions.Add(1)
					if f.withdrawn.Load() || gate != f.query.Gate || key != f.query.Key || definition != f.query.DefinitionDigest {
						return controllertarget.JobPlanQuery{}, jobledger.ErrDenied
					}
					return f.query, nil
				})}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return read
}

func signJobMigrationRPCApproval(t *testing.T, approval dbordereffect.CNPGMigrationApproval) workloadplans.JobMigrationApprovalEvidence {
	t.Helper()
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, ed25519.Sign(key, message))
	if err != nil {
		t.Fatal(err)
	}
	return workloadplans.JobMigrationApprovalEvidence{Selection: selection, Receipt: raw}
}

type migrationApprovalRPCStore struct {
	mu       sync.Mutex
	saved    workloadplans.JobMigrationApprovalEvidence
	reads    atomic.Int32
	writes   atomic.Int32
	withdraw *atomic.Bool
}

func (s *migrationApprovalRPCStore) ReadJobMigrationApproval(context.Context, workloadplans.JobMigrationApprovalTarget,
) (workloadplans.JobMigrationApprovalEvidence, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads.Add(1)
	if s.withdraw != nil {
		s.withdraw.Store(true)
	}
	if len(s.saved.Receipt) == 0 {
		return workloadplans.JobMigrationApprovalEvidence{}, workloadplans.ErrJobMigrationApprovalNotFound
	}
	return s.saved, nil
}

func (s *migrationApprovalRPCStore) PutJobMigrationApproval(_ context.Context, _ workloadplans.JobMigrationApprovalTarget,
	evidence workloadplans.JobMigrationApprovalEvidence,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes.Add(1)
	if s.withdraw != nil {
		s.withdraw.Store(true)
	}
	if len(s.saved.Receipt) != 0 &&
		(s.saved.Selection != evidence.Selection || !bytes.Equal(s.saved.Receipt, evidence.Receipt)) {
		return workloadplans.ErrJobMigrationApprovalConflict
	}
	s.saved = evidence
	return nil
}
