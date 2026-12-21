// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindOrderObservationsRoundTrip(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile, order, observed := cnpgKindOrderObservationFixture(t)
	candidate := observedQualificationOrder(order)
	orderDigest := dbordereffect.CNPGQualificationOrderDigest(candidate)
	digest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	ns := profile.Namespace
	epochUID, qualifierUID := uuid.NewString(), uuid.NewString()
	scope := cnpgAuditNamespaceFile{InstallationID: ns.Scope.InstallationID, ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID}
	peer := cnpgGuardStatePeer{captureKey: public, epoch: cnpgKindWriterFenceEpoch{Namespace: scope}}
	fence := &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{AuditEpochUID: epochUID, QualifierUID: qualifierUID}}
	ledger := &cnpgKindMetadataTestStore{epoch: epochUID}
	authority := cnpgKindQualificationAuthority{peers: fence, store: ledger}
	worker := cnpgKindQualificationWorker{ready: func() bool { return true }, metadata: func(_ context.Context, selector cnpgKindQualificationSelector) (cnpgKindTLSMetadataProof, error) {
		query := selector.Metadata.OrderObservation
		if query == nil || query.Order != order || query.Namespace != ns || query.ProfileDigest != digest {
			t.Fatalf("incorrect observation query %+v", query)
		}
		proof := cnpgKindTLSMetadataProof{MeasuredAt: time.Now().UTC()}
		switch query.Operation {
		case cnpgKindObserveServerTLS:
			proof.ServerTLSSecretUID = observed.ServerTLSSecret.UID
			proof.OrderDigest = orderDigest
		case cnpgKindObserveMigration:
			proof.MigrationObservation = &observed
		default:
			t.Fatalf("unexpected observation operation %q", query.Operation)
		}
		return signCNPGKindOrderObservationForTest(t, selector, proof, private), nil
	}}
	client := func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		request.Nonce = uuid.NewString()
		reply, err := authority.exchange(ctx, peer, false, cnpgKindCaptureCaller, request)
		if err == nil && request.Action == "request" {
			worker.step(ctx, func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
				request.Nonce = uuid.NewString()
				return authority.exchange(ctx, peer, true, qualificationCaptureTargetURI, request)
			})
		}
		return reply, err
	}
	readers, err := newCNPGKindOrderObservations(client, public)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := readers.server(t.Context(), profile, order, candidate)
	if err != nil || uid != observed.ServerTLSSecret.UID {
		t.Fatalf("server observation %q, %v", uid, err)
	}
	other := candidate
	other.Accepted.SpecRevision++
	if uid, err := readers.server(t.Context(), profile, order, other); uid != "" || !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("accepted the controller proof for another admission snapshot")
	}
	serverNonce := ledger.fact.Nonce
	if !bytes.Contains(ledger.fact.Capture, []byte(`"serverTlsSecretUid"`)) || bytes.Contains(ledger.fact.Capture, []byte(`"revision"`)) ||
		bytes.Contains(ledger.fact.Capture, []byte(`"migrationObservation"`)) {
		t.Fatal("TLS result must carry only the server UID and the proof envelope")
	}
	migration, err := readers.migration(t.Context(), profile, order)
	if err != nil || migration != observed || ledger.fact.Nonce == serverNonce {
		t.Fatalf("migration observation %+v, %v", migration, err)
	}
	if bytes.Contains(ledger.fact.Capture, []byte(`"serverTlsSecretUid"`)) || bytes.Contains(ledger.fact.Capture, []byte(`"revision"`)) ||
		bytes.Contains(ledger.fact.Capture, []byte("tls.key")) || bytes.Contains(ledger.fact.Capture, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("unexpected material entered the migration proof")
	}

	var selector cnpgKindQualificationSelector
	if err := json.Unmarshal(ledger.fact.Request, &selector); err != nil {
		t.Fatal(err)
	}
	testRead := func(selector cnpgKindQualificationSelector, uri string) error {
		_, err := authority.exchange(t.Context(), peer, false, uri,
			cnpgKindQualificationStateRequest{Action: "read", Nonce: uuid.NewString(), Selector: &selector})
		return err
	}
	if err := testRead(selector, cnpgKindReaderURI); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("writer could read the issuer's observation", err)
	}
	selector.Metadata.Caller = cnpgKindReaderURI
	if err := testRead(selector, cnpgKindReaderURI); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("writer could select the order observation lane", err)
	}
}

func TestCNPGKindOrderObservationRejectsReplayAndMixedProofs(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile, order, observed := cnpgKindOrderObservationFixture(t)
	candidate := observedQualificationOrder(order)
	orderDigest := dbordereffect.CNPGQualificationOrderDigest(candidate)
	digest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	query := cnpgKindOrderObservationQuery{Version: 1, Operation: cnpgKindObserveServerTLS, Order: order,
		Namespace: profile.Namespace, ProfileDigest: digest, Challenge: uuid.NewString()}
	selector := cnpgKindQualificationSelector{Metadata: &cnpgKindTLSMetadataQuery{Caller: cnpgKindCaptureCaller, OrderObservation: &query},
		ExpiresAt: now.Add(cnpgKindQualificationLifetime)}
	proof := signCNPGKindOrderObservationForTest(t, selector,
		cnpgKindTLSMetadataProof{MeasuredAt: now, OrderDigest: orderDigest, ServerTLSSecretUID: observed.ServerTLSSecret.UID}, private)
	if !selector.acceptsMetadata(proof, public, now) {
		t.Fatal("valid observation was denied")
	}
	for _, tc := range []struct {
		name   string
		change func(*cnpgKindOrderObservationQuery)
	}{
		{"nonce", func(q *cnpgKindOrderObservationQuery) { q.Challenge = uuid.NewString() }},
		{"attempt", func(q *cnpgKindOrderObservationQuery) { q.Order.AttemptID = uuid.NewString() }},
		{"decision", func(q *cnpgKindOrderObservationQuery) { q.Order.DecisionID = uuid.NewString() }},
		{"order", func(q *cnpgKindOrderObservationQuery) { q.Order.Key.RequestID = "other" }},
		{"scope", func(q *cnpgKindOrderObservationQuery) {
			q.Namespace.Scope.Address.ProjectID = "other"
			q.Order.Key.Scope = q.Namespace.Scope
		}},
		{"namespace", func(q *cnpgKindOrderObservationQuery) { q.Namespace.NamespaceUID = uuid.NewString() }},
		{"profile", func(q *cnpgKindOrderObservationQuery) { q.ProfileDigest = "sha256:" + strings.Repeat("c", 64) }},
		{"operation", func(q *cnpgKindOrderObservationQuery) { q.Operation = cnpgKindObserveMigration }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := query
			tc.change(&changed)
			value := selector
			value.Metadata = &cnpgKindTLSMetadataQuery{Caller: cnpgKindCaptureCaller, OrderObservation: &changed}
			if value.acceptsMetadata(proof, public, now) {
				t.Fatal("changed request kept original proof")
			}
		})
	}
	missingDigest := proof
	missingDigest.OrderDigest = ""
	if selector.acceptsMetadata(signCNPGKindOrderObservationForTest(t, selector, missingDigest, private), public, now) {
		t.Fatal("a signed TLS identity alone authorized an order")
	}
	changed := candidate
	changed.Closed = true
	closed := dbordereffect.CNPGQualificationOrderDigest(changed)
	changed.Closed, changed.Frozen = false, true
	frozen := dbordereffect.CNPGQualificationOrderDigest(changed)
	if orderDigest == closed || orderDigest == frozen || closed == frozen {
		t.Fatal("the observation does not distinguish both independent order fences")
	}
	changed.Frozen = false
	changed.Accepted.AcceptedAt = changed.Accepted.AcceptedAt.In(time.FixedZone("fixture", 3*3600))
	if orderDigest != dbordereffect.CNPGQualificationOrderDigest(changed) {
		t.Fatal("equivalent PostgreSQL timestamps used different encodings")
	}
	mixedMetadata := *selector.Metadata
	mixedMetadata.Migration = &cnpgMigrationMetadataRequest{}
	mixedSelector := selector
	mixedSelector.Metadata = &mixedMetadata
	if _, _, nonce := mixedSelector.Metadata.scope(); nonce != "" ||
		mixedSelector.acceptsMetadata(signCNPGKindOrderObservationForTest(t, mixedSelector, proof, private), public, now) {
		t.Fatal("mixed legacy and order selectors were accepted")
	}
	mixedProof := proof
	mixedProof.MigrationObservation = &observed
	if selector.acceptsMetadata(signCNPGKindOrderObservationForTest(t, selector, mixedProof, private), public, now) ||
		selector.acceptsMetadata(proof, public, selector.ExpiresAt) {
		t.Fatal("mixed or expired proof was accepted")
	}
	for _, measuredAt := range []time.Time{now.Add(-2 * time.Second), now.Add(2 * time.Second)} {
		changed := proof
		changed.MeasuredAt = measuredAt
		if selector.acceptsMetadata(signCNPGKindOrderObservationForTest(t, selector, changed, private), public, now) {
			t.Fatal("accepted a measurement outside the original capture window", measuredAt)
		}
	}
	_, alternate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  ed25519.PrivateKey
		uid  string
		mix  bool
	}{
		{"unexpected key", alternate, observed.ServerTLSSecret.UID, false},
		{"account root UID", private, profile.AccountCA.CASecret.UID, false},
		{"unexpected envelope", private, observed.ServerTLSSecret.UID, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readers, err := newCNPGKindOrderObservations(func(_ context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
				if request.Action != "read" {
					return cnpgKindQualificationStateResponse{}, nil
				}
				proof := signCNPGKindOrderObservationForTest(t, *request.Selector,
					cnpgKindTLSMetadataProof{MeasuredAt: time.Now().UTC(), OrderDigest: orderDigest, ServerTLSSecretUID: tc.uid}, tc.key)
				reply := cnpgKindQualificationStateResponse{Metadata: &proof}
				if tc.mix {
					reply.Material = &cnpgKindMaterialEvidence{}
				}
				return reply, nil
			}, public)
			if err != nil {
				t.Fatal(err)
			}
			if uid, err := readers.server(t.Context(), profile, order, candidate); uid != "" || !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("client accepted unexpected proof %q, %v", uid, err)
			}
		})
	}
}

func observedQualificationOrder(order dborderowner.EffectOrder) dborderowner.QualificationOrder {
	return dborderowner.QualificationOrder{Accepted: dborderowner.AcceptedOrder{
		Admission:  dborderowner.Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID, SpecRevision: 1},
		AcceptedAt: time.Unix(1700000000, 0).UTC(),
	}}
}

func signCNPGKindOrderObservationForTest(t *testing.T, selector cnpgKindQualificationSelector, proof cnpgKindTLSMetadataProof,
	key ed25519.PrivateKey,
) cnpgKindTLSMetadataProof {
	t.Helper()
	message, err := cnpgKindTLSMetadataMessage(selector, proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = ed25519.Sign(key, message)
	return proof
}

func cnpgKindOrderObservationFixture(t *testing.T) (dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder, dbordereffect.CNPGMigrationNativeObservation) {
	t.Helper()
	addr := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	ns := dbordereffect.NamespaceTarget{Scope: dborderowner.Scope{InstallationID: "iori-mvp", Address: addr}, ClusterID: "iori-kind",
		Namespace: databaseInfrastructureNamespace, NamespaceUID: uuid.NewString()}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: ns.Scope, RequestID: "primary"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	item := func(name string) dbordereffect.CNPGMaterialItem {
		return dbordereffect.CNPGMaterialItem{Name: name, UID: uuid.NewString()}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	profile := dbordereffect.CNPGOrderPlanProfile{Namespace: ns,
		Writer:                 dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: uuid.NewString()},
		OperatorImage:          "registry.example/cnpg:1.31.0@" + digest,
		PostgresImage:          "registry.example/postgres:18.6@" + digest,
		AdmissionProfileDigest: digest, StorageClass: "standard", StorageGiB: 2, CPURequestMilli: 100, CPULimitMilli: 200,
		MemoryRequestMiB: 128, MemoryLimitMiB: 256, RestrictRuntimeHBA: true, MigrationBootstrap: true,
		AccountCA: dbordereffect.CNPGAccountCAEnrollment{AccountID: addr.AccountID, CASecret: item("iori-cnpg-server-ca"), RootDERSHA256: digest,
			CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: uuid.NewString()},
			TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: uuid.NewString()}},
	}
	targets, err := dbordereffect.CNPGMigrationOrderTargets(profile, order)
	if err != nil {
		t.Fatal(err)
	}
	client := func(target dbordereffect.CNPGMigrationClientTarget, digit string) dbordereffect.CNPGMigrationClientObservation {
		return dbordereffect.CNPGMigrationClientObservation{Target: target, Certificate: item(target.Name), Request: item(target.Name + "-1"),
			Secret: item(target.Name), SecretWriter: profile.AccountCA.TLSSecretWriter, IssuerUID: uuid.NewString(), RootDERSHA256: digest,
			LeafDERSHA256: "sha256:" + strings.Repeat(digit, 64), NotAfter: time.Now().UTC().Add(time.Hour)}
	}
	return profile, order, dbordereffect.CNPGMigrationNativeObservation{
		BootstrapConfigMap: item(dbordereffect.CNPGMigrationBootstrapConfigMap), BootstrapIsImmutable: true,
		BootstrapSQLSHA256: dbordereffect.CNPGMigrationBootstrapSHA256(), ServerTLSSecret: item(targets.ServerTrust.TLSSecret.Name),
		Replication: client(targets.Replication, "b"), Broker: client(targets.Broker, "c"),
	}
}
