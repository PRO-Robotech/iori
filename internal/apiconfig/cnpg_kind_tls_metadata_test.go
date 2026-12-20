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
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindTLSMetadataBindsThePublicRevisionToTheExactRequest(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	epochUID, qualifierUID := uuid.NewString(), uuid.NewString()
	ns := dbordereffect.NamespaceTarget{ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString(),
		Scope: dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		}}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: ns.Scope, RequestID: "primary"},
		AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	peer := cnpgGuardStatePeer{captureKey: public, epoch: cnpgKindWriterFenceEpoch{Namespace: cnpgAuditNamespaceFile{
		InstallationID: ns.Scope.InstallationID, ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID,
	}}}
	fence := &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{AuditEpochUID: epochUID, QualifierUID: qualifierUID}}
	ledger := &cnpgKindMetadataTestStore{epoch: epochUID}
	authority := cnpgKindQualificationAuthority{peers: fence, store: ledger}
	server := dborderbridge.CNPGServerCertificateQuery{Order: order, Namespace: ns,
		Secret: dbordereffect.CNPGMaterialItem{Name: "iori-order-server-tls", UID: uuid.NewString()}, CertificateUID: uuid.NewString(), Revision: 1}
	serverRevision := dbordereffect.CNPGMaterialRevision{Item: server.Secret, ResourceVersion: "105"}
	migration := dborderbridge.CNPGMigrationSecretQuery{Order: order, Namespace: ns,
		Target:         dbordereffect.CNPGMigrationClientTarget{Name: "iori-order-broker-tls", IssuerName: dbordereffect.CNPGMigrationBrokerIssuer},
		CertificateUID: uuid.NewString(), Revision: 1}
	migrationRevision := dbordereffect.CNPGMaterialRevision{Item: dbordereffect.CNPGMaterialItem{Name: migration.Target.Name, UID: uuid.NewString()}, ResourceVersion: "106"}
	call := func(witness bool, uri string) cnpgKindQualificationCall {
		return func(ctx context.Context, q cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
			q.Nonce = uuid.NewString()
			return authority.exchange(ctx, peer, witness, uri, q)
		}
	}
	worker := cnpgKindQualificationWorker{ready: func() bool { return true }, metadata: func(_ context.Context, selector cnpgKindQualificationSelector) (cnpgKindTLSMetadataProof, error) {
		result := cnpgKindTLSMetadataProof{MeasuredAt: time.Now().UTC()}
		query := selector.Metadata
		switch {
		case query.Server != nil && query.Server.Query == server:
			result.Revision = serverRevision
		case query.Migration != nil && query.Migration.Query == migration:
			result.Revision = migrationRevision
		default:
			t.Fatal("changed order or TLS metadata query reached the collector")
		}
		body, err := cnpgKindTLSMetadataMessage(selector, result)
		if err != nil {
			t.Fatal(err)
		}
		result.Signature = ed25519.Sign(private, body)
		return result, nil
	}}
	for _, uri := range []string{cnpgKindReaderURI, cnpgKindCaptureCaller} {
		transport := call(false, uri)
		reader, err := newCNPGKindTLSMetadataReaders(func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
			reply, err := transport(ctx, request)
			if err == nil && request.Action == "request" {
				worker.step(ctx, call(true, cnpgKindCaptureCaller))
			}
			return reply, err
		}, uri, public)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.server(t.Context(), server)
		if err != nil || got != serverRevision {
			t.Fatalf("server public revision for %s: %+v, %v", uri, got, err)
		}
		got, err = reader.migration(t.Context(), migration)
		if err != nil || got != migrationRevision {
			t.Fatalf("migration public revision for %s: %+v, %v", uri, got, err)
		}
	}

	var selector cnpgKindQualificationSelector
	if err := json.Unmarshal(ledger.fact.Request, &selector); err != nil {
		t.Fatal(err)
	}
	var proof cnpgKindTLSMetadataProof
	if err := json.Unmarshal(ledger.fact.Capture, &proof); err != nil {
		t.Fatal(err)
	}
	alternate := selector
	copyQuery := *selector.Metadata
	copyQuery.Caller = cnpgKindReaderURI
	alternate.Metadata = &copyQuery
	request := cnpgKindQualificationStateRequest{Action: "read", Selector: &selector}
	if _, err := call(false, cnpgKindReaderURI)(t.Context(), request); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("controller could replay the proxy's request", err)
	}
	request.Selector = &alternate
	if _, err := call(false, cnpgKindReaderURI)(t.Context(), request); !errors.Is(err, store.ErrCNPGKindQualificationConflict) {
		t.Fatal("request changed to another enrolled caller", err)
	}
	changed := proof
	changed.Revision.Item.UID = uuid.NewString()
	if selector.acceptsMetadata(changed, public, time.Now()) || alternate.acceptsMetadata(proof, public, time.Now()) {
		t.Fatal("changed UID or caller retained the original signature")
	}
	if _, err := call(false, cnpgKindCaptureCaller)(t.Context(), cnpgKindQualificationStateRequest{
		Action: "publish", Selector: &selector, Claim: ledger.fact.Claim, Metadata: &proof,
	}); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("requesting proxy could publish native metadata", err)
	}
	if bytes.Contains(ledger.fact.Capture, []byte("password")) || bytes.Contains(ledger.fact.Capture, []byte("tls.key")) {
		t.Fatal("non-public material entered the journal")
	}
}

type cnpgKindMetadataTestStore struct {
	epoch string
	fact  store.CNPGKindQualificationCaptureRecord
}

func (s *cnpgKindMetadataTestStore) ReadCNPGKindQualificationCapture(_ context.Context, epoch, nonce string) ([]store.CNPGKindQualificationCaptureRecord, error) {
	if epoch == s.epoch && s.fact.Nonce != "" && (nonce == s.fact.Nonce || nonce == "" && s.fact.Claim == "") {
		return []store.CNPGKindQualificationCaptureRecord{s.fact}, nil
	}
	return nil, nil
}

func (s *cnpgKindMetadataTestStore) AdvanceCNPGKindQualificationCapture(_ context.Context, epoch string, fact store.CNPGKindQualificationCaptureRecord) error {
	if epoch != s.epoch {
		return dborderowner.ErrDenied
	}
	if fact.Claim != "" && (fact.Nonce != s.fact.Nonce || !bytes.Equal(fact.Request, s.fact.Request) ||
		(s.fact.Claim != "" && fact.Claim != s.fact.Claim)) {
		return store.ErrCNPGKindQualificationConflict
	}
	s.fact = fact
	return nil
}
