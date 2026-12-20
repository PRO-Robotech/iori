// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	currentTestPrefix  = "infra/db/data/installed"
	currentTestCreated = "2026-01-01T01:00:00.123456789Z"
)

var currentTestValues = OpenBaoBindingValues{CA: "approved fixture public CA", DSN: "approved fixture credentials"}

type currentReaderFixture struct {
	cfg            OpenBaoCurrentConfig
	query          OpenBaoBindingReadQuery
	plan           dborderowner.EffectPlan
	observedAccess []OpenBaoCurrentAccess
	serverReads    atomic.Int32
	sourceReads    int
	hashCalls      int
	materialCalls  int
}

func newCurrentReaderFixture(t *testing.T, handler http.HandlerFunc) *currentReaderFixture {
	t.Helper()
	return currentReaderFixtureForMode(t, handler, false)
}

func currentReaderFixtureForMode(t *testing.T, handler http.HandlerFunc, scoped bool) *currentReaderFixture {
	t.Helper()
	f := new(currentReaderFixture)
	id := "db-" + strings.Repeat("a", 64)
	scope := dborderowner.Scope{InstallationID: "installed", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	namespace := "installed/namespace"
	if scoped {
		namespace = openBaoEnvironmentNamespace(scope)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		position := int(f.serverReads.Add(1))
		if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.Header.Get("X-Vault-Namespace") != namespace ||
			r.Header.Get("X-Vault-No-Request-Forwarding") != "true" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("unexpected native request")
		}
		var nativeURI string
		switch position {
		case 1, 3:
			nativeURI = "/v1/infra/db/metadata/installed/" + id
		case 2:
			nativeURI = "/v1/" + currentTestPrefix + "/" + id + "?version=1"
		}
		if r.RequestURI != nativeURI || r.Header.Get("X-Vault-Token") != fmt.Sprintf("hvs.fixture-read-%d", position) {
			t.Error("wrong native read path, version or capability")
		}
		if handler != nil {
			handler(w, r)
			return
		}
		currentTestServe(w, position, currentTestCreated, false)
	}))
	t.Cleanup(server.Close)
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"}, AttemptID: brokerTestUID(40), DecisionID: brokerTestUID(41)}
	vault := vaultkv.Endpoint{Origin: server.URL, KVMount: "infra/db", Namespace: namespace, AuthMode: vaultkv.AuthProtectedOAuth}
	source := OpenBaoAuditSource{Vault: vault, DeviceID: "active-audit", DeviceEpoch: brokerTestUID(42), NamespaceID: "namespace", MountAccessor: "kv_owner"}
	binding := dborderowner.Binding{SourceID: id, LogicalVersion: "initial",
		Reference: workloaddelivery.Reference{Path: currentTestPrefix + "/" + id, Version: "1"}}
	target := OpenBaoBindingTarget{Vault: vault, Binding: binding}
	f.query = OpenBaoBindingReadQuery{Source: source, Target: target, Order: order, FingerprintKeyID: "fingerprint-v1"}
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	identity := OpenBaoBrokerIdentity{Principal: "publisher", UID: brokerTestUID(43)}
	valuesRole := OpenBaoCurrentRole{Principal: "values-reader", UID: brokerTestUID(44)}
	metadataRole := OpenBaoCurrentRole{Principal: "metadata-reader", UID: brokerTestUID(45)}
	hasher := OpenBaoCurrentRole{Principal: "audit-hasher", UID: brokerTestUID(46)}
	expectedBinding := func(key dborderowner.Key) (dborderowner.Binding, error) {
		if key != order.Key {
			return dborderowner.Binding{}, dborderowner.ErrDenied
		}
		return binding, nil
	}
	issue := func(_ context.Context, access OpenBaoCurrentAccess) (OpenBaoCurrentCredential, error) {
		f.observedAccess = append(f.observedAccess, access)
		return OpenBaoCurrentCredential{Access: access, Token: fmt.Sprintf("hvs.fixture-read-%d", len(f.observedAccess)),
			ExpiresAt: time.Now().Add(time.Second)}, nil
	}
	f.cfg = OpenBaoCurrentConfig{
		Scope: scope, Audit: source, VaultPathPrefix: currentTestPrefix, RootCAs: roots, Timeout: 2 * time.Second, Broker: identity,
		EnvironmentScoped: scoped,
		FingerprintKeyID:  f.query.FingerprintKeyID, FingerprintKey: sha256.Sum256([]byte("fixture key")),
		ValuesRole: valuesRole, MetadataRole: metadataRole, AuditHashRole: hasher, ExpectedBinding: expectedBinding,
		ResolvePlan: func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error) { return f.plan, nil },
		AttestSource: func(_ context.Context, input OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
			f.sourceReads++
			if input != source {
				return OpenBaoCurrentSource{}, dborderowner.ErrDenied
			}
			now := time.Now()
			return OpenBaoCurrentSource{Audit: source, ServerSPKI: sha256.Sum256(cert.RawSubjectPublicKeyInfo),
				MeasuredAt: now, ExpiresAt: now.Add(time.Second)}, nil
		},
		IssueValues: issue, IssueMetadata: issue,
		HashAudit: func(_ context.Context, input OpenBaoCurrentHashQuery) (OpenBaoCurrentHashes, error) {
			f.hashCalls++
			if input.Read != f.query || input.Role != hasher || !jwsv1.ValidJTI(input.ObservationID) ||
				input.NativeRead.RequestID == "" || input.NativeRead.ReaderUID != valuesRole.UID ||
				input.NativeRead.DeviceEpoch != f.query.Source.DeviceEpoch || f.materialCalls != 1 || f.serverReads.Load() != 2 {
				t.Error("audit capability received an unapproved input")
				return OpenBaoCurrentHashes{}, dborderowner.ErrDenied
			}
			now := time.Now()
			return OpenBaoCurrentHashes{Query: input, CAHash: testAuditHash("a"), DSNHash: testAuditHash("b"),
				CreatedTimeHash: testAuditHash("c"), MeasuredAt: now, ExpiresAt: now.Add(time.Second)}, nil
		},
	}
	describer := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: scope, Vault: vault, VaultPathPrefix: currentTestPrefix,
		Identity: identity, FingerprintKeyID: f.cfg.FingerprintKeyID, ExpectedBinding: expectedBinding}}
	descriptor, err := describer.Describe(order)
	if err != nil {
		t.Fatal(err)
	}
	f.plan = dborderowner.EffectPlan{Order: order, Operations: []dborderowner.EffectDescriptor{descriptor}}
	for _, operation := range []dborderowner.EffectOperation{
		dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole,
	} {
		item := descriptor
		item.Operation = operation
		f.plan.Operations = append(f.plan.Operations, item)
	}
	return f
}

func TestOpenBaoCurrentBindingAttestsScopedIncarnationBeforeAndAfterVersionOne(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*databaseidentity.OpenBaoEnrollment, int)
		gets  int32
	}{
		{name: "pin survives exact read", gets: 3},
		{name: "missing initial pin", alter: func(pin *databaseidentity.OpenBaoEnrollment, _ int) { *pin = databaseidentity.OpenBaoEnrollment{} }},
		{name: "foreign initial mount", alter: func(pin *databaseidentity.OpenBaoEnrollment, _ int) { pin.MountAccessor = "kv_changed" }},
		{name: "generation changes during exact read", gets: 3, alter: func(pin *databaseidentity.OpenBaoEnrollment, position int) {
			if position == 2 {
				pin.Generation = brokerTestUID(85)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := currentReaderFixtureForMode(t, nil, true)
			pin := openBaoScopedEnrollment(f.cfg.Audit, brokerTestUID(84))
			attest := f.cfg.AttestSource
			f.cfg.AttestSource = func(ctx context.Context, source OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
				proof, err := attest(ctx, source)
				proof.Enrollment = pin
				if tc.alter != nil {
					tc.alter(&proof.Enrollment, f.sourceReads)
				}
				return proof, err
			}
			read, err := newOpenBaoCurrentBindingReader(f.cfg, f.readMaterial)
			if err != nil {
				t.Fatal(err)
			}
			got, err := read(t.Context(), f.query)
			if f.serverReads.Load() != tc.gets {
				t.Fatalf("unexpected number of exact native reads: %d", f.serverReads.Load())
			}
			if tc.alter == nil {
				if err != nil || got.Enrollment != pin || got.Version != "1" || got.CurrentVersion != "1" || !time.Now().Before(got.ValidUntil) {
					t.Fatalf("current read lost the live pin or exact version: %v", err)
				}
			} else if got != (OpenBaoBindingRead{}) || !errors.Is(err, ErrUnresolvedOpenBaoBinding) {
				t.Fatalf("current read returned an unconfirmed pin: %v", err)
			}
		})
	}
}

func (f *currentReaderFixture) readMaterial(_ context.Context, order dborderowner.EffectOrder, plan string) (
	OpenBaoBindingValues, CNPGMaterialSourceProof, error,
) {
	f.materialCalls++
	expected, err := dborderowner.CanonicalEffectPlanDigest(f.plan)
	if err != nil || plan != expected || order != f.query.Order {
		return OpenBaoBindingValues{}, CNPGMaterialSourceProof{}, dborderowner.ErrDenied
	}
	now := time.Now()
	return currentTestValues, CNPGMaterialSourceProof{Order: order, ProviderPlanDigest: plan, Namespace: NamespaceTarget{Scope: order.Key.Scope},
		ObservedAt: now, ValidUntil: now.Add(maxOpenBaoBindingTTL)}, nil
}

func currentTestServe(w http.ResponseWriter, position int, created string, superseded bool) {
	w.Header().Set("Content-Type", "application/json")
	var data any
	if position == 2 {
		data = map[string]any{"data": currentTestValues, "metadata": map[string]any{
			"version": 1, "created_time": created, "deletion_time": "", "destroyed": false, "custom_metadata": nil,
		}}
	} else {
		current := 1
		if superseded {
			current = 2
		}
		data = map[string]any{"cas_required": true, "created_time": created, "updated_time": created, "current_version": current,
			"custom_metadata": nil, "delete_version_after": "0s", "max_versions": 0, "oldest_version": 0,
			"versions": map[string]any{"1": map[string]any{"created_time": created, "deletion_time": "", "destroyed": false}}}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "request_id": brokerTestUID(50 + position), "lease_id": "",
		"lease_duration": 0, "renewable": false, "mount_type": "kv"})
}

func TestOpenBaoCurrentBindingReadsExactVersionWithSeparateCapabilities(t *testing.T) {
	f := newCurrentReaderFixture(t, nil)
	read, err := newOpenBaoCurrentBindingReader(f.cfg, f.readMaterial)
	if err != nil {
		t.Fatal(err)
	}
	got, err := read(context.Background(), f.query)
	if err != nil || got.Query != f.query || got.Version != "1" || got.CurrentVersion != "1" || !got.CredentialsVerified ||
		got.CreatedTimeHash != testAuditHash("c") || !got.CreatedAt.Equal(auditTime(currentTestCreated)) ||
		f.sourceReads != 2 || f.serverReads.Load() != 3 || f.hashCalls != 1 {
		t.Fatalf("invalid current read: %+v, %v", got, err)
	}
	observations := f.observedAccess
	if len(observations) != 3 || observations[0].Probe != OpenBaoMetadataBefore || observations[1].Probe != OpenBaoVersionOne ||
		observations[2].Probe != OpenBaoMetadataAfter || observations[0].Role != f.cfg.MetadataRole ||
		observations[1].Role != f.cfg.ValuesRole || observations[2].Role != f.cfg.MetadataRole ||
		observations[0].ObservationID != observations[1].ObservationID || observations[2].ObservationID != observations[1].ObservationID {
		t.Fatal("expected one correlated exact capability per probe")
	}
	broker := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: f.cfg.Scope, Vault: f.cfg.Audit.Vault,
		VaultPathPrefix: f.cfg.VaultPathPrefix, Identity: f.cfg.Broker, FingerprintKeyID: f.cfg.FingerprintKeyID,
		FingerprintKey: f.cfg.FingerprintKey, ExpectedBinding: f.cfg.ExpectedBinding}}
	digest, err := broker.BindingPayloadDigest(f.query.Order, currentTestValues)
	if err != nil || got.PayloadDigest != digest {
		t.Fatal("read fingerprint does not match the exact broker body")
	}
	redacted, err := json.Marshal(got)
	if err != nil || strings.Contains(string(redacted), currentTestValues.CA) || strings.Contains(string(redacted), currentTestValues.DSN) ||
		strings.Contains(string(redacted), "hvs.fixture") {
		t.Fatal("credential material escaped typed readback")
	}
}

func TestOpenBaoCurrentBindingFailsClosedOnAuthorityAndGenerationChanges(t *testing.T) {
	for _, tc := range []struct {
		name      string
		gets      int32
		hashCalls int
	}{
		{"bad query", 0, 0}, {"TLS key mismatch", 0, 0}, {"metadata denied", 1, 0}, {"superseded value", 1, 0},
		{"expired credential", 1, 0}, {"different credential capability", 1, 0}, {"missing value version", 2, 0},
		{"different values generation", 2, 0}, {"reused token", 2, 1},
		{"different CNPG material", 2, 0}, {"wrong hash scope", 2, 1}, {"stale hashes", 2, 1},
		{"generation replaced during read", 3, 1}, {"mount rotated", 3, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pos atomic.Int32
			f := newCurrentReaderFixture(t, func(w http.ResponseWriter, r *http.Request) {
				position := int(pos.Add(1))
				created := currentTestCreated
				switch {
				case tc.name == "metadata denied" && position == 1:
					http.Error(w, "private fixture credential", http.StatusForbidden)
					return
				case tc.name == "missing value version" && position == 2:
					http.NotFound(w, r)
					return
				case tc.name == "generation replaced during read" && position == 3, tc.name == "different values generation" && position == 2:
					created = "2026-01-01T01:00:01.123456789Z"
				}
				currentTestServe(w, position, created, tc.name == "superseded value")
			})
			readMaterial := f.readMaterial
			switch tc.name {
			case "bad query":
				f.query.FingerprintKeyID = "different-key"
			case "TLS key mismatch", "mount rotated":
				old := f.cfg.AttestSource
				f.cfg.AttestSource = func(ctx context.Context, source OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
					got, err := old(ctx, source)
					if tc.name == "TLS key mismatch" {
						got.ServerSPKI[0] ^= 0xff
					}
					if tc.name == "mount rotated" && f.sourceReads == 2 {
						got.Audit.MountAccessor = "different_mount"
					}
					return got, err
				}
			case "different credential capability", "expired credential":
				old := f.cfg.IssueValues
				f.cfg.IssueValues = func(ctx context.Context, access OpenBaoCurrentAccess) (OpenBaoCurrentCredential, error) {
					issued, err := old(ctx, access)
					if tc.name == "different credential capability" {
						issued.Access.Version = "2"
					} else {
						issued.ExpiresAt = time.Now().Add(-time.Second)
					}
					return issued, err
				}
			case "reused token":
				old := f.cfg.IssueMetadata
				f.cfg.IssueMetadata = func(ctx context.Context, access OpenBaoCurrentAccess) (OpenBaoCurrentCredential, error) {
					issued, err := old(ctx, access)
					issued.Token = "hvs.fixture-read-1"
					return issued, err
				}
			case "different CNPG material":
				readMaterial = func(ctx context.Context, order dborderowner.EffectOrder, plan string) (OpenBaoBindingValues, CNPGMaterialSourceProof, error) {
					values, proof, err := f.readMaterial(ctx, order, plan)
					values.DSN += "-different"
					return values, proof, err
				}
			case "wrong hash scope", "stale hashes":
				old := f.cfg.HashAudit
				f.cfg.HashAudit = func(ctx context.Context, input OpenBaoCurrentHashQuery) (OpenBaoCurrentHashes, error) {
					got, err := old(ctx, input)
					if tc.name == "wrong hash scope" {
						got.Query.Read.Source.DeviceEpoch = brokerTestUID(99)
					} else {
						got.MeasuredAt = time.Now().Add(-time.Second)
					}
					return got, err
				}
			}
			read, err := newOpenBaoCurrentBindingReader(f.cfg, readMaterial)
			if err != nil {
				t.Fatal(err)
			}
			got, err := read(context.Background(), f.query)
			if !errors.Is(err, ErrUnresolvedOpenBaoBinding) || strings.Contains(err.Error(), "fixture credential") ||
				got != (OpenBaoBindingRead{}) || f.serverReads.Load() != tc.gets || f.hashCalls != tc.hashCalls {
				t.Fatalf("invalid facts produced a read: %+v, %v, requests=%d hashes=%d", got, err, f.serverReads.Load(), f.hashCalls)
			}
		})
	}
}

func TestOpenBaoCurrentBindingNeverFollowsRedirect(t *testing.T) {
	var redirected atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer foreign.Close()
	f := newCurrentReaderFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL, http.StatusTemporaryRedirect)
	})
	f.cfg.RootCAs.AddCert(foreign.Certificate())
	read, err := newOpenBaoCurrentBindingReader(f.cfg, f.readMaterial)
	if err != nil {
		t.Fatal(err)
	}
	got, err := read(context.Background(), f.query)
	if !errors.Is(err, ErrUnresolvedOpenBaoBinding) || got != (OpenBaoBindingRead{}) ||
		f.serverReads.Load() != 1 || redirected.Load() != 0 || f.materialCalls != 0 {
		t.Fatalf("unsafe redirect outcome: %+v, %v", got, err)
	}
}
