// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGPublishedBindingDigestSurvivesTLSLeafRotation(t *testing.T) {
	f := setupMaterialForTrust(t, true)
	q, ok := materialQuery(f.cfg.Namespace, f.order, materialTestPlan, f.accepted)
	if !ok {
		t.Fatal("fixture did not match the admitted order")
	}
	f.current.MeasuredAt = time.Now()
	source, err := f.current.SourceProof(f.order, materialTestPlan, f.accepted.Target, q)
	if err != nil {
		t.Fatal(err)
	}
	created := f.current.MeasuredAt.Add(-time.Minute)
	sealed, err := publishedBindingMaterialDigest(source, created)
	if err != nil || sealed == "" {
		t.Fatal("original material revisions were not sealed", err)
	}
	rotated := source
	rotated.TLSSecret.ResourceVersion = "2047"
	rotated.Cluster.ResourceVersion = "2048"
	rotated.ObservedAt = f.current.MeasuredAt.Add(time.Millisecond)
	if got, err := publishedBindingMaterialDigest(rotated, created); err != nil || got != sealed {
		t.Fatal("a certificate or status-only rotation changed the published material", err)
	}
	caChanged, passwordChanged := source, source
	caChanged.CASecret.ResourceVersion, passwordChanged.PasswordSecret.ResourceVersion = "2049", "2050"
	for _, changed := range []CNPGMaterialSourceProof{caChanged, passwordChanged} {
		if got, err := publishedBindingMaterialDigest(changed, created); err != nil || got == sealed {
			t.Fatal("a material revision change reproduced the original digest", err)
		}
	}
	if got, err := publishedBindingMaterialDigest(source, created.Add(time.Nanosecond)); err != nil || got == sealed {
		t.Fatal("a recreated KV version reproduced the original digest", err)
	}
}

func TestCNPGPublishedBindingFreshLocalSQLUsesTheRotatedLeaf(t *testing.T) {
	f := setupMaterialForTrust(t, true)
	q, ok := materialQuery(f.cfg.Namespace, f.order, materialTestPlan, f.accepted)
	if !ok {
		t.Fatal("fixture did not match the admitted order")
	}
	f.current.MeasuredAt = time.Now()
	source, err := f.current.SourceProof(f.order, materialTestPlan, f.accepted.Target, q)
	if err != nil {
		t.Fatal(err)
	}
	source.ValidUntil = time.Now().Add(time.Second)
	f.material.MeasuredAt = time.Now()
	changed := f.material
	changed.Query.PasswordSecret.ResourceVersion = "1024"
	if _, _, err := verifyCNPGPublishedBindingMaterial(t.Context(), source, changed, f.cfg.VerifyPostgres); !errors.Is(err, ErrUnresolvedCNPGMaterial) || f.tlsCalls != 0 {
		t.Fatal("SQL accepted a password from an unobserved revision", err)
	}
	oldLeaf := f.probeResult.ServerLeafDERSHA256
	_, chain, leaf := f.leafForDNS(materialTestHost)
	source.TLSSecret.ResourceVersion = "1025"
	f.material.Query.TLSSecret = source.TLSSecret
	f.material.PublicTLSCertificate = chain
	probe := func(_ context.Context, got CNPGMaterialProbe) (CNPGMaterialSQLIdentity, error) {
		identity := f.probeResult
		identity.ServerLeafDERSHA256, identity.ServerTLSValidUntil = cnpgCertificateDigest(leaf), leaf.NotAfter
		if got.ServerLeafDERSHA256 != identity.ServerLeafDERSHA256 || got.ServerLeafDERSHA256 == oldLeaf || got.TLS.ServerName != materialTestHost {
			t.Fatal("SQL reached a different primary TLS identity")
		}
		return identity, nil
	}
	identity, until, err := verifyCNPGPublishedBindingMaterial(t.Context(), source, f.material, probe)
	if err != nil || identity.ServerLeafDERSHA256 != cnpgCertificateDigest(leaf) || until != source.ValidUntil {
		t.Fatal("current certificate did not authorize the existing publication", err)
	}
}

func TestOpenBaoCurrentBindingUsesOnlyTheFreshPublishedWitness(t *testing.T) {
	for _, name := range []string{"initial publication", "exact", "different native version", "different password", "rotated leaf",
		"different audit reader UID", "different audit creation time", "stale", "expired", "error"} {
		t.Run(name, func(t *testing.T) {
			var responseNumber atomic.Int32
			f := currentReaderFixtureForMode(t, func(w http.ResponseWriter, _ *http.Request) {
				position := int(responseNumber.Add(1))
				created := currentTestCreated
				if name == "different native version" {
					created = "2026-01-01T01:00:00.123456788Z"
				}
				currentTestServe(w, position, created, false)
			}, true)
			pin := openBaoScopedEnrollment(f.cfg.Audit, brokerTestUID(84))
			attest := f.cfg.AttestSource
			f.cfg.AttestSource = func(ctx context.Context, source OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
				proof, err := attest(ctx, source)
				proof.Enrollment = pin
				return proof, err
			}
			audit := f.cfg.HashAudit
			f.cfg.HashAudit = func(ctx context.Context, q OpenBaoCurrentHashQuery) (OpenBaoCurrentHashes, error) {
				proof, err := audit(ctx, q)
				proof.CreatedAt, proof.CreatedTimeHash = auditTime(currentTestCreated), ""
				switch name {
				case "different audit reader UID":
					proof.Query.NativeRead.ReaderUID = brokerTestUID(85)
				case "different audit creation time":
					proof.CreatedAt = proof.CreatedAt.Add(time.Nanosecond)
				}
				return proof, err
			}
			planDigest, err := dborderowner.CanonicalEffectPlanDigest(f.plan)
			if err != nil {
				t.Fatal(err)
			}
			material := setupMaterialForTrust(t, true)
			namespace := material.cfg.Namespace
			order := f.query.Order
			namespace.Scope = order.Key.Scope
			material.current.Namespace = namespace
			material.current.Reader.Username = CNPGQualificationActorUsername
			accepted := material.accepted
			accepted.Accepted.Key, accepted.Accepted.AttemptID, accepted.Accepted.DecisionID = order.Key, order.AttemptID, order.DecisionID
			accepted.Pin.Key, accepted.Pin.AttemptID = order.Key, order.AttemptID
			accepted.ProviderPlanDigest = planDigest
			query, ok := materialQuery(namespace, order, planDigest, accepted)
			if !ok {
				t.Fatal("fixture could not derive material for the binding")
			}
			material.current.MeasuredAt = time.Now()
			original, err := material.current.SourceProof(order, planDigest, accepted.Target, query)
			if err != nil {
				t.Fatal(err)
			}
			f.cfg.ExpectedPublishedMaterialDigest, err = publishedBindingMaterialDigest(original, auditTime(currentTestCreated))
			if err != nil {
				t.Fatal(err)
			}
			f.cfg.Material = &CNPGMaterialAuthority{cfg: CNPGMaterialConfig{Namespace: namespace,
				ReadOrder: func(_ context.Context, asked dborderowner.EffectOrder) (CNPGMaterialOrder, error) {
					if asked != order {
						t.Fatal("requested a foreign material order")
					}
					return accepted, nil
				}, VerifyNamespace: func(_ context.Context, observed NamespaceTarget) error {
					if namespace != observed {
						t.Fatal("did not recheck the exact namespace")
					}
					return nil
				}}}
			f.cfg.ConfirmPublished = func(_ context.Context, q CNPGPublishedBindingRequest) (CNPGPublishedBindingProof, error) {
				f.materialCalls++
				if !q.Valid() || q.Order != order || q.ProviderPlanDigest != planDigest || q.Material != query {
					return CNPGPublishedBindingProof{}, dborderowner.ErrDenied
				}
				if name == "error" {
					return CNPGPublishedBindingProof{}, dborderowner.ErrUnavailable
				}
				source := original
				source.ObservedAt = time.Now()
				source.ValidUntil = source.ObservedAt.Add(time.Second)
				result := CNPGPublishedBindingProof{Request: q, Source: source, SQL: material.probeResult}
				switch name {
				case "different password":
					result.Source.PasswordSecret.ResourceVersion = "2048"
				case "rotated leaf":
					result.Source.TLSSecret.ResourceVersion = "2049"
					result.SQL.ServerLeafDERSHA256 = materialTestPlan
				case "stale":
					result.Source.ObservedAt = result.Source.ObservedAt.Add(-500 * time.Millisecond)
				case "expired":
					result.Source.ValidUntil = result.Source.ObservedAt.Add(-time.Nanosecond)
				}
				wire, err := json.Marshal(result)
				if err != nil || strings.Contains(string(wire), materialTestPassword) || strings.Contains(string(wire), "postgresql://") {
					return CNPGPublishedBindingProof{}, dborderowner.ErrDenied
				}
				return result, nil
			}
			expected := f.cfg.ExpectedPublishedMaterialDigest
			if name == "initial publication" {
				f.cfg.BindPublishedMaterial, f.cfg.ConfirmPublished, f.cfg.ExpectedPublishedMaterialDigest = true, nil, ""
			}
			read, err := newOpenBaoCurrentBindingReader(f.cfg, func(_ context.Context, asked dborderowner.EffectOrder, plan string) (OpenBaoBindingValues, CNPGMaterialSourceProof, error) {
				if name != "initial publication" || asked != order || plan != planDigest {
					t.Fatal("published status fetched credentials through the legacy material RPC")
				}
				f.materialCalls++
				source := original
				source.ObservedAt = time.Now()
				source.ValidUntil = source.ObservedAt.Add(time.Second)
				return currentTestValues, source, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := read(t.Context(), f.query)
			if name == "initial publication" || name == "exact" || name == "rotated leaf" {
				if err != nil || !got.CredentialsVerified || got.PublishedMaterialDigest != expected ||
					f.hashCalls != 1 || f.serverReads.Load() != 3 || got.NativeAuditReadID != brokerTestUID(52) || got.CreatedTimeHash != "" {
					t.Fatal("exact published status was not independently confirmed", err)
				}
			} else {
				hashCalls := 0
				if name == "different audit reader UID" || name == "different audit creation time" {
					hashCalls = 1
				}
				if got != (OpenBaoBindingRead{}) || !errors.Is(err, ErrUnresolvedOpenBaoBinding) || f.hashCalls != hashCalls {
					t.Fatal("an inexact published witness authorized status", err)
				}
			}
			if f.materialCalls != 1 {
				t.Fatal("status performed more than one capture observation")
			}
		})
	}
}
