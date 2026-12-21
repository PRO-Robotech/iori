// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// A published binding request asks the custody process to prove the live SQL
// identity associated with one immutable order. It cannot name a Vault route.
type CNPGPublishedBindingRequest struct {
	Order              dborderowner.EffectOrder
	Material           CNPGMaterialQuery
	ProviderPlanDigest string
	ObservationID      string
}

func (q CNPGPublishedBindingRequest) Valid() bool {
	key, material := q.Order.Key, q.Material
	return validBindingScope(key.Scope) && jwsv1.ValidJTI(q.ObservationID) && jwsv1.ValidJTI(q.Order.AttemptID) &&
		jwsv1.ValidJTI(q.Order.DecisionID) && databaseidentity.ValidRequestID(key.RequestID) &&
		workloaddelivery.ValidMaterialDigest(q.ProviderPlanDigest) && material.Namespace.Scope == key.Scope &&
		distinctMaterialUIDs(material.Namespace.NamespaceUID, material.Cluster.UID, material.Database.UID,
			material.RuntimeRole.UID, material.CASecretUID, material.TLSSecret.UID)
}

// CNPGPublishedBindingProof identifies the observed password and CA revisions
// and proves a native connection to the current primary with those materials.
type CNPGPublishedBindingProof struct {
	Request CNPGPublishedBindingRequest
	Source  CNPGMaterialSourceProof
	SQL     CNPGMaterialSQLIdentity
}

type ConfirmCNPGPublishedBinding func(context.Context, CNPGPublishedBindingRequest) (CNPGPublishedBindingProof, error)

func (p CNPGPublishedBindingProof) Confirms(q CNPGPublishedBindingRequest, started time.Time) bool {
	source, identity := p.Source, p.SQL
	return p.Request == q && q.Valid() && source.Order == q.Order && source.Namespace == q.Material.Namespace &&
		source.ProviderPlanDigest == q.ProviderPlanDigest && freshOpenBaoCurrentProof(source.ObservedAt, source.ValidUntil, started) &&
		identity.Primary && identity.Database == source.Target.Database && identity.SessionUser == source.Target.RuntimeRole &&
		identity.CurrentUser == source.Target.RuntimeRole && workloaddelivery.ValidMaterialDigest(identity.ServerLeafDERSHA256) &&
		!identity.ServerTLSValidUntil.Before(source.ValidUntil)
}

func (a *CNPGMaterialAuthority) confirmPublishedSource(ctx context.Context, p CNPGPublishedBindingProof) bool {
	source, cfg := p.Source, a.cfg
	enrolled, err := cfg.ReadOrder(ctx, source.Order)
	if err != nil || ctx.Err() != nil {
		return false
	}
	q, ok := materialQuery(cfg.Namespace, source.Order, source.ProviderPlanDigest, enrolled)
	return ok && q == p.Request.Material && source.Namespace == q.Namespace && source.Target == enrolled.Target && q.TLSSecret != (CNPGMaterialItem{}) &&
		source.Reader.Username == CNPGQualificationActorUsername && validMaterialReader(source.Reader) &&
		source.Cluster.Item == q.Cluster && source.Database.Item == q.Database && source.RuntimeRole.Item == q.RuntimeRole &&
		source.CASecret.Item == (CNPGMaterialItem{Name: q.CASecret, UID: q.CASecretUID}) && source.TLSSecret.Item == q.TLSSecret &&
		source.PasswordSecret.Item.Name == q.PasswordSecret && jwsv1.ValidJTI(source.PasswordSecret.Item.UID) &&
		validMaterialRV(source.Cluster.ResourceVersion) && validMaterialRV(source.Database.ResourceVersion) && validMaterialRV(source.RuntimeRole.ResourceVersion) &&
		validMaterialRV(source.CASecret.ResourceVersion) && validMaterialRV(source.TLSSecret.ResourceVersion) && validMaterialRV(source.PasswordSecret.ResourceVersion) &&
		cfg.VerifyNamespace(ctx, cfg.Namespace) == nil && ctx.Err() == nil
}

// publishedBindingMaterialDigest commits to the physical inputs that formed
// the original DSN and CA. The TLS server leaf and native status revisions
// are checked fresh on every probe and can rotate without changing those data.
func publishedBindingMaterialDigest(source CNPGMaterialSourceProof, createdAt time.Time) (string, error) {
	if !validBindingScope(source.Order.Key.Scope) || source.Namespace.Scope != source.Order.Key.Scope ||
		!workloaddelivery.ValidMaterialDigest(source.ProviderPlanDigest) || createdAt.IsZero() ||
		!distinctMaterialUIDs(source.Namespace.NamespaceUID, source.Cluster.Item.UID, source.Database.Item.UID, source.RuntimeRole.Item.UID,
			source.PasswordSecret.Item.UID, source.CASecret.Item.UID) || !validMaterialRV(source.PasswordSecret.ResourceVersion) ||
		!validMaterialRV(source.CASecret.ResourceVersion) || source.Target.ServerTrust.CASecret != source.CASecret.Item ||
		!workloaddelivery.ValidMaterialDigest(source.Target.ServerTrust.RootDERSHA256) {
		return "", ErrUnresolvedOpenBaoBinding
	}
	encoded, err := json.Marshal(struct {
		Order                          dborderowner.EffectOrder
		ProviderPlanDigest             string
		Namespace                      NamespaceTarget
		Cluster, Database, RuntimeRole CNPGMaterialItem
		PasswordSecret, CASecret       CNPGMaterialRevision
		RootDERSHA256                  string
		CreatedAt                      string
	}{source.Order, source.ProviderPlanDigest, source.Namespace, source.Cluster.Item, source.Database.Item, source.RuntimeRole.Item,
		source.PasswordSecret, source.CASecret, source.Target.ServerTrust.RootDERSHA256, createdAt.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", ErrUnresolvedOpenBaoBinding
	}
	return domainDigest("iori/database/cnpg/published-material/v1", encoded), nil
}

// VerifyCNPGPublishedBindingMaterial proves native SQL and TLS using only
// material held locally. The caller must recheck the exact sources and order.
func VerifyCNPGPublishedBindingMaterial(ctx context.Context, source CNPGMaterialSourceProof, material CNPGMaterialSecrets,
) (CNPGMaterialSQLIdentity, time.Time, error) {
	return verifyCNPGPublishedBindingMaterial(ctx, source, material, VerifyCNPGPostgres)
}

func verifyCNPGPublishedBindingMaterial(ctx context.Context, source CNPGMaterialSourceProof, material CNPGMaterialSecrets,
	probeSQL func(context.Context, CNPGMaterialProbe) (CNPGMaterialSQLIdentity, error),
) (CNPGMaterialSQLIdentity, time.Time, error) {
	var empty CNPGMaterialSQLIdentity
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(source.ValidUntil) || !freshMaterialRead(material.MeasuredAt, source.ObservedAt, time.Now()) {
		return empty, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	_, probe, expires, err := cnpgMaterialBinding(source, material)
	if err != nil || probe.ServerLeafDERSHA256 == "" {
		return empty, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	ctx, cancel := context.WithDeadline(ctx, source.ValidUntil)
	defer cancel()
	identity, err := probeSQL(ctx, probe)
	if err != nil || ctx.Err() != nil || !identity.Primary || identity.Database != source.Target.Database ||
		identity.SessionUser != source.Target.RuntimeRole || identity.CurrentUser != source.Target.RuntimeRole ||
		identity.ServerLeafDERSHA256 != probe.ServerLeafDERSHA256 {
		return empty, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	until := earlierOpenBaoTime(earlierOpenBaoTime(source.ValidUntil, expires), identity.ServerTLSValidUntil)
	if !time.Now().Before(until) {
		return empty, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	return identity, until, nil
}
