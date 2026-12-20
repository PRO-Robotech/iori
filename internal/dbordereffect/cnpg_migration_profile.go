// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	CNPGMigrationBootstrapConfigMap  = "iori-cnpg-migration-bootstrap-v1"
	CNPGMigrationBootstrapSQLKey     = "bootstrap.sql"
	CNPGMigrationBrokerRole          = "iori_migration_broker"
	CNPGMigrationReplicationIssuer   = "bao-iori-cnpg-replication-client"
	CNPGMigrationBrokerIssuer        = "bao-iori-cnpg-migration-broker-client"
	cnpgMigrationBootstrapAnnotation = "iori.pro-robotech.io/cnpg-migration-bootstrap"
)

//go:embed cnpg_migration_bootstrap.sql
var cnpgMigrationBootstrapSQL string

// CNPGMigrationBootstrapSQL is the platform SQL for the native CNPG initdb
// hook. Keep the published ConfigMap immutable and observe its UID and bytes
// before signing an order.
func CNPGMigrationBootstrapSQL() string { return cnpgMigrationBootstrapSQL }

func CNPGMigrationBootstrapSHA256() string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(cnpgMigrationBootstrapSQL)))
}

// CNPGMigrationClientTarget is a cert-manager Certificate for one native
// order. PostgreSQL's pg_ident maps its order-specific CommonName to an exact
// machine role. Replication and the migration broker use separate leaves.
type CNPGMigrationClientTarget struct {
	Name, CommonName, IssuerName string
}

type CNPGMigrationNativeTargets struct {
	ServerTrust CNPGAccountServerTrust
	Replication CNPGMigrationClientTarget
	Broker      CNPGMigrationClientTarget
}

// CNPGMigrationOrderTargets selects client certificates only for an enrolled
// managed AccountCA order.
func CNPGMigrationOrderTargets(profile CNPGOrderPlanProfile, order dborderowner.EffectOrder) (CNPGMigrationNativeTargets, error) {
	trust, err := CNPGAccountServerTrustCoordinates(profile, order)
	if err != nil || !profile.RestrictRuntimeHBA {
		return CNPGMigrationNativeTargets{}, dborderowner.ErrDenied
	}
	cluster, err := cnpgOrderPlanClusterName(profile.Namespace, order)
	if err != nil {
		return CNPGMigrationNativeTargets{}, err
	}
	return CNPGMigrationNativeTargets{ServerTrust: trust,
		Replication: CNPGMigrationClientTarget{Name: cluster + "-replication-tls", CommonName: cluster + "-replication", IssuerName: CNPGMigrationReplicationIssuer},
		Broker:      CNPGMigrationClientTarget{Name: cluster + "-migration-broker-tls", CommonName: cluster + "-migration-broker", IssuerName: CNPGMigrationBrokerIssuer}}, nil
}

// CNPGMigrationClientObservation comes from the installed certificate reader.
// It independently verifies the Issuer, current CertificateRequest, public
// chain and the cert-manager-controlled Secret metadata. The caller obtains
// the signed leaf's private key only within its protected consumer.
type CNPGMigrationClientObservation struct {
	Target        CNPGMigrationClientTarget
	Certificate   CNPGMaterialItem
	Request       CNPGMaterialItem
	Secret        CNPGMaterialItem
	IssuerUID     string
	SecretWriter  WriterIdentity
	RootDERSHA256 string
	LeafDERSHA256 string
	NotAfter      time.Time
}

type CNPGMigrationNativeObservation struct {
	BootstrapConfigMap   CNPGMaterialItem
	BootstrapSQLSHA256   string
	BootstrapIsImmutable bool
	ServerTLSSecret      CNPGMaterialItem
	Replication          CNPGMigrationClientObservation
	Broker               CNPGMigrationClientObservation
}

// ReadCNPGMigrationNativeObservation reads the immutable bootstrap and live
// cert-manager provenance before capturing, signing or installing a V3 plan.
type ReadCNPGMigrationNativeObservation func(context.Context, CNPGOrderPlanProfile, dborderowner.EffectOrder) (CNPGMigrationNativeObservation, error)

func (o CNPGMigrationClientObservation) matches(target CNPGMigrationClientTarget, ca CNPGAccountCAEnrollment, now time.Time) bool {
	return o.Target == target && o.Certificate.Name == target.Name && o.Secret.Name == target.Name &&
		strings.HasPrefix(o.Request.Name, target.Name+"-") && objectName(o.Request.Name) &&
		o.SecretWriter == ca.TLSSecretWriter && o.RootDERSHA256 == ca.RootDERSHA256 &&
		workloaddelivery.ValidMaterialDigest(o.LeafDERSHA256) && !o.NotAfter.IsZero() && (now.IsZero() || now.Before(o.NotAfter))
}

// DraftCNPGMigrationNativeObjects renders an opt-in order in EffectRegistry
// order. The caller supplies fresh native observations and qualifies the exact
// drafts through the dry-run and frozen-plan path before dispatching CREATE.
func DraftCNPGMigrationNativeObjects(profile CNPGOrderPlanProfile, order dborderowner.EffectOrder,
	seen CNPGMigrationNativeObservation,
) ([cnpgResourceCount]CNPGCreateObject, error) {
	return draftCNPGMigrationNativeObjects(profile, order, seen, time.Now())
}

func draftCNPGMigrationNativeObjects(profile CNPGOrderPlanProfile, order dborderowner.EffectOrder,
	seen CNPGMigrationNativeObservation, now time.Time,
) ([cnpgResourceCount]CNPGCreateObject, error) {
	var drafts [cnpgResourceCount]CNPGCreateObject
	cluster, err := draftCNPGMigrationCluster(profile, order, seen, now)
	if err != nil {
		return drafts, err
	}
	drafts[cnpgClusterIndex] = cluster
	name := cluster.Target.Name
	database := cnpgOrderDatabaseSpec(name)
	database["owner"] = cnpgMigrationDatabaseOwner
	schema := database["schemas"].([]any)[0].(map[string]any)
	permissions := schema["permissions"].(map[string]any)
	migratorGrant := map[string]string{"name": cnpgMigrationDDLRole, "type": "grant"}
	permissions["usage"] = append(permissions["usage"].([]any), migratorGrant)
	permissions["create"] = append(permissions["create"].([]any), migratorGrant)
	schemaOwner := cnpgOrderRoleSpec(name, cnpgMigrationSchemaOwner)
	schemaOwner["login"], schemaOwner["inherit"] = false, false
	schemaOwner["password"] = map[string]string{"mode": "setNull"}
	for i, entry := range []struct {
		kind, name string
		spec       map[string]any
	}{
		{"Database", name + cnpgDatabaseSuffix, database},
		{"DatabaseRole", name + cnpgMigrationSuffix, schemaOwner},
		{"DatabaseRole", name + cnpgRuntimeSuffix, cnpgOrderRoleSpec(name, cnpgRuntimeUser)},
	} {
		target := CreateTarget{NamespaceTarget: profile.Namespace, Kind: entry.kind, Resource: cnpgResource(entry.kind), Name: entry.name}
		object, err := json.Marshal(map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": entry.kind,
			"metadata": map[string]string{"name": entry.name, "namespace": target.Namespace}, "spec": entry.spec})
		if err != nil {
			return [cnpgResourceCount]CNPGCreateObject{}, dborderowner.ErrInvalid
		}
		index := i + 1
		drafts[index] = CNPGCreateObject{Operation: cnpgRegistryOrder[index], Target: target, Object: object}
	}
	return drafts, nil
}

func draftCNPGMigrationCluster(profile CNPGOrderPlanProfile, order dborderowner.EffectOrder, seen CNPGMigrationNativeObservation, now time.Time) (CNPGCreateObject, error) {
	var empty CNPGCreateObject
	targets, err := CNPGMigrationOrderTargets(profile, order)
	if err != nil || !profile.validSettings() || !seen.BootstrapIsImmutable || seen.BootstrapConfigMap.Name != CNPGMigrationBootstrapConfigMap ||
		seen.BootstrapSQLSHA256 != CNPGMigrationBootstrapSHA256() || seen.ServerTLSSecret.Name != targets.ServerTrust.TLSSecret.Name {
		return empty, dborderowner.ErrDenied
	}
	ca := profile.AccountCA
	if !distinctMaterialUIDs(profile.Namespace.NamespaceUID, ca.CASecret.UID, seen.ServerTLSSecret.UID, seen.BootstrapConfigMap.UID,
		seen.Replication.Certificate.UID, seen.Replication.Request.UID, seen.Replication.Secret.UID, seen.Replication.IssuerUID,
		seen.Broker.Certificate.UID, seen.Broker.Request.UID, seen.Broker.Secret.UID, seen.Broker.IssuerUID) {
		return empty, dborderowner.ErrDenied
	}
	if !seen.Replication.matches(targets.Replication, ca, now) || !seen.Broker.matches(targets.Broker, ca, now) ||
		seen.Replication.LeafDERSHA256 == seen.Broker.LeafDERSHA256 {
		return empty, dborderowner.ErrDenied
	}
	cluster, err := cnpgOrderPlanClusterName(profile.Namespace, order)
	if err != nil {
		return empty, err
	}
	server := targets.ServerTrust
	server.TLSSecret.UID = seen.ServerTLSSecret.UID
	serverEncoded, err := json.Marshal(server)
	if err != nil {
		return empty, dborderowner.ErrInvalid
	}
	bootstrap, err := json.Marshal(seen)
	if err != nil {
		return empty, dborderowner.ErrInvalid
	}
	spec := profile.clusterSpec()
	spec["bootstrap"] = map[string]any{"initdb": map[string]any{
		"database": cnpgApplicationDB, "owner": "bootstrap_owner", "encoding": "UTF8", "localeCollate": "C", "localeCType": "C",
		"postInitApplicationSQLRefs": map[string]any{"configMapRefs": []map[string]string{{"name": CNPGMigrationBootstrapConfigMap, "key": CNPGMigrationBootstrapSQLKey}}},
	}}
	spec["certificates"] = map[string]string{"serverCASecret": ca.CASecret.Name, "clientCASecret": ca.CASecret.Name,
		"serverTLSSecret": server.TLSSecret.Name, "replicationTLSSecret": targets.Replication.Name}
	spec["postgresql"] = map[string]any{
		"pg_hba": slices.Concat(cnpgRuntimeHBARules(), []string{
			"hostssl application " + CNPGMigrationBrokerRole + " all cert map=" + CNPGMigrationBrokerRole,
			"host all " + CNPGMigrationBrokerRole + " all reject",
			"hostssl application +" + cnpgMigrationDDLRole + " all scram-sha-256",
			"host all +" + cnpgMigrationDDLRole + " all reject",
			"host all bootstrap_owner all reject",
		}),
		"pg_ident": []string{
			"cnpg_streaming_replica " + targets.Replication.CommonName + " streaming_replica",
			CNPGMigrationBrokerRole + " " + targets.Broker.CommonName + " " + CNPGMigrationBrokerRole,
		},
	}
	target := CreateTarget{NamespaceTarget: profile.Namespace, Kind: "Cluster", Resource: cnpgResource("Cluster"), Name: cluster}
	object, err := json.Marshal(map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": target.Kind, "spec": spec,
		"metadata": map[string]any{"name": cluster, "namespace": profile.Namespace.Namespace, "annotations": map[string]string{
			cnpgAccountServerTrustAnnotation: string(serverEncoded), cnpgMigrationBootstrapAnnotation: string(bootstrap),
		}},
	})
	if err != nil {
		return empty, dborderowner.ErrInvalid
	}
	return CNPGCreateObject{Operation: dborderowner.CreateCluster, Target: target, Object: object}, nil
}
