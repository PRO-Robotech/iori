//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const (
	cnpgNetworkPolicyNamespace       = "prt-cnpg"
	cnpgNetworkPolicyPrefix          = "iori-cnpg-workload-"
	cnpgNetworkPolicyAPI             = "networking.k8s.io/v1"
	cnpgNetworkPolicyPath            = "/apis/" + cnpgNetworkPolicyAPI + "/namespaces/" + cnpgNetworkPolicyNamespace + "/networkpolicies"
	cnpgNetworkOwnerLabel            = "iori.pro-robotech.io/cnpg-workload-ingress"
	cnpgNetworkIntentAnnotation      = "iori.pro-robotech.io/database-network-intent"
	cnpgNetworkAccountAnnotation     = "iori.pro-robotech.io/database-network-account"
	cnpgNetworkEnvironmentAnnotation = "iori.pro-robotech.io/database-network-environment"
	cnpgNetworkLabelAnnotation       = "iori.pro-robotech.io/database-network-label"
	cnpgNetworkRecheckInterval       = 2 * time.Second
)

type cnpgNetworkBinding struct {
	Selector referencemeta.DatabaseWorkloadSelector
	Digest   string
}

// The annotation carries public binding coordinates for exact readback and
// revocation. It never authorizes recreating a policy or opening ingress.
type cnpgNetworkIntent struct {
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	Bindings                   []cnpgNetworkBinding
	DSNSlot                    string
	ClusterName, ClusterUID    string
	NamespaceUID               string
}

func (i cnpgNetworkIntent) valid() bool {
	if !i.Scope.Valid() || !ids.IsValid(i.Scope.AccountID, "acc") || !jwsv1.ValidID(i.ServiceAccountID) || !jwsv1.ValidID(i.ClientID) ||
		len(i.Bindings) == 0 || len(i.Bindings) > 32 || !jwsv1.ValidJTI(i.NamespaceUID) || !jwsv1.ValidJTI(i.ClusterUID) ||
		!validCNPGNetworkCluster(i.ClusterName) {
		return false
	}
	seen := make(map[string]bool, len(i.Bindings))
	var dsn bool
	for _, binding := range i.Bindings {
		slot := binding.Selector.Slot
		if slot == "" || seen[slot] || !workloaddelivery.ValidMaterialDigest(binding.Digest) {
			return false
		}
		seen[slot] = true
		if slot == i.DSNSlot {
			dsn = binding.Selector.Key == "dsn"
		}
	}
	return dsn
}

func (i cnpgNetworkIntent) name() string {
	data, _ := json.Marshal(i)
	digest := sha256.Sum256(data)
	return cnpgNetworkPolicyPrefix + hex.EncodeToString(digest[:20])
}

func validCNPGNetworkCluster(name string) bool {
	cut, prefix := strings.CutPrefix(name, "iori-")
	digest, suffix := strings.CutSuffix(cut, "-pg")
	_, err := hex.DecodeString(digest)
	return prefix && suffix && len(digest) == 24 && strings.ToLower(digest) == digest && err == nil
}

type cnpgWorkloadNetworkTarget struct {
	clusterName, clusterUID, namespaceUID, database, runtime string
}

type cnpgWorkloadNetwork struct {
	directory    databaseMetadataDirectory
	observe      func(context.Context, referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error)
	namespaceUID string
	kube         *cnpgNetworkKubernetes
	page         func(context.Context, store.Address) ([]cnpgNetworkCandidate, error)
	desired      func(context.Context, cnpgNetworkCandidate) ([]cnpgNetworkIntent, error)
	verify       func(context.Context, cnpgNetworkIntent) (time.Time, error)
	mu           sync.Mutex
	sequence     uint64
	observed     map[string]cnpgIngressObservation
	known        map[string]cnpgNetworkIntent
	synced       bool
	changed      chan struct{}
	queued       map[store.Address]bool
	wake         chan store.Address
	stopping     <-chan struct{}
	done         chan struct{}
	stop         func()
}

func openCNPGWorkloadNetwork(ctx context.Context, runtime DatabaseWorkloadRuntime, directory databaseMetadataDirectory,
	metadata *referencemeta.DatabaseWorkloadClient, observation *nativeWorkloadObservation,
) (*cnpgWorkloadNetwork, error) {
	if !runtime.networkAccess {
		return nil, nil
	}
	if runtime.qualificationIssuer == nil || runtime.orderAdmission == nil || observation == nil || observation.plans == nil || metadata == nil {
		return nil, dborderowner.ErrInvalid
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(runtime.qualificationIssuer.CNPGFile)
	if err != nil {
		return nil, err
	}
	kube, err := openCNPGNetworkKubernetes(cnpg)
	if err != nil {
		return nil, err
	}
	live, cancel := context.WithCancel(ctx)
	manager := &cnpgWorkloadNetwork{directory: directory, observe: metadata.ReadWorkloadBindingsWithExpiry,
		namespaceUID: kube.namespaceUID, kube: kube, wake: make(chan store.Address, 64), stopping: live.Done(), done: make(chan struct{}),
		changed: make(chan struct{}), observed: make(map[string]cnpgIngressObservation)}
	source := cnpgNetworkSource{observation: observation, network: manager}
	manager.page, manager.desired, manager.verify = source.page, source.desired, manager.check
	manager.stop = sync.OnceFunc(func() {
		cancel()
		<-manager.done
	})
	go manager.run(live)
	return manager, nil
}

func (m *cnpgWorkloadNetwork) prepare(ctx context.Context, approval workloadgrant.Approval, slots []databaseGuardSlot,
	dsn referencemeta.DatabaseWorkloadBinding, value string,
) (cnpgNetworkIntent, error) {
	var none cnpgNetworkIntent
	if !approval.Scope.Valid() || dsn.Selector.Key != "dsn" {
		return none, dborderowner.ErrDenied
	}
	target, err := m.target(ctx, approval.Scope, dsn)
	if err != nil {
		return none, err
	}
	endpoint, err := url.Parse(value)
	host := target.clusterName + "-rw." + cnpgNetworkPolicyNamespace + ".svc:5432"
	if err != nil || endpoint.Scheme != "postgresql" || endpoint.Host != host || endpoint.RawPath != "" ||
		endpoint.Path != "/"+target.database || endpoint.User == nil || endpoint.User.Username() != target.runtime ||
		endpoint.Fragment != "" || endpoint.RawQuery != "connect_timeout=5&sslmode=verify-full" {
		return none, dborderowner.ErrDenied
	}
	return cnpgIntentForTarget(approval.Scope, approval.ServiceAccountID, approval.ClientID, slots, dsn.Selector.Slot, target)
}

func cnpgIntentForTarget(scope workloaddelivery.Scope, account, client string, slots []databaseGuardSlot, dsnSlot string,
	target cnpgWorkloadNetworkTarget,
) (cnpgNetworkIntent, error) {
	intent := cnpgNetworkIntent{Scope: scope, ServiceAccountID: account, ClientID: client,
		DSNSlot: dsnSlot, ClusterName: target.clusterName, ClusterUID: target.clusterUID, NamespaceUID: target.namespaceUID}
	for _, slot := range slots {
		intent.Bindings = append(intent.Bindings, cnpgNetworkBinding{Selector: slot.selector, Digest: slot.digest})
	}
	if !intent.valid() {
		return cnpgNetworkIntent{}, dborderowner.ErrDenied
	}
	return intent, nil
}

func (m *cnpgWorkloadNetwork) target(ctx context.Context, scope workloaddelivery.Scope,
	binding referencemeta.DatabaseWorkloadBinding,
) (cnpgWorkloadNetworkTarget, error) {
	var none cnpgWorkloadNetworkTarget
	scoped, err := m.directory.resolve(ctx, databaseMetadataWorkloadScope(scope))
	if scoped.Close != nil {
		defer scoped.Close()
	}
	if err != nil {
		return none, err
	}
	if scoped.Registry.NamespaceUID != m.namespaceUID || scoped.Registry.ClusterID != scope.ClusterID ||
		scoped.Confirm == nil || !time.Now().Before(scoped.ValidUntil) {
		return none, dborderowner.ErrDenied
	}
	pool, err := databaseMetadataRequestPool(scoped.Database)
	if err != nil {
		return none, err
	}
	reader, err := dborderowner.OpenMetadataReader(ctx, pool, scoped.Registry, m.directory.wal)
	if err != nil {
		return none, err
	}
	defer reader.Close()
	order, err := reader.FindPublishedWorkloadOrder(ctx, binding)
	if err != nil {
		return none, err
	}
	namespace := dbordereffect.NamespaceTarget{Scope: scoped.Registry.Scope, ClusterID: scope.ClusterID,
		Namespace: cnpgNetworkPolicyNamespace, NamespaceUID: scoped.Registry.NamespaceUID}
	accepted := order.Accepted
	target, err := dbordereffect.CNPGMaterialTargetForOrder(namespace,
		dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID})
	if err != nil || !jwsv1.ValidJTI(order.Resources.DatabaseClusterUID) {
		return none, dborderowner.ErrDenied
	}
	if err := scoped.Confirm(ctx); err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return cnpgWorkloadNetworkTarget{clusterName: target.ClusterName, clusterUID: order.Resources.DatabaseClusterUID,
		namespaceUID: namespace.NamespaceUID, database: target.Database, runtime: target.RuntimeRole}, nil
}

func (m *cnpgWorkloadNetwork) check(ctx context.Context, intent cnpgNetworkIntent) (time.Time, error) {
	if !intent.valid() || intent.NamespaceUID != m.namespaceUID || intent.Scope.ClusterID != m.directory.cluster ||
		intent.Scope.ComponentID != m.directory.component {
		return time.Time{}, dborderowner.ErrDenied
	}
	selectors := make([]referencemeta.DatabaseWorkloadSelector, 0, len(intent.Bindings))
	for _, binding := range intent.Bindings {
		selectors = append(selectors, binding.Selector)
	}
	facts, until, err := m.observe(ctx, referencemeta.DatabaseWorkloadQuery{
		Scope: intent.Scope, ServiceAccountID: intent.ServiceAccountID, ClientID: intent.ClientID, Selectors: selectors})
	if err != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	if len(facts) != len(intent.Bindings) {
		return time.Time{}, dborderowner.ErrDenied
	}
	var dsn referencemeta.DatabaseWorkloadBinding
	for index, fact := range facts {
		wanted := intent.Bindings[index]
		digest, err := fact.BindingDigest()
		if err != nil || digest != wanted.Digest || fact.Selector != wanted.Selector {
			return time.Time{}, dborderowner.ErrDenied
		}
		if fact.Selector.Slot == intent.DSNSlot {
			dsn = fact
		}
	}
	target, err := m.target(ctx, intent.Scope, dsn)
	if err != nil {
		return time.Time{}, err
	}
	if target.clusterUID != intent.ClusterUID || target.clusterName != intent.ClusterName || target.namespaceUID != intent.NamespaceUID {
		return time.Time{}, dborderowner.ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

func validateCNPGProxyToken(token string) error {
	identity, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || identity.Username != "system:serviceaccount:prt-iori:iori-proxy" || !jwsv1.ValidJTI(identity.UID) {
		return dborderowner.ErrDenied
	}
	return nil
}
