// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// CNPGMigrationBrokerPEM is private machine material for the enrolled
// broker process. Only short-lived SQL credentials reach the workload.
type CNPGMigrationBrokerPEM struct {
	Profile             CNPGOrderPlanProfile
	Frozen              CNPGMigrationNativeObservation
	Client              CNPGMigrationClientObservation
	PublicCA            []byte
	TLSCertificate      []byte
	TLSKey              []byte
	ServerLeafDERSHA256 string
}

func (CNPGMigrationBrokerPEM) String() string   { return "[CNPG migration broker PEM redacted]" }
func (CNPGMigrationBrokerPEM) GoString() string { return "[CNPG migration broker PEM redacted]" }

func (p CNPGMigrationBrokerPEM) MachineTLS(db CNPGMigrationDatabase) (CNPGMigrationMachineTLS, error) {
	pair, err := tls.X509KeyPair(p.TLSCertificate, p.TLSKey)
	if err != nil {
		return CNPGMigrationMachineTLS{}, dborderowner.ErrDenied
	}
	material := CNPGMigrationMachineTLS{Profile: p.Profile, Frozen: p.Frozen, Client: p.Client,
		ClientPair: pair, PublicCA: p.PublicCA, ServerLeafDERSHA256: p.ServerLeafDERSHA256}
	if _, _, err := material.brokerConfig(db, p.ServerLeafDERSHA256); err != nil {
		return CNPGMigrationMachineTLS{}, err
	}
	return material, nil
}

// ReadMigrationBrokerPEM confirms the live native objects against the
// WAL-confirmed plan and reads only the broker TLS pair at the measured
// Secret version. This reader never fetches the replication private key or
// the application's SQL password.
func (r *CNPGMaterialReader) ReadMigrationBrokerPEM(ctx context.Context, db CNPGMigrationDatabase, plan dborderowner.FrozenEffectPlan,
	current CNPGMigrationNativeObservation, brokerSecret CNPGMaterialRevision, serverLeaf string,
) (CNPGMigrationBrokerPEM, error) {
	var empty CNPGMigrationBrokerPEM
	if r == nil || ctx == nil || !db.valid() || !r.cfg.Profile.MigrationBootstrap || plan.Plan.Order != db.Order || plan.Digest != db.ProviderPlanDigest ||
		plan.FrozenAt.IsZero() || brokerSecret.Item != current.Broker.Secret || !validMaterialRV(brokerSecret.ResourceVersion) {
		return empty, dborderowner.ErrDenied
	}
	digest, err := dborderowner.CanonicalEffectPlanDigest(plan.Plan)
	if err != nil || digest != plan.Digest {
		return empty, dborderowner.ErrDenied
	}
	q, profile := r.cfg.Target, r.cfg.Profile
	target, err := CNPGMaterialTargetForOrder(db.Namespace, db.Order)
	if err != nil || q.Namespace != db.Namespace || q.Cluster != (CNPGMaterialItem{Name: target.ClusterName, UID: db.Resources.DatabaseClusterUID}) ||
		q.Database != (CNPGMaterialItem{Name: target.DatabaseName, UID: db.Resources.DatabaseUID}) ||
		q.RuntimeRole != (CNPGMaterialItem{Name: target.RuntimeRoleName, UID: db.Resources.RuntimeRoleUID}) ||
		q.TLSSecret != current.ServerTLSSecret {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	token, err := r.authenticate(ctx)
	if err != nil {
		return empty, err
	}
	cluster, body, err := r.readObject(ctx, token, "Cluster", q.Cluster)
	if err != nil {
		return empty, err
	}
	frozen, err := verifyCNPGMigrationLiveCluster(profile, db, q, cluster, body, plan)
	if err != nil || frozen.BootstrapConfigMap != current.BootstrapConfigMap ||
		frozen.Replication.Certificate != current.Replication.Certificate || frozen.Replication.Secret != current.Replication.Secret ||
		frozen.Replication.IssuerUID != current.Replication.IssuerUID {
		return empty, dborderowner.ErrDenied
	}
	database, body, err := r.readObject(ctx, token, "Database", q.Database)
	if err != nil {
		return empty, err
	}
	if state, ok := decodeCNPGMaterialDatabase(database, body, q.Cluster.Name); !ok ||
		state.Name != cnpgApplicationDB || state.Owner != cnpgMigrationDatabaseOwner {
		return empty, dborderowner.ErrDenied
	}
	role, body, err := r.readObject(ctx, token, "DatabaseRole", q.RuntimeRole)
	if err != nil {
		return empty, err
	}
	if state, ok := decodeCNPGMaterialRole(role, body, q); !ok || state.Name != target.RuntimeRole {
		return empty, dborderowner.ErrDenied
	}
	cert, key, err := r.readMigrationBrokerSecret(ctx, token, brokerSecret, current.Broker)
	if err != nil {
		return empty, err
	}
	reply := CNPGMigrationBrokerPEM{Profile: profile, Frozen: frozen, Client: current.Broker,
		TLSCertificate: cert, TLSKey: key, ServerLeafDERSHA256: serverLeaf}
	delivered := false
	defer func() {
		if !delivered {
			clear(reply.TLSKey)
		}
	}()
	_, public, err := r.readSecret(ctx, token, cnpgMaterialCA, CNPGMaterialRevision{Item: profile.AccountCA.CASecret})
	if err != nil {
		return empty, err
	}
	reply.PublicCA = decodeCNPGSecretValue(public, "ca.crt", 64<<10)
	if _, err := reply.MachineTLS(db); err != nil {
		return empty, err
	}

	latest, _, err := r.readObject(ctx, token, "Cluster", q.Cluster)
	if err != nil || cluster != latest || !r.kube.confirmsNamespace(ctx, token, q.Namespace) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	delivered = true
	return reply, nil
}

func verifyCNPGMigrationLiveCluster(profile CNPGOrderPlanProfile, db CNPGMigrationDatabase, q CNPGMaterialQuery,
	cluster CNPGMaterialObject, body map[string]any, plan dborderowner.FrozenEffectPlan,
) (CNPGMigrationNativeObservation, error) {
	var frozen CNPGMigrationNativeObservation
	meta, _ := body["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	evidence, _ := annotations[cnpgMigrationBootstrapAnnotation].(string)
	target := CreateTarget{NamespaceTarget: db.Namespace, Kind: "Cluster", Resource: "clusters", Name: q.Cluster.Name}
	state, ready := decodeCNPGMaterialCluster(cluster, body, q)
	status, _ := body["status"].(map[string]any)
	certificates, _ := status["certificates"].(map[string]any)
	if !ready || state.OperatorGeneratedServerCA || len(evidence) > 16<<10 ||
		json.Unmarshal([]byte(evidence), &frozen) != nil || certificates["clientCASecret"] != q.CASecret ||
		certificates["replicationTLSSecret"] != frozen.Replication.Secret.Name ||
		frozen.ServerTLSSecret != q.TLSSecret {
		return CNPGMigrationNativeObservation{}, dborderowner.ErrDenied
	}
	// This read checks a previously frozen effect, including its full signed
	// descriptor below. Reconstruct the original projection for V3 orders.
	// Switching off export on a V4 Cluster still changes its plan digest.
	spec, _ := body["spec"].(map[string]any)
	monitoring, _ := spec["monitoring"].(map[string]any)
	if monitoring["disableDefaultQueries"] == true {
		profile.ExporterTLS = false
	}
	draft, err := draftCNPGMigrationCluster(profile, db.Order, frozen, time.Time{})
	if err != nil || draft.Target != target {
		return CNPGMigrationNativeObservation{}, dborderowner.ErrDenied
	}
	preserved := map[string]any{cnpgMigrationBootstrapAnnotation: evidence,
		cnpgAccountServerTrustAnnotation: annotations[cnpgAccountServerTrustAnnotation]}
	body = map[string]any{"apiVersion": cnpgMaterialAPIVersion, "kind": "Cluster", "spec": body["spec"],
		"metadata": map[string]any{"name": target.Name, "namespace": target.Namespace, "annotations": preserved}}
	projected, err := json.Marshal(body)
	if err != nil {
		return CNPGMigrationNativeObservation{}, dborderowner.ErrDenied
	}
	_, digest, err := approvedCNPGOrderBody(draft, projected)
	expected := dborderowner.EffectDescriptor{Operation: dborderowner.CreateCluster, TargetDigest: TargetDigest(target, dborderowner.CreateCluster),
		PlanDigest: digest, Principal: profile.Writer.Username, PrincipalUID: profile.Writer.UID}
	if err != nil || !slices.Contains(plan.Plan.Operations, expected) {
		return CNPGMigrationNativeObservation{}, dborderowner.ErrDenied
	}
	return frozen, nil
}

func (r *CNPGMaterialReader) readMigrationBrokerSecret(ctx context.Context, token string, revision CNPGMaterialRevision,
	client CNPGMigrationClientObservation,
) ([]byte, []byte, error) {
	ns := r.cfg.Target.Namespace.Namespace
	object := r.kube.object(ctx, token, http.MethodGet, "/api/v1/namespaces/"+ns+"/secrets/"+revision.Item.Name, nil, http.StatusOK)
	meta, ok := decodeCNPGMaterialObject(object, "v1", "Secret", ns, revision.Item)
	metadata, _ := object["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	data, _ := object["data"].(map[string]any)
	if !ok || revision != meta.Revision || object["type"] != "kubernetes.io/tls" ||
		annotations["cert-manager.io/certificate-name"] != client.Target.Name ||
		annotations["cert-manager.io/issuer-name"] != client.Target.IssuerName ||
		annotations["cert-manager.io/issuer-kind"] != "Issuer" || annotations["cert-manager.io/issuer-group"] != "cert-manager.io" ||
		!fields(data, "tls.crt", "tls.key", "ca.crt") {
		return nil, nil, dborderowner.ErrDenied
	}
	cert := decodeCNPGSecretValue(data, "tls.crt", 64<<10)
	key := decodeCNPGSecretValue(data, "tls.key", 16<<10)
	if len(cert) == 0 || len(key) == 0 {
		clear(key)
		return nil, nil, dborderowner.ErrDenied
	}
	return cert, key, nil
}
