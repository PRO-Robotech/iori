// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgKindWriterAccountPath    = "/api/v1/namespaces/prt-iori/serviceaccounts/iori-controller"
	cnpgKindQualifierAccountPath = "/api/v1/namespaces/prt-cnpg/serviceaccounts/iori-cnpg-qualification-capture"
	cnpgKindProfilePath          = "/api/v1/namespaces/prt-cnpg/configmaps/iori-cnpg-qualification-profile"
)

type cnpgKindGuardObject struct {
	APIVersion, Kind string
	Metadata         struct {
		Name, Namespace, UID, ResourceVersion string
		Labels, Annotations                   map[string]string
		OwnerReferences                       []json.RawMessage
		DeletionTimestamp                     *time.Time
	}
	Immutable                    bool
	Data                         map[string]string
	BinaryData                   map[string]json.RawMessage
	AutomountServiceAccountToken *bool
	Secrets                      []json.RawMessage
}

func (o cnpgKindGuardObject) matches(kind, namespace, name, release string) bool {
	m := o.Metadata
	return o.APIVersion == "v1" && o.Kind == kind && m.Namespace == namespace && m.Name == name && jwsv1.ValidJTI(m.UID) && m.ResourceVersion != "" && m.DeletionTimestamp == nil &&
		len(m.OwnerReferences) == 0 && m.Labels["app.kubernetes.io/managed-by"] == "Helm" &&
		m.Annotations["meta.helm.sh/release-name"] == release && m.Annotations["meta.helm.sh/release-namespace"] == namespace
}

func (k *cnpgKindAuditPeer) guardActor(ctx context.Context, path string) (dbordereffect.WriterIdentity, error) {
	var empty dbordereffect.WriterIdentity
	var ns, sa, release string
	switch path {
	case cnpgKindWriterAccountPath:
		ns, sa, release = "prt-iori", "iori-controller", "iori"
	case cnpgKindQualifierAccountPath:
		ns, sa, release = "prt-cnpg", "iori-cnpg-qualification-capture", "cnpg"
	default:
		return empty, dborderowner.ErrInvalid
	}
	raw, err := k.get(ctx, path, false)
	if err != nil {
		return empty, err
	}
	var record cnpgKindGuardObject
	if json.Unmarshal(raw, &record) != nil || !record.matches("ServiceAccount", ns, sa, release) ||
		record.AutomountServiceAccountToken == nil || *record.AutomountServiceAccountToken || len(record.Secrets) != 0 {
		return empty, dborderowner.ErrDenied
	}
	return dbordereffect.WriterIdentity{Username: "system:serviceaccount:" + ns + ":" + sa, UID: record.Metadata.UID}, nil
}

func (k *cnpgKindAuditPeer) guardProfile(ctx context.Context, uid string) (dbordereffect.CNPGOrderPlanProfile, error) {
	var empty dbordereffect.CNPGOrderPlanProfile
	raw, err := k.get(ctx, cnpgKindProfilePath, false)
	if err != nil {
		return empty, err
	}
	var record cnpgKindGuardObject
	var profile dbordereffect.CNPGOrderPlanProfile
	if json.Unmarshal(raw, &record) != nil || !record.matches("ConfigMap", "prt-cnpg", "iori-cnpg-qualification-profile", "cnpg") ||
		!record.Immutable || record.Metadata.UID != uid || len(record.Data) != 1 || len(record.BinaryData) != 0 ||
		decodeStrictJSON([]byte(record.Data["installation-profile.json"]), &profile, "CNPG order settings") != nil ||
		!dbordereffect.ValidCNPGInstallationPlanSettings(profile) {
		return empty, dborderowner.ErrDenied
	}
	return profile, nil
}

func (k *cnpgKindAuditPeer) heartbeatActors(active dbordereffect.WriterIdentity) func(context.Context) (dbordereffect.WriterIdentity, dbordereffect.WriterIdentity, error) {
	return func(ctx context.Context) (dbordereffect.WriterIdentity, dbordereffect.WriterIdentity, error) {
		var empty dbordereffect.WriterIdentity
		uid, err := k.namespace(ctx)
		if err != nil || uid != k.epoch.Namespace.NamespaceUID {
			return empty, empty, dborderowner.ErrUnavailable
		}
		writer, err := k.guardActor(ctx, cnpgKindWriterAccountPath)
		if err != nil || writer != active {
			return empty, empty, dborderowner.ErrUnavailable
		}
		qualifier, err := k.guardActor(ctx, cnpgKindQualifierAccountPath)
		return writer, qualifier, err
	}
}

func (k *cnpgKindAuditPeer) checkActors(writer, qualifier dbordereffect.WriterIdentity) dbordereffect.VerifyNamespace {
	return func(ctx context.Context, ns dbordereffect.NamespaceTarget) error {
		if ns != k.epoch.Namespace {
			return dborderowner.ErrDenied
		}
		_, q, err := k.heartbeatActors(writer)(ctx)
		if err != nil || q != qualifier {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
}

func (k *cnpgKindAuditPeer) guardWitness(ctx context.Context, window *dbordereffect.CNPGKindAuditWindow, keys cnpgKindPublicKeys) (*dbordereffect.CNPGGuardWitness, error) {
	cnpg, err := LoadAssignmentDatabaseCNPG(cnpgKindAuditProfile + "cnpg.json")
	if err != nil {
		return nil, err
	}
	kube, ns, api := cnpg.file.Kubernetes, k.epoch.Namespace, k.epoch.APIServer
	if k.roots == nil || !kube.ManagedQualification || kube.Namespace != ns.Namespace || kube.NamespaceUID != ns.NamespaceUID || kube.ClusterID != ns.ClusterID ||
		kube.Origin != api.Origin || cnpg.serverPin != api.SPKISHA256 || !cnpg.approvalKey.Equal(keys.approval) ||
		kube.CAFile != k.enrollment.CAFile || kube.TokenFile != k.enrollment.TokenFile || cnpg.file.QualificationActivation != nil ||
		kube.ProfileConfigMap != "iori-cnpg-qualification-profile" || kube.LiveWebhookConfig != "iori-controller-cnpg-create" ||
		cnpg.file.WebhookName != dbordereffect.CNPGKindWriterFenceWebhook {
		return nil, dborderowner.ErrDenied
	}
	profile, err := k.guardProfile(ctx, kube.ProfileConfigMapUID)
	if err != nil {
		return nil, err
	}
	writer, err := k.guardActor(ctx, cnpgKindWriterAccountPath)
	if err != nil {
		return nil, err
	}
	qualifier := cnpg.qualificationActor()
	query := dbordereffect.CNPGWriterGuardVWCQuery{APIServer: api, Name: kube.LiveWebhookConfig, WebhookName: cnpg.file.WebhookName}
	read, err := dbordereffect.NewCNPGWriterGuardVWCReader(dbordereffect.CNPGWriterGuardVWCReaderConfig{
		Query: query, CAFile: kube.CAFile, RootCAs: k.roots, Timeout: 5 * time.Second, Credentials: func(ctx context.Context, selected dbordereffect.CNPGWriterGuardAPIServer) (string, error) {
			if selected != api {
				return "", dborderowner.ErrDenied
			}
			return k.readToken(ctx)
		}})
	if err != nil {
		return nil, err
	}
	current, err := read(ctx, query)
	if err != nil || !current.UniqueWebhookName || current.APIServer != api {
		return nil, dborderowner.ErrUnavailable
	}
	public, err := readMaterial(cnpgKindAuditTLS+"webhook-ca.crt", maxCertificateSize, false)
	if err != nil {
		return nil, err
	}
	bundle, err := dbordereffect.CNPGKindWriterWebhookCABundleSHA256(public, current.Object)
	if err != nil {
		return nil, err
	}
	operator, fence, err := keys.operatorFence()
	if err != nil {
		return nil, err
	}
	return dbordereffect.NewCNPGGuardWitness(dbordereffect.CNPGWriterGuardCollectorConfig{
		Namespace: ns, Writer: writer, Qualifier: qualifier, Profile: profile, APIServer: api, CAFile: kube.CAFile, Timeout: cnpgKindAuditTimeout,
		VWCName: query.Name, WebhookName: query.WebhookName, Endpoint: dbordereffect.CNPGWriterGuardWebhookEndpoint{
			ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create", ServicePort: 443, CABundleSHA256: bundle},
		PlanApprovalKey: keys.approval, SigningKey: keys.signer, FencePublicKey: operator,
		ReadVWC: read, ReadFence: fence, ReadAudit: window.ReadGuardProbeAudit, VerifyNamespace: k.checkActors(writer, qualifier),
	})
}

func (keys cnpgKindPublicKeys) operatorFence() (ed25519.PublicKey, dbordereffect.ReadCNPGWriterGuardFence, error) {
	// The projection API certificate and the operator signer are published
	// after Helm installs Iori. The earlier CNPG readiness checks can arm the
	// audit window without reading either of these materials.
	const operatorPin = "cnpg-operator-fence.ed25519"
	pins, err := loadProjectedPublicPinValues(cnpgKindAuditRoot+"writer-fence-pins", []string{kindQualificationTargetServerPin, operatorPin})
	if err != nil || pins[kindQualificationTargetServerPin] == keys.platformServer {
		return nil, nil, dborderowner.ErrUnavailable
	}
	operator, err := decodeProofKey(pins[operatorPin])
	if err != nil || operator.Equal(keys.approval) || operator.Equal(keys.audit) || operator.Equal(keys.capture) ||
		operator.Equal(keys.signer.Public()) {
		return nil, nil, dborderowner.ErrDenied
	}
	fence, err := newCNPGKindWriterFenceReader(AssignmentDatabaseQualificationEndpoint{
		Owner: ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer,
			TLS: MTLS{CAFile: cnpgKindAuditTLS + "backend-ca.crt", CertificateFile: cnpgKindAuditTLS + "target.crt", KeyFile: cnpgKindAuditTLS + "target.key"}},
		PeerSPKISHA256: pins[kindQualificationTargetServerPin],
	})
	return operator, fence, err
}

func (keys cnpgKindPublicKeys) projectionEndpoint() (AssignmentDatabaseQualificationEndpoint, error) {
	const operatorPin = "cnpg-operator-fence.ed25519"
	pins, err := loadProjectedPublicPinValues(cnpgKindAuditRoot+"writer-fence-pins", []string{kindQualificationTargetServerPin, operatorPin})
	if err != nil || pins[kindQualificationTargetServerPin] == keys.platformServer {
		return AssignmentDatabaseQualificationEndpoint{}, dborderowner.ErrUnavailable
	}
	return AssignmentDatabaseQualificationEndpoint{
		Owner: ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer,
			TLS: MTLS{CAFile: cnpgKindAuditTLS + "backend-ca.crt", CertificateFile: cnpgKindAuditTLS + "target.crt", KeyFile: cnpgKindAuditTLS + "target.key"}},
		PeerSPKISHA256: pins[kindQualificationTargetServerPin],
	}, nil
}

func (keys cnpgKindPublicKeys) guardStateClient() (cnpgGuardStateCall, error) {
	endpoint, err := keys.projectionEndpoint()
	if err != nil {
		return nil, err
	}
	return newCNPGGuardStateClient(endpoint, qualificationCaptureTargetURI)
}

func (keys cnpgKindPublicKeys) createAuditClient() (cnpgKindCreateAuditCall, error) {
	endpoint, err := keys.projectionEndpoint()
	if err != nil {
		return nil, err
	}
	return newCNPGKindCreateAuditClient(endpoint, qualificationCaptureTargetURI)
}
