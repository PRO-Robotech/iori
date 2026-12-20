// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type CNPGMigrationIssuerPin struct {
	UID        string `json:"uid"`
	SpecSHA256 string `json:"specSha256"`
}

type CNPGMigrationSecretQuery struct {
	Order          dborderowner.EffectOrder
	Namespace      dbordereffect.NamespaceTarget
	Target         dbordereffect.CNPGMigrationClientTarget
	CertificateUID string
	Revision       int64
}

type CNPGQualificationMigrationConfig struct {
	BootstrapUID string
	Replication  CNPGMigrationIssuerPin
	Broker       CNPGMigrationIssuerPin
	// ReadClientSecret is the separately authorized named metadata reader.
	// It returns only the exact Secret UID and resourceVersion.
	ReadClientSecret func(context.Context, CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error)
}

var cnpgMigrationCertificateUsages = []string{"digital signature", "key encipherment", "client auth"}

// MigrationReader independently observes the immutable bootstrap and both
// client CertificateRequests. The qualification token never reads private keys.
func (r *CNPGQualificationProfileReader) MigrationReader(cfg CNPGQualificationMigrationConfig) (dbordereffect.ReadCNPGMigrationNativeObservation, error) {
	if r == nil || r.client == nil || r.config.ServerCA == nil || r.config.ReadServerCert == nil ||
		cfg.ReadClientSecret == nil || !jwsv1.ValidJTI(cfg.BootstrapUID) || !jwsv1.ValidJTI(cfg.Replication.UID) ||
		!jwsv1.ValidJTI(cfg.Broker.UID) || cfg.Replication.UID == cfg.Broker.UID ||
		!workloaddelivery.ValidMaterialDigest(cfg.Replication.SpecSHA256) || !workloaddelivery.ValidMaterialDigest(cfg.Broker.SpecSHA256) {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context, profile dbordereffect.CNPGOrderPlanProfile, order dborderowner.EffectOrder) (dbordereffect.CNPGMigrationNativeObservation, error) {
		return r.readMigration(ctx, cfg, profile, order)
	}, nil
}

func (r *CNPGQualificationProfileReader) readMigration(ctx context.Context, cfg CNPGQualificationMigrationConfig,
	profile dbordereffect.CNPGOrderPlanProfile, order dborderowner.EffectOrder,
) (dbordereffect.CNPGMigrationNativeObservation, error) {
	var empty dbordereffect.CNPGMigrationNativeObservation
	if ctx == nil || ctx.Err() != nil || !profile.MigrationBootstrap || profile.Namespace != r.config.Namespace ||
		profile.AccountCA != r.config.ServerCA.accountEnrollment(profile.Namespace) {
		return empty, dborderowner.ErrDenied
	}
	targets, err := dbordereffect.CNPGMigrationOrderTargets(profile, order)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := r.config.Credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	ns := profile.Namespace.Namespace
	caObserved, err := r.read(ctx, token, qualificationResource{"v1", "Secret", "secrets", ns,
		profile.AccountCA.CASecret.Name, profile.AccountCA.CASecret.UID})
	if err != nil {
		return empty, err
	}
	ca, err := cnpgServerPublicCA(caObserved, profile.AccountCA.RootDERSHA256)
	if err != nil {
		return empty, err
	}
	bootstrap, err := r.read(ctx, token, qualificationResource{"v1", "ConfigMap", "configmaps", ns,
		dbordereffect.CNPGMigrationBootstrapConfigMap, cfg.BootstrapUID})
	if err != nil {
		return empty, err
	}
	var fields map[string]string
	var binary map[string]json.RawMessage
	if string(bootstrap.Material["immutable"]) != "true" || json.Unmarshal(bootstrap.Material["data"], &fields) != nil ||
		len(fields) != 1 || fields[dbordereffect.CNPGMigrationBootstrapSQLKey] != dbordereffect.CNPGMigrationBootstrapSQL() ||
		(len(bootstrap.Material["binaryData"]) != 0 && json.Unmarshal(bootstrap.Material["binaryData"], &binary) != nil) || len(binary) != 0 {
		return empty, dborderowner.ErrDenied
	}
	replication, err := r.readMigrationClient(ctx, cfg.ReadClientSecret, token, profile, order, targets.Replication, cfg.Replication, ca)
	if err != nil {
		return empty, err
	}
	broker, err := r.readMigrationClient(ctx, cfg.ReadClientSecret, token, profile, order, targets.Broker, cfg.Broker, ca)
	if err != nil {
		return empty, err
	}
	server, err := r.ReadServerCertificate(ctx, profile, order)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return dbordereffect.CNPGMigrationNativeObservation{BootstrapConfigMap: cnpgServerResourceRevision(bootstrap).Item,
		BootstrapSQLSHA256: dbordereffect.CNPGMigrationBootstrapSHA256(), BootstrapIsImmutable: true,
		ServerTLSSecret: server.Secret.Item, Replication: replication, Broker: broker}, nil
}

func (r *CNPGQualificationProfileReader) readMigrationClient(ctx context.Context,
	readSecret func(context.Context, CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error), token string,
	profile dbordereffect.CNPGOrderPlanProfile, order dborderowner.EffectOrder, target dbordereffect.CNPGMigrationClientTarget,
	pin CNPGMigrationIssuerPin, ca *x509.Certificate,
) (dbordereffect.CNPGMigrationClientObservation, error) {
	var empty dbordereffect.CNPGMigrationClientObservation
	ns := profile.Namespace.Namespace
	issuer, err := r.read(ctx, token, qualificationResource{cnpgServerCertificateVersion, "Issuer", "issuers", ns, target.IssuerName, pin.UID})
	if err != nil {
		return empty, err
	}
	specBytes, err := jcs.Transform(issuer.Material["spec"])
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(specBytes)) != pin.SpecSHA256 {
		return empty, dborderowner.ErrDenied
	}
	resource := qualificationResource{cnpgServerCertificateVersion, "Certificate", "certificates", ns, target.Name, ""}
	certificate, err := r.read(ctx, token, resource)
	if err != nil {
		return empty, err
	}
	var spec struct {
		cnpgServerCertificateSpec
		CommonName string
	}
	var status cnpgServerCertificateStatus
	ref := cnpgServerIssuerRef{Name: target.IssuerName, Kind: "Issuer", Group: "cert-manager.io"}
	if json.Unmarshal(certificate.Material["spec"], &spec) != nil || json.Unmarshal(certificate.Status, &status) != nil ||
		spec.CommonName != target.CommonName || spec.IssuerRef != ref || spec.SecretName != target.Name || spec.IsCA ||
		len(spec.DNSNames)+len(spec.IPAddresses)+len(spec.URIs)+len(spec.EmailAddresses) != 0 ||
		!cnpgServerSameValues(spec.Usages, cnpgMigrationCertificateUsages) || status.Revision <= 0 ||
		!status.ready(certificate.Metadata.Generation, false) {
		return empty, dborderowner.ErrDenied
	}
	revision := strconv.FormatInt(status.Revision, 10)
	request, err := r.read(ctx, token, qualificationResource{cnpgServerCertificateVersion, "CertificateRequest", "certificaterequests",
		ns, target.Name + "-" + revision, ""})
	if err != nil {
		return empty, err
	}
	leaf, err := cnpgMigrationIssuedClient(request, certificate.Metadata, revision, ref, profile.AccountCA.TLSSecretWriter, ca, target.CommonName)
	if err != nil || !leaf.NotAfter.Equal(status.NotAfter) {
		return empty, dborderowner.ErrDenied
	}
	secret, err := readSecret(ctx, CNPGMigrationSecretQuery{Order: order, Namespace: profile.Namespace, Target: target,
		CertificateUID: certificate.Metadata.UID, Revision: status.Revision})
	if err != nil || ctx.Err() != nil || secret.Item.Name != target.Name || !jwsv1.ValidJTI(secret.Item.UID) ||
		secret.Item.UID == certificate.Metadata.UID || secret.Item.UID == request.Metadata.UID ||
		!jwsv1.ValidID(secret.ResourceVersion) || secret.ResourceVersion == "0" {
		return empty, dborderowner.ErrDenied
	}
	current, err := r.read(ctx, token, resource)
	if err != nil || current.Metadata.UID != certificate.Metadata.UID || current.Metadata.ResourceVersion != certificate.Metadata.ResourceVersion ||
		ctx.Err() != nil || !time.Now().Before(leaf.NotAfter) {
		return empty, dborderowner.ErrUnavailable
	}
	return dbordereffect.CNPGMigrationClientObservation{Target: target, Certificate: cnpgServerResourceRevision(certificate).Item,
		Request: cnpgServerResourceRevision(request).Item, Secret: secret.Item, IssuerUID: pin.UID, SecretWriter: profile.AccountCA.TLSSecretWriter,
		RootDERSHA256: profile.AccountCA.RootDERSHA256, LeafDERSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(leaf.Raw)), NotAfter: leaf.NotAfter.UTC()}, nil
}

func cnpgMigrationIssuedClient(request qualificationObservation, certificate qualificationMetadata, revision string,
	issuer cnpgServerIssuerRef, writer dbordereffect.WriterIdentity, ca *x509.Certificate, commonName string,
) (*x509.Certificate, error) {
	var spec cnpgServerCertificateRequestSpec
	var status struct {
		Certificate []byte
		cnpgServerCertificateStatus
	}
	var owner struct{ APIVersion, Kind, Name, UID string }
	meta := request.Metadata
	if len(meta.OwnerReferences) != 1 || json.Unmarshal(meta.OwnerReferences[0], &owner) != nil ||
		owner.APIVersion != cnpgServerCertificateVersion || owner.Kind != "Certificate" || owner.Name != certificate.Name || owner.UID != certificate.UID ||
		meta.UID == certificate.UID || meta.Annotations["cert-manager.io/certificate-name"] != certificate.Name ||
		meta.Annotations["cert-manager.io/certificate-revision"] != revision ||
		json.Unmarshal(request.Material["spec"], &spec) != nil || spec.IsCA || spec.IssuerRef != issuer ||
		spec.Username != writer.Username || spec.UID != writer.UID || !cnpgServerSameValues(spec.Usages, cnpgMigrationCertificateUsages) ||
		json.Unmarshal(request.Status, &status) != nil || !status.ready(meta.Generation, true) {
		return nil, dborderowner.ErrDenied
	}
	block, tail := pem.Decode(spec.Request)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return nil, dborderowner.ErrDenied
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.String() != "CN="+commonName ||
		len(csr.DNSNames)+len(csr.EmailAddresses)+len(csr.URIs)+len(csr.IPAddresses) != 0 {
		return nil, dborderowner.ErrDenied
	}
	chain := bytes.TrimSpace(status.Certificate)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	var leaf *x509.Certificate
	for len(chain) != 0 {
		block, tail := pem.Decode(chain)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.HasPrefix(chain, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, dborderowner.ErrDenied
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, dborderowner.ErrDenied
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		chain = bytes.TrimSpace(tail)
	}
	if leaf == nil || leaf.IsCA || !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		leaf.Subject.String() != "CN="+commonName || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.URIs)+len(leaf.IPAddresses) != 0 {
		return nil, dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, dborderowner.ErrDenied
	}
	return leaf, nil
}

// ReadMigrationSecretMetadata examines only the named client Secret in the
// trusted metadata authority. Its credential is scoped to this exact order.
func (r *CNPGQualificationProfileReader) ReadMigrationSecretMetadata(ctx context.Context, query CNPGMigrationSecretQuery,
	credentials func(context.Context) (string, error),
) (dbordereffect.CNPGMaterialRevision, error) {
	var empty dbordereffect.CNPGMaterialRevision
	if r == nil || r.config.ServerCA == nil || ctx == nil || ctx.Err() != nil || query.Namespace != r.config.Namespace ||
		!jwsv1.ValidJTI(query.CertificateUID) || query.Revision <= 0 || credentials == nil {
		return empty, dborderowner.ErrDenied
	}
	profile, err := r.Read(ctx)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	targets, err := dbordereffect.CNPGMigrationOrderTargets(profile, query.Order)
	if err != nil || !profile.MigrationBootstrap || (query.Target != targets.Broker && query.Target != targets.Replication) {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	token, err := credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > 16<<10 || !qualificationToken.MatchString(token) {
		return empty, dborderowner.ErrUnavailable
	}
	const accept = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
	resource := qualificationResource{"v1", "Secret", "secrets", query.Namespace.Namespace, query.Target.Name, ""}
	observed, err := r.readAs(ctx, token, resource, accept, "meta.k8s.io/v1", "PartialObjectMetadata")
	if err != nil {
		return empty, err
	}
	meta := observed.Metadata
	if len(observed.Material) != 0 || len(observed.Status) != 0 || meta.ResourceVersion == "0" ||
		meta.Annotations["cert-manager.io/certificate-name"] != query.Target.Name ||
		meta.Annotations["cert-manager.io/issuer-name"] != query.Target.IssuerName ||
		meta.Annotations["cert-manager.io/issuer-kind"] != "Issuer" ||
		meta.Annotations["cert-manager.io/issuer-group"] != "cert-manager.io" || len(meta.OwnerReferences) > 1 {
		return empty, dborderowner.ErrDenied
	}
	if len(meta.OwnerReferences) == 1 {
		var owner struct{ APIVersion, Kind, Name, UID string }
		if json.Unmarshal(meta.OwnerReferences[0], &owner) != nil || owner.APIVersion != cnpgServerCertificateVersion ||
			owner.Kind != "Certificate" || owner.Name != query.Target.Name || owner.UID != query.CertificateUID {
			return empty, dborderowner.ErrDenied
		}
	}
	return cnpgServerResourceRevision(observed), nil
}
