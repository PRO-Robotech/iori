// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	tenantCertificateIssuer = "bao-iori-cnpg-tenant-server"
	tenantCertificatePath   = "/apis/cert-manager.io/v1/namespaces/prt-cnpg/certificates"
	tenantCertificateOwner  = "system:serviceaccount:prt-iori:iori-controller"
)

// Install this step after the writer's projected identity and namespace
// checker have been bound. The subsequent independent qualification reads
// the actual CSR, certificate chain and TLS Secret UID. Only that verified
// order can proceed to a frozen Cluster plan.
func bindCNPGServerCertificate(c *AssignmentDatabaseCNPG, ports *dborderbridge.NativeCNPGAuthorities) error {
	profile, writer := ports.Plan.Profile, ports.Writer
	if profile.AccountCA == (dbordereffect.CNPGAccountCAEnrollment{}) {
		if c != nil && c.file.Kubernetes.ServerCA != nil {
			return dborderowner.ErrDenied
		}
		return nil
	}
	origin, err := ioriclient.NormalizeOrigin(writer.Origin)
	if err != nil || origin != writer.Origin || c == nil || c.file.Kubernetes.ServerCA == nil ||
		c.file.Kubernetes.ServerCA.IssuerName != tenantCertificateIssuer ||
		profile.AccountCA.CASecret.Name != "iori-cnpg-server-ca" || profile.Namespace != writer.Namespace ||
		writer.Namespace.Namespace != databaseInfrastructureNamespace || writer.Writer != profile.Writer ||
		writer.Writer.Username != tenantCertificateOwner || !jwsv1.ValidJTI(writer.Writer.UID) ||
		writer.RootCAs == nil || writer.Credentials == nil || writer.VerifyNamespace == nil ||
		writer.Timeout <= 0 || writer.Timeout > 30*time.Second || ports.PrepareQualification == nil {
		return dborderowner.ErrDenied
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(writer.CAFile, writer.RootCAs, writer.ServerSPKISHA256)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: transport, Timeout: writer.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var migrationReader *dborderbridge.CNPGQualificationProfileReader
	if profile.MigrationBootstrap {
		migrationReader, err = c.qualificationReader(profile.Namespace)
		if err != nil {
			return err
		}
	}
	next := ports.PrepareQualification
	ports.PrepareQualification = func(ctx context.Context, order dborderowner.EffectOrder) error {
		if migrationReader != nil {
			if err := migrationReader.ConfirmMigrationInstallation(ctx); err != nil {
				return err
			}
		}
		trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
		if err != nil {
			return err
		}
		if err := ensureCNPGServerCertificate(ctx, client, writer, trust); err != nil {
			return err
		}
		if migrationReader != nil {
			targets, err := dbordereffect.CNPGMigrationOrderTargets(profile, order)
			if err != nil {
				return err
			}
			for _, target := range []dbordereffect.CNPGMigrationClientTarget{targets.Replication, targets.Broker} {
				if err := ensureCNPGTenantCertificate(ctx, client, writer, target.Name, cnpgMigrationCertificateSpec(target)); err != nil {
					return err
				}
			}
		}
		return next(ctx, order)
	}
	return nil
}

func cnpgServerCertificateSpec(trust dbordereffect.CNPGAccountServerTrust) map[string]any {
	return map[string]any{
		"secretName":     trust.TLSSecret.Name,
		"secretTemplate": map[string]any{"labels": map[string]string{"cnpg.io/reload": "true"}},
		"issuerRef":      map[string]string{"name": tenantCertificateIssuer, "kind": "Issuer", "group": "cert-manager.io"},
		"dnsNames":       []string{trust.ServerDNS},
		"duration":       "24h", "renewBefore": "8h",
		"privateKey": map[string]any{"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"},
		"usages":     []string{"digital signature", "server auth"},
	}
}

func cnpgMigrationCertificateSpec(target dbordereffect.CNPGMigrationClientTarget) map[string]any {
	spec := cnpgServerCertificateSpec(dbordereffect.CNPGAccountServerTrust{TLSSecret: dbordereffect.CNPGMaterialItem{Name: target.Name}})
	delete(spec, "dnsNames")
	spec["commonName"] = target.CommonName
	spec["issuerRef"] = map[string]string{"name": target.IssuerName, "kind": "Issuer", "group": "cert-manager.io"}
	spec["usages"] = []string{"digital signature", "client auth"}
	return spec
}

func ensureCNPGServerCertificate(ctx context.Context, client *http.Client, cfg dbordereffect.CNPGCreateClientConfig,
	trust dbordereffect.CNPGAccountServerTrust,
) error {
	return ensureCNPGTenantCertificate(ctx, client, cfg, trust.TLSSecret.Name, cnpgServerCertificateSpec(trust))
}

// Only a definitive named NotFound authorizes a single POST. Never update,
// replace, or delete a different object. A concurrent create or lost response
// is resolved by exactly the same named read as the normal case.
func ensureCNPGTenantCertificate(ctx context.Context, client *http.Client, cfg dbordereffect.CNPGCreateClientConfig,
	name string, settings map[string]any,
) error {
	spec, err := json.Marshal(settings)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	resource := tenantCertificatePath + "/" + name
	read := func() error {
		status, raw, err := cnpgCertificateExchange(ctx, client, cfg, resource, nil)
		if err != nil {
			return err
		}
		if status == http.StatusNotFound {
			var missing struct {
				APIVersion, Kind, Reason string
				Code                     int
				Details                  struct{ Name, Group, Kind string }
			}
			if json.Unmarshal(raw, &missing) == nil && missing.APIVersion == "v1" && missing.Kind == "Status" &&
				missing.Reason == "NotFound" && missing.Code == 404 && missing.Details.Name == name &&
				missing.Details.Group == "cert-manager.io" && missing.Details.Kind == "certificates" {
				return dborderowner.ErrNotFound
			}
			return dborderowner.ErrUnavailable
		}
		if status != http.StatusOK {
			return dborderowner.ErrUnavailable
		}
		return verifyCNPGTenantCertificate(raw, name, spec)
	}
	if err := read(); !errors.Is(err, dborderowner.ErrNotFound) {
		return err
	}
	body, err := json.Marshal(map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate",
		"metadata": map[string]any{"namespace": cfg.Namespace.Namespace, "name": name,
			"labels": map[string]string{"app.kubernetes.io/managed-by": "iori-controller"}},
		"spec": json.RawMessage(spec)})
	if err != nil {
		return dborderowner.ErrInvalid
	}
	status, _, err := cnpgCertificateExchange(ctx, client, cfg, tenantCertificatePath, body)
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if status != 0 && status != http.StatusCreated && status != http.StatusConflict && status < 500 {
		if status == http.StatusTooManyRequests || status == http.StatusRequestTimeout {
			return dborderowner.ErrUnavailable
		}
		return dborderowner.ErrDenied
	}
	if errors.Is(err, dborderowner.ErrDenied) {
		return err
	}
	if err = read(); errors.Is(err, dborderowner.ErrNotFound) {
		return dborderowner.ErrUnavailable
	}
	return err
}

func cnpgCertificateExchange(ctx context.Context, client *http.Client, cfg dbordereffect.CNPGCreateClientConfig, path string, body []byte) (int, []byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return 0, nil, dborderowner.ErrUnavailable
	}
	if err := cfg.VerifyNamespace(ctx, cfg.Namespace); err != nil {
		return 0, nil, dborderowner.ErrDenied
	}
	token, err := cfg.Credentials(ctx, cfg.Namespace, cfg.Writer)
	if err != nil || !installationProjectedJWT.MatchString(token) || len(token) > 16<<10 || ctx.Err() != nil {
		return 0, nil, dborderowner.ErrUnavailable
	}
	method := http.MethodGet
	if len(body) != 0 {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.Origin+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, dborderowner.ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, dborderowner.ErrUnavailable
	}
	defer res.Body.Close()
	if len(body) != 0 {
		return res.StatusCode, nil, nil
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 {
		return res.StatusCode, nil, dborderowner.ErrUnavailable
	}
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return res.StatusCode, nil, dborderowner.ErrUnavailable
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return res.StatusCode, nil, dborderowner.ErrDenied
	}
	return res.StatusCode, canonical, nil
}

func verifyCNPGTenantCertificate(raw []byte, name string, spec []byte) error {
	var live struct {
		APIVersion, Kind string
		Metadata         struct {
			Name, Namespace, UID, ResourceVersion, GenerateName string
			Generation                                          int64
			DeletionTimestamp                                   json.RawMessage
			OwnerReferences, Finalizers                         []json.RawMessage
			Labels, Annotations                                 map[string]string
		}
		Spec   json.RawMessage
		Status struct {
			Revision   int64
			NotAfter   time.Time
			Conditions []struct {
				Type, Status       string
				ObservedGeneration int64
			}
		}
	}
	want, err := jcs.Transform(spec)
	if err != nil || json.Unmarshal(raw, &live) != nil {
		return dborderowner.ErrDenied
	}
	m := live.Metadata
	if live.APIVersion != "cert-manager.io/v1" || live.Kind != "Certificate" || m.Name != name || m.Namespace != databaseInfrastructureNamespace ||
		!jwsv1.ValidJTI(m.UID) || m.ResourceVersion == "" || m.ResourceVersion == "0" || m.Generation != 1 || m.GenerateName != "" ||
		len(m.DeletionTimestamp)+len(m.OwnerReferences)+len(m.Finalizers)+len(m.Annotations) != 0 ||
		len(m.Labels) != 1 || m.Labels["app.kubernetes.io/managed-by"] != "iori-controller" ||
		!bytes.Equal(want, live.Spec) {
		return dborderowner.ErrDenied
	}
	ready := false
	for _, condition := range live.Status.Conditions {
		switch condition.Type {
		case "Ready":
			if ready || condition.Status != "True" || condition.ObservedGeneration != m.Generation {
				return dborderowner.ErrUnavailable
			}
			ready = true
		case "Issuing":
			if condition.Status != "False" {
				return dborderowner.ErrUnavailable
			}
		}
	}
	if !ready || live.Status.Revision < 1 || !live.Status.NotAfter.After(time.Now()) {
		return dborderowner.ErrUnavailable
	}
	return nil
}
