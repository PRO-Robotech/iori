// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgKindTenantCAName     = "iori-cnpg-server-ca"
	cnpgKindTenantCAPath     = "/api/v1/namespaces/prt-cnpg/secrets/" + cnpgKindTenantCAName
	cnpgKindTenantIssuerPath = "/apis/cert-manager.io/v1/namespaces/prt-cnpg/issuers/" + tenantCertificateIssuer
)

type cnpgKindTenantPKI struct{ ca, issuerSpec [sha256.Size]byte }

func loadCNPGKindTenantPKI(path string) (cnpgKindTenantPKI, error) {
	var pins struct {
		CA         string `json:"caSha256"`
		IssuerSpec string `json:"issuerSpecSha256"`
	}
	raw, err := readMaterial(path, 1024, false)
	if err != nil {
		return cnpgKindTenantPKI{}, err
	}
	if err := decodeStrictJSON(raw, &pins, "CNPG tenant PKI readiness"); err != nil {
		return cnpgKindTenantPKI{}, err
	}
	result := cnpgKindTenantPKI{ca: cnpgAuditSHA256(pins.CA), issuerSpec: cnpgAuditSHA256(pins.IssuerSpec)}
	if result.ca == ([sha256.Size]byte{}) || result.issuerSpec == ([sha256.Size]byte{}) {
		return cnpgKindTenantPKI{}, dborderowner.ErrInvalid
	}
	return result, nil
}

type cnpgKindTenantObjectMeta struct {
	cnpgKindObjectMeta
	Generation      int64
	Labels          map[string]string
	OwnerReferences []json.RawMessage
	Finalizers      []string
}

func (m cnpgKindTenantObjectMeta) valid(name string) bool {
	return m.Name == name && m.Namespace == databaseInfrastructureNamespace && jwsv1.ValidJTI(m.UID) &&
		m.ResourceVersion != "" && m.ResourceVersion != "0" && m.DeletionTimestamp == nil && len(m.OwnerReferences) == 0
}

func (a *cnpgAuditCutAuthority) tenantPKIReady() bool {
	return a.kind == nil || (a.publication != nil && a.publication.tenantPKI.Load().fresh())
}

// The publication controller confirms the public CA from OpenBao and the
// cert-manager Issuer before marking the CNPG release ready for Iori's
// Helm lookups.
func (k *cnpgKindAuditPeer) tenantPKIReady(ctx context.Context, pins cnpgKindTenantPKI) bool {
	ca, err := k.get(ctx, cnpgKindTenantCAPath, false)
	if err != nil {
		return false
	}
	defer clear(ca)
	if !validCNPGTenantCA(ca, pins.ca) || ctx.Err() != nil {
		return false
	}
	issuer, err := k.get(ctx, cnpgKindTenantIssuerPath, false)
	return err == nil && validCNPGTenantIssuer(issuer, pins.issuerSpec) && ctx.Err() == nil
}

func validCNPGTenantCA(raw []byte, pin [sha256.Size]byte) bool {
	var ca struct {
		APIVersion, Kind, Type string
		Metadata               cnpgKindTenantObjectMeta
		Immutable              bool
		Data                   map[string][]byte
	}
	defer func() {
		for _, value := range ca.Data {
			clear(value)
		}
	}()
	return json.Unmarshal(raw, &ca) == nil && ca.APIVersion == "v1" && ca.Kind == "Secret" && ca.Type == "Opaque" && ca.Immutable &&
		ca.Metadata.valid(cnpgKindTenantCAName) && len(ca.Metadata.Finalizers) == 0 && len(ca.Metadata.Labels) == 1 &&
		ca.Metadata.Labels["app.kubernetes.io/managed-by"] == "openbao-platform-controller" && len(ca.Data) == 1 &&
		len(ca.Data["ca.crt"]) != 0 && sha256.Sum256(ca.Data["ca.crt"]) == pin
}

func validCNPGTenantIssuer(raw []byte, pin [sha256.Size]byte) bool {
	var issuer struct {
		APIVersion, Kind string
		Metadata         cnpgKindTenantObjectMeta
		Spec             map[string]any
		Status           struct {
			Conditions []struct {
				Type, Status       string
				ObservedGeneration int64
			}
		}
	}
	if json.Unmarshal(raw, &issuer) != nil || issuer.APIVersion != "cert-manager.io/v1" || issuer.Kind != "Issuer" ||
		!issuer.Metadata.valid(tenantCertificateIssuer) || issuer.Metadata.Generation <= 0 ||
		issuer.Metadata.Annotations["meta.helm.sh/release-name"] != "cnpg" ||
		issuer.Metadata.Annotations["meta.helm.sh/release-namespace"] != databaseInfrastructureNamespace {
		return false
	}
	spec, err := json.Marshal(issuer.Spec)
	if err != nil || sha256.Sum256(spec) != pin {
		return false
	}
	ready := false
	for _, condition := range issuer.Status.Conditions {
		if condition.Type == "Ready" {
			if ready || condition.Status != "True" || condition.ObservedGeneration != issuer.Metadata.Generation {
				return false
			}
			ready = true
		}
	}
	return ready
}
