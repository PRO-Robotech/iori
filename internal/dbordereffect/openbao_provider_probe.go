// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoProviderEnrollmentQuery identifies the active binding installation.
// An individual order's token role and literal ACL are enrolled later, before
// issuance. The probe does not synthesize an order or mint a binding token.
type OpenBaoProviderEnrollmentQuery struct {
	Scope           dborderowner.Scope
	Class           string
	Audit           OpenBaoAuditSource
	VaultPathPrefix string
	Generation      string
	ServerSPKI      [sha256.Size]byte
}

type OpenBaoProviderEnrollmentObservation struct {
	Query      OpenBaoProviderEnrollmentQuery
	MeasuredAt time.Time
	ValidUntil time.Time
}

type OpenBaoProviderProbeAuthorities struct {
	// Credential supplies independent short-lived credentials for one exact
	// native route. Mount metadata is read in its installed namespace. Audit
	// hashing uses the root namespace and a different token.
	Credential func(context.Context, OpenBaoProviderEnrollmentQuery, string, string) (OpenBaoBindingNativeRequestCredential, error)
	// DatabaseEnrollment performs native readback for a dedicated Environment
	// namespace. Use it when the provisioner's current accessor is available.
	DatabaseEnrollment *OpenBaoDatabaseEnrollmentConfig
	// ConfirmEnrollment obtains current evidence from the installation's
	// trusted authority for configuring per-order roles and ACLs. It must
	// confirm that the active generation can enroll this class and scope.
	// Mount and audit availability alone cannot make that determination.
	ConfirmEnrollment func(context.Context, OpenBaoProviderEnrollmentQuery) (OpenBaoProviderEnrollmentObservation, error)
}

type OpenBaoProviderProbe struct {
	query       OpenBaoProviderEnrollmentQuery
	authorities OpenBaoProviderProbeAuthorities
	clock       OpenBaoBroker
	mount       OpenBaoBindingEnrollmentReader
	audit       OpenBaoBindingNativeIssuer
}

func NewOpenBaoProviderProbe(broker OpenBaoBrokerConfig, issuer OpenBaoBindingNativeIssuerConfig,
	enrollment OpenBaoBindingEnrollmentReaderConfig, authorities OpenBaoProviderProbeAuthorities,
) (*OpenBaoProviderProbe, error) {
	if !validBindingScope(broker.Scope) || !broker.AuditClock.valid(broker.Vault) || broker.AttestAuditClock == nil ||
		issuer.Scope != broker.Scope || enrollment.Scope != broker.Scope || issuer.Audit != broker.AuditClock.Source ||
		enrollment.Audit != issuer.Audit || issuer.VaultPathPrefix != broker.VaultPathPrefix || enrollment.VaultPathPrefix != broker.VaultPathPrefix ||
		issuer.ServerSPKISHA256 != broker.ServerSPKISHA256 || enrollment.ServerSPKISHA256 != broker.ServerSPKISHA256 ||
		broker.ServerSPKISHA256 == ([sha256.Size]byte{}) || !jwsv1.ValidJTI(enrollment.Generation) ||
		!strings.HasPrefix(broker.VaultPathPrefix, broker.Vault.KVMount+"/data/") || broker.VaultPathPrefix == broker.Vault.KVMount+"/data/" ||
		!openBaoNativeName.MatchString(issuer.AuditDevicePath) || !auditHMAC(issuer.AuditEpochHMAC) ||
		broker.RootCAs == nil || broker.RootCAs.Equal(x509.NewCertPool()) || broker.Timeout <= 0 ||
		authorities.Credential == nil || (authorities.ConfirmEnrollment == nil) == (authorities.DatabaseEnrollment == nil) {
		return nil, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(broker.Vault.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	broker.Timeout = min(broker.Timeout, vaultkv.MaxOperationTime)
	broker.RootCAs = broker.RootCAs.Clone()
	client := openBaoBindingClient(broker)
	sum := broker.ServerSPKISHA256
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(connection tls.ConnectionState) error {
		if len(connection.VerifiedChains) == 0 || len(connection.PeerCertificates) == 0 ||
			sha256.Sum256(connection.PeerCertificates[0].RawSubjectPublicKeyInfo) != sum {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	probe := &OpenBaoProviderProbe{
		query: OpenBaoProviderEnrollmentQuery{Scope: broker.Scope, Class: spec.DatabaseClassPostgresSmall,
			Audit: issuer.Audit, VaultPathPrefix: broker.VaultPathPrefix, Generation: enrollment.Generation, ServerSPKI: sum},
		authorities: authorities, clock: OpenBaoBroker{config: broker},
		mount: OpenBaoBindingEnrollmentReader{origin: *origin, client: client},
		audit: OpenBaoBindingNativeIssuer{config: issuer, origin: *origin, client: client},
	}
	if authorities.DatabaseEnrollment != nil {
		config := *authorities.DatabaseEnrollment
		names, err := DatabaseEnrollmentNames(broker.Scope, enrollment.Generation)
		if err != nil || broker.Vault.Namespace != names.Namespace || config.ProvisionerAccessor == nil ||
			!strings.HasPrefix(config.AuthMountAccessor, "auth_cert_") || !jwsv1.ValidID(config.AuthMountAccessor) ||
			!jwsv1.ValidID(config.EntityID) || config.EntityID == "00000000-0000-0000-0000-000000000000" ||
			config.CertificateSPKISHA256 == ([sha256.Size]byte{}) {
			return nil, dborderowner.ErrInvalid
		}
		probe.authorities.ConfirmEnrollment = func(ctx context.Context, query OpenBaoProviderEnrollmentQuery) (OpenBaoProviderEnrollmentObservation, error) {
			return probe.confirmDatabaseEnrollment(ctx, query, config)
		}
		probe.authorities.DatabaseEnrollment = nil
	}
	return probe, nil
}

// Confirm reads only the active server health and KV mount configuration,
// then hashes a fixed, non-secret audit-epoch value. It never reads KV data.
func (p *OpenBaoProviderProbe) Confirm(ctx context.Context) (time.Time, error) {
	if p == nil || p.mount.client == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, p.clock.config.Timeout)
	defer cancel()
	started := time.Now()
	enrolled, err := p.authorities.ConfirmEnrollment(ctx, p.query)
	now := time.Now()
	if err != nil || enrolled.Query != p.query || !freshMaterialRead(enrolled.MeasuredAt, started, now) ||
		!now.Before(enrolled.ValidUntil) || enrolled.ValidUntil.After(enrolled.MeasuredAt.Add(maxOpenBaoBindingTTL)) || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, expire := context.WithDeadline(ctx, enrolled.ValidUntil)
	defer expire()
	if !p.active(ctx) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	mount, err := p.credential(ctx, "sys/mounts/"+p.query.Audit.Vault.KVMount, p.query.Audit.Vault.Namespace)
	if err != nil || !matchesOpenBaoEnrollmentMount(p.mount.readNative(ctx, mount), p.query.Audit) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	audit, err := p.credential(ctx, openBaoNativeAudit+p.audit.config.AuditDevicePath, "")
	if err != nil || audit.Token == mount.Token ||
		p.audit.hashNative(ctx, audit, OpenBaoBindingAuditEpochInput(p.query.Audit)) != p.audit.config.AuditEpochHMAC {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	clock, err := p.clock.auditClockDeadline(ctx)
	until := earlierOpenBaoTime(earlierOpenBaoTime(clock, enrolled.ValidUntil), earlierOpenBaoTime(mount.ExpiresAt, audit.ExpiresAt))
	if err != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

func (p *OpenBaoProviderProbe) credential(ctx context.Context, path, namespace string) (OpenBaoBindingNativeRequestCredential, error) {
	return nativeOpenBaoCredential(ctx, func(ctx context.Context, _ OpenBaoBindingNativeEnrollment) (OpenBaoBindingNativeRequestCredential, error) {
		return p.authorities.Credential(ctx, p.query, path, namespace)
	}, OpenBaoBindingNativeEnrollment{}, path, namespace)
}

func (p *OpenBaoProviderProbe) active(ctx context.Context) bool {
	endpoint := p.mount.origin
	endpoint.Path = "/v1/sys/health"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return false
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := p.mount.client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoBindingResponse {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoBindingResponse+1))
	if err != nil || len(raw) > maxOpenBaoBindingResponse || ctx.Err() != nil {
		return false
	}
	health := jsonObject(raw)
	return health["initialized"] == true && health["sealed"] == false && health["standby"] == false &&
		(health["performance_standby"] == nil || health["performance_standby"] == false)
}
