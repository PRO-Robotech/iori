// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const OpenBaoAuditDevicesPath = "sys/audit"

func OpenBaoEffectAuditHeaderPath() string {
	return "sys/config/auditing/request-headers/" + strings.ToLower(OpenBaoEffectRequestHeader)
}

func OpenBaoEffectAuditHeaderConfigured(data map[string]any) bool {
	header, _ := data[strings.ToLower(OpenBaoEffectRequestHeader)].(map[string]any)
	return len(data) == 1 && len(header) == 1 && header["hmac"] == true
}

// OpenBaoBindingAuditFileConfigured checks the sole declaratively enrolled
// sink. OpenBao can continue a write if any audit sink accepts the request.
func OpenBaoBindingAuditFileConfigured(data map[string]any, device, file string) bool {
	key := device + "/"
	sink, _ := data[key].(map[string]any)
	options, _ := sink["options"].(map[string]any)
	return len(data) == 1 && fields(sink, "description", "local", "options", "path", "type") &&
		sink["path"] == key && sink["local"] == false && sink["type"] == "file" &&
		len(options) == 4 && options["file_path"] == file && options["mode"] == "0600" &&
		options["log_raw"] == "false" && options["hmac_accessor"] == "true"
}

// OpenBaoBindingAuditCredentialSource supplies an independent root-namespace
// credential scoped to a single read or to one audit-hash API route.
type OpenBaoBindingAuditCredentialSource func(context.Context,
	OpenBaoBindingEnrollmentReadback, string) (OpenBaoBindingNativeRequestCredential, error)

type OpenBaoBindingAuditEnrollment struct {
	issuer     OpenBaoBindingNativeIssuerConfig
	file       string
	credential OpenBaoBindingAuditCredentialSource
	reader     OpenBaoBindingEnrollmentReader
	hasher     OpenBaoBindingNativeIssuer
}

// NewOpenBaoBindingAuditEnrollment pins the active TLS identity, scope, file
// sink and salt epoch. The installation maintains the declarative file sink
// and bootstrap header throughout a generation. Operator changes must retire
// that generation before the audit configuration changes.
func NewOpenBaoBindingAuditEnrollment(issuer OpenBaoBindingNativeIssuerConfig, file string,
	credential OpenBaoBindingAuditCredentialSource,
) (*OpenBaoBindingAuditEnrollment, error) {
	prefix := issuer.Audit.Vault.KVMount + "/data/"
	probe := workloaddelivery.Reference{Path: issuer.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if !validBindingScope(issuer.Scope) || !validOpenBaoBindingAudit(issuer.Audit) || !jwsv1.ValidJTI(issuer.Generation) ||
		!issuer.EnvironmentScoped || !matchesOpenBaoEnrollment(issuer.Scope, issuer.Audit, true, openBaoScopedEnrollment(issuer.Audit, issuer.Generation)) ||
		!strings.HasPrefix(issuer.VaultPathPrefix, prefix) || issuer.VaultPathPrefix == prefix || !validBindingCoordinate(issuer.Audit.Vault, probe) ||
		!openBaoNativeName.MatchString(issuer.AuditDevicePath) || !auditHMAC(issuer.AuditEpochHMAC) ||
		!path.IsAbs(file) || path.Clean(file) != file || file == "/" || strings.ContainsAny(file, "\x00\r\n") ||
		issuer.RootCAs == nil || issuer.RootCAs.Equal(x509.NewCertPool()) || issuer.Timeout <= 0 ||
		issuer.ServerSPKISHA256 == ([sha256.Size]byte{}) || credential == nil {
		return nil, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(issuer.Audit.Vault.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	issuer.Timeout = min(issuer.Timeout, vaultkv.MaxOperationTime)
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: issuer.RootCAs.Clone(), Timeout: issuer.Timeout})
	pin := issuer.ServerSPKISHA256
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &OpenBaoBindingAuditEnrollment{
		issuer: issuer, file: file, credential: credential,
		reader: OpenBaoBindingEnrollmentReader{origin: *origin, client: client},
		hasher: OpenBaoBindingNativeIssuer{origin: *origin, client: client},
	}, nil
}

// Confirm verifies the two native audit settings before testing the enrolled
// salt epoch. The returned deadline is bounded by the signed generation lease,
// the read and hash credentials, and the local timeout. It is not a clock or
// send-to-audit attestation.
func (a *OpenBaoBindingAuditEnrollment) Confirm(ctx context.Context, readback OpenBaoBindingEnrollmentReadback) (time.Time, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	started := time.Now()
	lease := readback.Lease
	claim := lease.Query.Claim
	intent := claim.Request.Intent
	binding := claim.Target.Binding
	if lease.Query.Source != a.issuer.Audit || claim.Target.Vault != a.issuer.Audit.Vault ||
		intent.Order.Key.Scope != a.issuer.Scope || intent.Operation != dborderowner.CreateBinding ||
		!jwsv1.ValidJTI(claim.Request.RequestID) ||
		!bindingSourceID.MatchString(binding.SourceID) || binding.LogicalVersion != "initial" ||
		binding.Reference.Path != a.issuer.VaultPathPrefix+"/"+binding.SourceID || !validBindingCoordinate(a.issuer.Audit.Vault, binding.Reference) ||
		lease.Generation != a.issuer.Generation || lease.ServerSPKISHA256 != a.issuer.ServerSPKISHA256 ||
		readback.Enrollment != openBaoScopedEnrollment(a.issuer.Audit, a.issuer.Generation) ||
		!freshMaterialRead(readback.MeasuredAt, lease.IssuedAt, started) ||
		!started.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingTTL)) {
		return time.Time{}, dborderowner.ErrDenied
	}
	names, err := DatabaseEnrollmentNames(a.issuer.Scope, a.issuer.Generation)
	if err != nil {
		return time.Time{}, dborderowner.ErrDenied
	}
	orderRole, err := names.OrderName(binding.SourceID)
	if err != nil || lease.Role != orderRole || lease.Policy != orderRole {
		return time.Time{}, dborderowner.ErrDenied
	}
	until := started.Add(min(a.issuer.Timeout, lease.ValidUntil.Sub(started)))
	proof, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if deadline, ok := proof.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	probe := OpenBaoProviderProbe{mount: a.reader}
	if !probe.active(proof) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	used := make(map[[sha256.Size]byte]bool, 3)
	credential := func(route string) (OpenBaoBindingNativeRequestCredential, error) {
		credential, err := nativeOpenBaoCredential(proof,
			func(ctx context.Context, _ OpenBaoBindingNativeEnrollment) (OpenBaoBindingNativeRequestCredential, error) {
				return a.credential(ctx, readback, route)
			}, OpenBaoBindingNativeEnrollment{}, route, "")
		if err != nil {
			return OpenBaoBindingNativeRequestCredential{}, err
		}
		digest := sha256.Sum256([]byte(credential.Token))
		if used[digest] {
			return OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
		}
		used[digest] = true
		until = earlierOpenBaoTime(until, credential.ExpiresAt)
		return credential, nil
	}

	devices, err := credential(OpenBaoAuditDevicesPath)
	if err != nil || !OpenBaoBindingAuditFileConfigured(a.reader.readNative(proof, devices), a.issuer.AuditDevicePath, a.file) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	header, err := credential(OpenBaoEffectAuditHeaderPath())
	if err != nil || !OpenBaoEffectAuditHeaderConfigured(a.reader.readNative(proof, header)) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	hash, err := credential(openBaoNativeAudit + a.issuer.AuditDevicePath)
	if err != nil || a.hasher.hashNative(proof, hash, OpenBaoBindingAuditEpochInput(a.issuer.Audit)) != a.issuer.AuditEpochHMAC ||
		proof.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}
