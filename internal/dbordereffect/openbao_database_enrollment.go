// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const databaseEnrollmentCertMount = databaseidentity.OpenBaoBindingAuthMount
const databaseEnrollmentCertMountPath = "sys/mounts/auth/" + databaseEnrollmentCertMount

// DatabaseEnrollmentParentNamespace isolates delegation for tenant database
// enrollment from the root namespace, PKI and ordinary application settings.
const DatabaseEnrollmentParentNamespace = databaseidentity.OpenBaoParentNamespace

// OpenBaoDatabaseEnrollmentConfig pins the installed certificate identity and
// obtains the accessor of its current provisioner token inside that namespace.
// An accessor identifies a session without granting use of its token. The
// installer must keep the provisioner token and certificate private key.
type OpenBaoDatabaseEnrollmentConfig struct {
	CertificateSPKISHA256 [sha256.Size]byte
	AuthMountAccessor     string
	EntityID              string
	ProvisionerAccessor   func(context.Context, OpenBaoProviderEnrollmentQuery) (string, error)
}

// OpenBaoDatabaseEnrollmentNames binds native administrative names to one
// Environment and one incarnation of its enrollment. The namespace is shared
// by its primary and binding mounts as required by workload delivery.
type OpenBaoDatabaseEnrollmentNames struct {
	Namespace   string
	Provisioner string
	OrderPrefix string
}

func DatabaseEnrollmentNames(scope dborderowner.Scope, generation string) (OpenBaoDatabaseEnrollmentNames, error) {
	namespace := openBaoEnvironmentNamespace(scope)
	if namespace == "" || !jwsv1.ValidJTI(generation) {
		return OpenBaoDatabaseEnrollmentNames{}, dborderowner.ErrInvalid
	}
	incarnation := strings.ReplaceAll(generation, "-", "")
	return OpenBaoDatabaseEnrollmentNames{
		Namespace:   namespace,
		Provisioner: "iori-db-enrollment-" + incarnation,
		OrderPrefix: "iori-db-order-" + incarnation + "-",
	}, nil
}

// RoleNames returns the provisioner followed by the five readback
// identities in the stable enrollment receipt order.
func (n OpenBaoDatabaseEnrollmentNames) RoleNames() [6]string {
	p := n.Provisioner
	return [6]string{p, p + "-auth", p + "-role", p + "-policy", p + "-lookup", p + "-binding"}
}

func openBaoEnvironmentNamespace(scope dborderowner.Scope) string {
	a := scope.Address
	return databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
}

func openBaoScopedEnrollment(source OpenBaoAuditSource, generation string) databaseidentity.OpenBaoEnrollment {
	return databaseidentity.OpenBaoEnrollment{Generation: generation, NamespaceID: source.NamespaceID, MountAccessor: source.MountAccessor}
}

func matchesOpenBaoEnrollment(scope dborderowner.Scope, source OpenBaoAuditSource, scoped bool, pin databaseidentity.OpenBaoEnrollment) bool {
	if !scoped {
		return pin == (databaseidentity.OpenBaoEnrollment{})
	}
	return pin.Valid() && source.Vault.Namespace == openBaoEnvironmentNamespace(scope) &&
		pin.NamespaceID == source.NamespaceID && pin.MountAccessor == source.MountAccessor
}

func openBaoDatabaseNamespacePath(namespace string) string {
	child, _ := strings.CutPrefix(namespace, databaseidentity.OpenBaoParentNamespace+"/")
	return "sys/namespaces/" + child
}

func openBaoDatabaseNamespacePins(data map[string]any, namespace string) (generation, id string) {
	metadata, _ := data["custom_metadata"].(map[string]any)
	generation, _ = metadata["iori_database_generation"].(string)
	id, _ = data["id"].(string)
	if !openBaoAuditNamespacePath(data["path"], namespace) || data["locked"] != false || data["tainted"] != false ||
		!jwsv1.ValidJTI(generation) || !jwsv1.ValidID(id) || id == "root" {
		return "", ""
	}
	return generation, id
}

func (n OpenBaoDatabaseEnrollmentNames) certRolePath() string {
	return "auth/" + databaseEnrollmentCertMount + "/certs/" + n.Provisioner
}

func (n OpenBaoDatabaseEnrollmentNames) policyPath() string {
	return "sys/policies/acl/" + n.Provisioner
}

// OrderName derives the native role and ACL name from the published source
// identity. The role and ACL use independent API paths in OpenBao.
func (n OpenBaoDatabaseEnrollmentNames) OrderName(sourceID string) (string, error) {
	name := n.OrderPrefix + sourceID
	if !bindingSourceID.MatchString(sourceID) || n.OrderPrefix == "" || !openBaoNativeName.MatchString(name) {
		return "", dborderowner.ErrInvalid
	}
	return name, nil
}

// OrderControlPaths are used only by the installation authority inside the
// isolated Environment namespace. They are native control API paths.
func (n OpenBaoDatabaseEnrollmentNames) OrderControlPaths() [2]string {
	return [2]string{"auth/token/roles/" + n.OrderPrefix + "*", "sys/policies/acl/" + n.OrderPrefix + "*"}
}

// confirmDatabaseEnrollment reads the installed authority and its actual
// session. The per-order policy namespace is safe only inside the distinct
// Environment namespace. Keep the ordinary effect gate and literal one-use
// binding token verification on the order path.
func (p *OpenBaoProviderProbe) confirmDatabaseEnrollment(ctx context.Context, query OpenBaoProviderEnrollmentQuery,
	config OpenBaoDatabaseEnrollmentConfig,
) (OpenBaoProviderEnrollmentObservation, error) {
	var none OpenBaoProviderEnrollmentObservation
	names, err := DatabaseEnrollmentNames(query.Scope, query.Generation)
	if err != nil || query != p.query || query.Audit.Vault.Namespace != names.Namespace || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	accessor, err := config.ProvisionerAccessor(ctx, query)
	if err != nil || ctx.Err() != nil || len(accessor) > 128 || !openBaoBindingToken.MatchString(accessor) {
		return none, dborderowner.ErrUnavailable
	}
	authMount, err := p.credential(ctx, databaseEnrollmentCertMountPath, names.Namespace)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	mount := p.mount.readNative(ctx, authMount)
	if mount["type"] != "cert" || mount["accessor"] != config.AuthMountAccessor {
		return none, dborderowner.ErrUnavailable
	}
	nativeRole, err := p.credential(ctx, names.certRolePath(), names.Namespace)
	if err != nil || nativeRole.Token == authMount.Token {
		return none, dborderowner.ErrUnavailable
	}
	certUntil := enrolledDatabaseCertificate(p.mount.readNativeMountType(ctx, nativeRole, "cert"), names, config.CertificateSPKISHA256)
	if certUntil.IsZero() {
		return none, dborderowner.ErrUnavailable
	}
	policy, err := p.credential(ctx, names.policyPath(), names.Namespace)
	if err != nil || policy.Token == authMount.Token || policy.Token == nativeRole.Token || !installedDatabaseEnrollmentPolicy(p.mount.readNative(ctx, policy), names) {
		return none, dborderowner.ErrUnavailable
	}
	lookup, err := p.credential(ctx, openBaoNativeLookup, names.Namespace)
	if err != nil || lookup.Token == authMount.Token || lookup.Token == nativeRole.Token || lookup.Token == policy.Token {
		return none, dborderowner.ErrUnavailable
	}
	beforeLookup := time.Now()
	root := p.audit.postNative(ctx, lookup, nativeOpenBaoAccessorBody{Accessor: accessor})
	expires := liveDatabaseProvisioner(root, names, accessor, config.EntityID, beforeLookup)
	until := expires
	for _, deadline := range [...]time.Time{authMount.ExpiresAt, nativeRole.ExpiresAt, policy.ExpiresAt, lookup.ExpiresAt, certUntil} {
		until = earlierOpenBaoTime(until, deadline)
	}
	now := time.Now()
	if ctx.Err() != nil || !now.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return OpenBaoProviderEnrollmentObservation{Query: query, MeasuredAt: now, ValidUntil: until}, nil
}

func enrolledDatabaseCertificate(role map[string]any, names OpenBaoDatabaseEnrollmentNames, pin [sha256.Size]byte) time.Time {
	const ttl = json.Number("30")
	const zero = json.Number("0")
	encoded, _ := role["certificate"].(string)
	block, remaining := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(remaining)) != 0 ||
		(role["name"] != nil && role["name"] != names.Provisioner) || role["token_type"] != "service" || role["token_no_default_policy"] != true ||
		!nativeOpenBaoPolicy(role["token_policies"], names.Provisioner) || role["token_period"] != zero || role["token_num_uses"] != zero ||
		role["token_ttl"] != ttl || role["token_max_ttl"] != ttl || role["token_explicit_max_ttl"] != ttl {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != pin {
		return time.Time{}
	}
	return leaf.NotAfter
}

func installedDatabaseEnrollmentPolicy(data map[string]any, names OpenBaoDatabaseEnrollmentNames) bool {
	encoded, _ := data["policy"].(string)
	parsed := jsonObject([]byte(encoded))
	paths, _ := parsed["path"].(map[string]any)
	if data["name"] != names.Provisioner || data["cas_required"] != true || len(parsed) != 1 || len(paths) != 2 {
		return false
	}
	for _, path := range names.OrderControlPaths() {
		rule, _ := paths[path].(map[string]any)
		verbs, _ := rule["capabilities"].([]any)
		if len(rule) != 1 || len(verbs) != 2 || !slices.Contains(verbs, "update") || !slices.Contains(verbs, "read") {
			return false
		}
	}
	return true
}

func liveDatabaseProvisioner(root map[string]any, names OpenBaoDatabaseEnrollmentNames, accessor, entity string, measuredAt time.Time) time.Time {
	data, _ := root["data"].(map[string]any)
	meta, _ := data["meta"].(map[string]any)
	expiry, _ := data["expire_time"].(string)
	until, err := time.Parse(time.RFC3339Nano, expiry)
	remaining, ok := nativeOpenBaoDuration(data["ttl"])
	if root["auth"] != nil || (root["mount_type"] != nil && root["mount_type"] != "token") || !emptyString(data["id"]) || data["accessor"] != accessor ||
		data["path"] != "auth/"+databaseEnrollmentCertMount+"/login" || meta["cert_name"] != names.Provisioner || data["entity_id"] != entity ||
		data["type"] != "service" || data["num_uses"] != json.Number("0") || data["explicit_max_ttl"] != json.Number("30") ||
		!openBaoAuditNamespacePath(data["namespace_path"], names.Namespace) || !nativeOpenBaoPolicy(data["policies"], names.Provisioner) ||
		!nativeOpenBaoEmptyPolicies(data["identity_policies"]) || data["external_namespace_policies"] != nil || err != nil ||
		!ok || remaining <= 0 || !time.Now().Before(until) || until.After(measuredAt.Add(maxOpenBaoBindingTTL)) {
		return time.Time{}
	}
	return earlierOpenBaoTime(until, measuredAt.Add(remaining))
}
