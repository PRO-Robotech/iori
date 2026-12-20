// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	databasePrimaryMount = "iori-kv"
	databaseBindingMount = "iori-d5-kv"
	databaseCertMount    = "iori-d5-cert"
)

// DatabaseEnrollmentDesired identifies the exact Environment enrollment.
type DatabaseEnrollmentDesired struct {
	Scope        dborderowner.Scope
	Generation   string
	Certificates DatabaseEnrollmentCertificates
}

// DatabaseEnrollmentCertificates carries the six distinct public client leaves.
type DatabaseEnrollmentCertificates struct {
	Provisioner, AuthMountRead, RoleRead, PolicyRead, AccessorLookup, BindingMountRead string
}

// DatabaseEnrollmentReceipt identifies the verified configuration. It carries
// public identifiers and pins. Certificate private keys and active credentials
// remain with the components that own them.
type DatabaseEnrollmentReceipt struct {
	Version           int                          `json:"version"`
	Scope             dborderowner.Scope           `json:"scope"`
	Generation        string                       `json:"generation"`
	Namespace         string                       `json:"namespace"`
	NamespaceID       string                       `json:"namespaceId"`
	PrimaryMount      string                       `json:"primaryMount"`
	PrimaryAccessor   string                       `json:"primaryAccessor"`
	BindingMount      string                       `json:"bindingMount"`
	BindingAccessor   string                       `json:"bindingAccessor"`
	AuthMount         string                       `json:"authMount"`
	AuthMountAccessor string                       `json:"authMountAccessor"`
	OrderPrefix       string                       `json:"orderPrefix"`
	IssuerSPKI        string                       `json:"issuerSpkiSha256"`
	PlanSHA256        string                       `json:"planSha256"`
	Identities        []DatabaseEnrollmentIdentity `json:"identities"`
}

type DatabaseEnrollmentIdentity struct {
	Role       string `json:"role"`
	Policy     string `json:"policy"`
	EntityID   string `json:"entityId"`
	SPKISHA256 string `json:"spkiSha256"`
}

type databaseEnrollmentRole struct {
	name, certificate, spki string
	paths                   map[string]any
}

type databaseEnrollmentClient struct {
	baoClient
	checkWrite func(context.Context) (time.Time, error)
}

func (b databaseEnrollmentClient) write(ctx context.Context, path, token string, body []byte) error {
	if b.checkWrite != nil {
		deadline, err := b.checkWrite(ctx)
		if err != nil {
			return err
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if err := databaseEnrollmentContextErr(ctx); err != nil {
		return err
	}
	if err := b.call(ctx, http.MethodPost, path, token, body, nil); err != nil {
		return err
	}
	return databaseEnrollmentContextErr(ctx)
}

const databaseEnrollmentIssuerPath = "pki-" + kindD5BindingClientCA + "/cert/ca"

// provisionDatabaseCertificateEnrollment retains the isolated bootstrap fixture
// entry point. Runtime uses its own Kubernetes-auth session.
func (b baoClient) provisionDatabaseCertificateEnrollment(ctx context.Context, bootstrapToken string, anchors map[string]string,
	input DatabaseEnrollmentDesired,
) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	if ctx == nil || ctx.Err() != nil || bootstrapToken == "" {
		return none, errors.New("missing OpenBao database enrollment authority")
	}
	names, err := dbordereffect.DatabaseEnrollmentNames(input.Scope, input.Generation)
	if err != nil {
		return none, err
	}
	issuer := databaseEnrollmentIssuer(anchors)
	if issuer == nil {
		return none, errors.New("invalid native D5 certificate issuer")
	}
	if err := b.confirmDatabaseEnrollmentIssuer(ctx, bootstrapToken, issuer); err != nil {
		return none, err
	}
	return (databaseEnrollmentClient{baoClient: b}).provision(ctx, bootstrapToken, bootstrapToken, input, names, issuer)
}

func (b baoClient) confirmDatabaseEnrollmentIssuer(ctx context.Context, token string, issuer *x509.Certificate) error {
	liveIssuer, err := b.readDatabaseEnrollmentRecord(ctx, token, databaseEnrollmentIssuerPath)
	currentCA, _ := liveIssuer["certificate"].(string)
	if err != nil || !sameKindPKICert(currentCA, issuer) {
		return errors.Join(errors.New("could not corroborate the native D5 issuer on the active OpenBao"), err)
	}
	return nil
}

func databaseEnrollmentNamespacePath(namespace string) string {
	parent, child, nested := strings.Cut(namespace, "/")
	if nested {
		return parent + "/sys/namespaces/" + child
	}
	return "sys/namespaces/" + namespace
}

func (b databaseEnrollmentClient) provision(ctx context.Context, reader, writer string, input DatabaseEnrollmentDesired,
	names dbordereffect.OpenBaoDatabaseEnrollmentNames, issuer *x509.Certificate,
) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	roles, err := databaseEnrollmentRoles(names, input.Certificates, issuer)
	if err != nil {
		return none, err
	}
	issuerSPKI := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	manifest := make([]DatabaseEnrollmentIdentity, 0, len(roles))
	type rolePlan struct {
		Name        string            `json:"name"`
		Certificate [sha256.Size]byte `json:"certificateSha256"`
		Paths       map[string]any    `json:"paths"`
	}
	plan := make([]rolePlan, 0, len(roles))
	for _, role := range roles {
		manifest = append(manifest, DatabaseEnrollmentIdentity{Role: role.name, Policy: role.name, SPKISHA256: role.spki})
		plan = append(plan, rolePlan{Name: role.name, Certificate: sha256.Sum256(decodeKindPKIPEM(role.certificate, "CERTIFICATE")), Paths: role.paths})
	}
	document, err := json.Marshal(plan)
	if err != nil {
		return none, errors.New("could not encode OpenBao database enrollment pins")
	}
	manifestHash := sha256.Sum256(append([]byte("iori/database/openbao/initial-enrollment/v1\x00"), document...))
	planDigest := hex.EncodeToString(manifestHash[:])
	labels := map[string]string{"iori_database_generation": input.Generation, "iori_database_plan_sha256": planDigest,
		"iori_database_issuer_sha256": hex.EncodeToString(issuerSPKI[:])}
	namespacePath := databaseEnrollmentNamespacePath(names.Namespace)
	checkNamespace := func(data map[string]any) bool {
		id, _ := data["id"].(string)
		got, _ := data["custom_metadata"].(map[string]any)
		return jwsv1.ValidID(id) && id != "root" && data["path"] == names.Namespace+"/" && data["locked"] == false && data["tainted"] == false &&
			exactDatabaseMetadata(got, labels)
	}
	namespace, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, namespacePath, namespacePath,
		map[string]any{"custom_metadata": labels}, checkNamespace)
	if err != nil {
		return none, err
	}
	base := names.Namespace + "/"
	primaryAccessor, err := b.ensureDatabaseEnrollmentMount(ctx, reader, writer, base, databasePrimaryMount)
	if err != nil {
		return none, err
	}
	bindingAccessor, err := b.ensureDatabaseEnrollmentMount(ctx, reader, writer, base, databaseBindingMount)
	if err != nil || primaryAccessor == bindingAccessor {
		return none, errors.New("could not confirm distinct OpenBao database and primary mounts")
	}
	auth, err := b.ensureDatabaseEnrollmentInventoryEntry(ctx, reader, writer, base+"sys/auth", databaseCertMount+"/",
		base+"sys/auth/"+databaseCertMount, map[string]any{"type": "cert", "local": false, "config": map[string]any{
			"case_sensitive_alias": true, "token_type": "service", "default_lease_ttl": "30s", "max_lease_ttl": "30s",
		}}, func(data map[string]any) bool {
			return databaseEnrollmentMountAccessor(data, "cert", "auth_cert_") != ""
		})
	if err != nil {
		return none, err
	}
	authAccessor := auth["accessor"].(string)
	for index, role := range roles {
		id, err := b.ensureDatabaseEnrollmentIdentity(ctx, reader, writer, base, authAccessor, input.Generation, role)
		if err != nil {
			return none, err
		}
		manifest[index].EntityID = id
	}
	current, err := b.readDatabaseEnrollmentRecord(ctx, reader, namespacePath)
	if err != nil || !checkNamespace(current) || current["id"] != namespace["id"] {
		return none, errors.New("OpenBao database namespace changed during enrollment")
	}
	return DatabaseEnrollmentReceipt{Version: 1, Scope: input.Scope, Generation: input.Generation,
		Namespace: names.Namespace, NamespaceID: namespace["id"].(string), PrimaryMount: databasePrimaryMount, PrimaryAccessor: primaryAccessor,
		BindingMount: databaseBindingMount, BindingAccessor: bindingAccessor, AuthMount: databaseCertMount, AuthMountAccessor: authAccessor,
		OrderPrefix: names.OrderPrefix, IssuerSPKI: hex.EncodeToString(issuerSPKI[:]), PlanSHA256: planDigest, Identities: manifest}, nil
}

func databaseEnrollmentIssuer(anchors map[string]string) *x509.Certificate {
	now := time.Now()
	root, err := kindRoot(anchors["root.crt"], now)
	if err != nil {
		return nil
	}
	issuer, err := kindIntermediate(root, anchors[kindD5BindingClientCA+".ca.crt"], kindD5BindingClientCA, now)
	if err != nil {
		return nil
	}
	return issuer
}

func databaseEnrollmentRoles(names dbordereffect.OpenBaoDatabaseEnrollmentNames, certs DatabaseEnrollmentCertificates,
	issuer *x509.Certificate,
) ([]databaseEnrollmentRole, error) {
	type spec struct {
		suffix, cert string
		paths        map[string]any
	}
	rule := func(verbs ...string) map[string]any { return map[string]any{"capabilities": verbs} }
	paths := make(map[string]any, 2)
	for _, path := range names.OrderControlPaths() {
		paths[path] = rule("read", "update")
	}
	inputs := [...]spec{
		{"", certs.Provisioner, paths},
		{"-auth", certs.AuthMountRead, map[string]any{"sys/mounts/auth/" + databaseCertMount: rule("read", "sudo")}},
		{"-role", certs.RoleRead, map[string]any{"auth/" + databaseCertMount + "/certs/" + names.Provisioner: rule("read")}},
		{"-policy", certs.PolicyRead, map[string]any{"sys/policies/acl/" + names.Provisioner: rule("read")}},
		{"-lookup", certs.AccessorLookup, map[string]any{"auth/token/lookup-accessor": rule("update")}},
		{"-binding", certs.BindingMountRead, map[string]any{"sys/mounts/" + databaseBindingMount: rule("read")}},
	}
	roles := make([]databaseEnrollmentRole, 0, len(inputs))
	keys := make(map[[sha256.Size]byte]bool, len(inputs))
	now := time.Now()
	for _, input := range inputs {
		name := names.Provisioner + input.suffix
		cert, err := x509.ParseCertificate(decodeKindPKIPEM(input.cert, "CERTIFICATE"))
		if err != nil || cert.IsCA || !kindPKISubject(cert.RawSubject, name) || !kindPKIP256(cert.PublicKey) ||
			cert.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) ||
			!bytes.Equal(cert.RawIssuer, issuer.RawSubject) || !bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) ||
			cert.CheckSignatureFrom(issuer) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.NotAfter.After(issuer.NotAfter) {
			return nil, fmt.Errorf("invalid D5 certificate for OpenBao role %s", name)
		}
		key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if keys[key] {
			return nil, errors.New("OpenBao database enrollment requires distinct certificate keys")
		}
		keys[key] = true
		roles = append(roles, databaseEnrollmentRole{name: name, certificate: strings.TrimSpace(input.cert), spki: hex.EncodeToString(key[:]), paths: input.paths})
	}
	return roles, nil
}

func databaseEnrollmentMountAccessor(data map[string]any, kind, prefix string) string {
	accessor, _ := data["accessor"].(string)
	if data["type"] != kind || data["local"] != false || !strings.HasPrefix(accessor, prefix) || !jwsv1.ValidID(accessor) {
		return ""
	}
	return accessor
}

func (b databaseEnrollmentClient) ensureDatabaseEnrollmentMount(ctx context.Context, reader, writer, base, mount string) (string, error) {
	path := base + "sys/mounts/" + mount
	data, err := b.ensureDatabaseEnrollmentInventoryEntry(ctx, reader, writer, base+"sys/mounts", mount+"/", path,
		map[string]any{"type": "kv", "options": map[string]string{"version": "2"}},
		func(data map[string]any) bool {
			options, _ := data["options"].(map[string]any)
			return databaseEnrollmentMountAccessor(data, "kv", "kv_") != "" && options["version"] == "2"
		})
	if err != nil {
		return "", err
	}
	configPath := base + mount + "/config"
	config, err := b.readDatabaseEnrollmentRecord(ctx, reader, configPath)
	if err != nil {
		return "", err
	}
	if config["cas_required"] == false || config == nil {
		body := []byte(`{"cas_required":true}`)
		writeErr := b.write(ctx, configPath, writer, body)
		config, err = b.readDatabaseEnrollmentRecord(ctx, reader, configPath)
		if err != nil || config["cas_required"] != true {
			return "", errors.Join(errors.New("could not confirm CAS for OpenBao database enrollment"), writeErr, err)
		}
	}
	if config["cas_required"] != true {
		return "", errors.New("invalid OpenBao database KV configuration")
	}
	return data["accessor"].(string), nil
}

func databaseEnrollmentPolicyDocument(role databaseEnrollmentRole) ([]byte, error) {
	doc, err := json.Marshal(map[string]any{"path": role.paths})
	// The outer delegation ACL treats '*' in allowed parameter values as a
	// glob. The inner JSON escapes it without changing the installed ACL.
	return bytes.ReplaceAll(doc, []byte("*"), []byte("\\u002a")), err
}

// OpenBao checks the delegation's raw ACL parameters before the backend
// parses durations, numbers and singleton lists.
func databaseEnrollmentCertificateParameters(role databaseEnrollmentRole) map[string]any {
	return map[string]any{
		"certificate": role.certificate, "allowed_common_names": role.name, "token_policies": role.name,
		"token_type": "service", "token_no_default_policy": true, "token_num_uses": "0",
		"token_ttl": "30s", "token_max_ttl": "30s", "token_explicit_max_ttl": "30s", "token_period": "0s",
	}
}

func (b databaseEnrollmentClient) ensureDatabaseEnrollmentIdentity(ctx context.Context, reader, writer, base, authAccessor, generation string,
	role databaseEnrollmentRole,
) (string, error) {
	doc, err := databaseEnrollmentPolicyDocument(role)
	if err != nil {
		return "", errors.New("could not encode OpenBao database enrollment ACL")
	}
	policyPath := base + "sys/policies/acl/" + role.name
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, policyPath, policyPath,
		map[string]any{"policy": string(doc), "cas": "-1", "cas_required": true}, func(data map[string]any) bool {
			policy, _ := data["policy"].(string)
			expected, _ := nativecreate.DecodeObject(doc)
			current, err := nativecreate.DecodeObject([]byte(policy))
			return err == nil && data["name"] == role.name && data["cas_required"] == true && reflect.DeepEqual(expected, current)
		}); err != nil {
		return "", err
	}
	certPath := base + "auth/" + databaseCertMount + "/certs/" + role.name
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, certPath, certPath, databaseEnrollmentCertificateParameters(role), func(data map[string]any) bool {
		certificate, _ := data["certificate"].(string)
		const ttl, zero = json.Number("30"), json.Number("0")
		return bytes.Equal(decodeKindPKIPEM(role.certificate, "CERTIFICATE"), decodeKindPKIPEM(certificate, "CERTIFICATE")) &&
			reflect.DeepEqual(data["allowed_common_names"], []any{role.name}) && reflect.DeepEqual(data["token_policies"], []any{role.name}) &&
			data["token_no_default_policy"] == true && data["token_type"] == "service" && data["token_num_uses"] == zero && data["token_period"] == zero &&
			data["token_ttl"] == ttl && data["token_max_ttl"] == ttl && data["token_explicit_max_ttl"] == ttl
	}); err != nil {
		return "", err
	}
	entityPath := base + "identity/entity/name/" + role.name
	labels := map[string]string{"iori_database_generation": generation, "iori_database_role": role.name}
	checkEntity := func(data map[string]any) bool {
		id, _ := data["id"].(string)
		meta, _ := data["metadata"].(map[string]any)
		policies, _ := data["policies"].([]any)
		return jwsv1.ValidID(id) && data["name"] == role.name && data["disabled"] == false &&
			(data["policies"] == nil || (policies != nil && len(policies) == 0)) && exactDatabaseMetadata(meta, labels)
	}
	entity, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, entityPath, entityPath,
		map[string]any{"metadata": labels, "disabled": false}, checkEntity)
	if err != nil {
		return "", err
	}
	id := entity["id"].(string)
	aliases, _ := entity["aliases"].([]any)
	if len(aliases) == 0 {
		lookup, err := b.readDatabaseEnrollmentAlias(ctx, reader, base, authAccessor, role.name)
		if err != nil || (lookup != nil && lookup["id"] != id) {
			return "", errors.Join(errors.New("OpenBao database certificate alias already belongs to another identity"), err)
		}
		if lookup == nil {
			request, err := json.Marshal(map[string]string{"name": role.name, "canonical_id": id, "mount_accessor": authAccessor})
			if err != nil {
				return "", err
			}
			writeErr := b.write(ctx, base+"identity/entity-alias", writer, request)
			entity, err = b.readDatabaseEnrollmentRecord(ctx, reader, entityPath)
			if err != nil || !checkEntity(entity) || entity["id"] != id || !exactDatabaseEnrollmentAlias(entity, role.name, authAccessor) {
				return "", errors.Join(errors.New("could not confirm OpenBao database certificate alias"), writeErr, err)
			}
			return id, nil
		}
		entity, err = b.readDatabaseEnrollmentRecord(ctx, reader, entityPath)
		if err != nil || !checkEntity(entity) || entity["id"] != id {
			return "", errors.Join(errors.New("OpenBao database certificate entity changed during enrollment"), err)
		}
	}
	if !exactDatabaseEnrollmentAlias(entity, role.name, authAccessor) {
		return "", errors.New("OpenBao database certificate entity has a different alias")
	}
	return id, nil
}

func exactDatabaseEnrollmentAlias(entity map[string]any, name, accessor string) bool {
	aliases, _ := entity["aliases"].([]any)
	if len(aliases) != 1 {
		return false
	}
	alias, _ := aliases[0].(map[string]any)
	return alias["name"] == name && alias["mount_accessor"] == accessor && alias["canonical_id"] == entity["id"]
}

func exactDatabaseMetadata(data map[string]any, expected map[string]string) bool {
	if len(data) != len(expected) {
		return false
	}
	for name, value := range expected {
		if data[name] != value {
			return false
		}
	}
	return true
}

func (b databaseEnrollmentClient) ensureDatabaseEnrollmentRecord(ctx context.Context, reader, writer, readPath, writePath string, value any,
	matches func(map[string]any) bool,
) (map[string]any, error) {
	read := func() (map[string]any, error) { return b.readDatabaseEnrollmentRecord(ctx, reader, readPath) }
	return b.ensureDatabaseEnrollmentState(ctx, writer, writePath, value, read, matches)
}

// A missing individual mount returns HTTP 400. The namespace's native
// inventory distinguishes a missing name from an invalid request.
func (b databaseEnrollmentClient) ensureDatabaseEnrollmentInventoryEntry(ctx context.Context, reader, writer, inventoryPath, key, writePath string, value any,
	matches func(map[string]any) bool,
) (map[string]any, error) {
	read := func() (map[string]any, error) {
		inventory, err := b.readDatabaseEnrollmentRecord(ctx, reader, inventoryPath)
		if err != nil || inventory == nil {
			return nil, errors.Join(errors.New("could not read OpenBao database namespace inventory"), err)
		}
		value, exists := inventory[key]
		if !exists {
			return nil, nil
		}
		entry, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("invalid OpenBao database namespace inventory entry")
		}
		return entry, nil
	}
	return b.ensureDatabaseEnrollmentState(ctx, writer, writePath, value, read, matches)
}

func (b databaseEnrollmentClient) ensureDatabaseEnrollmentState(ctx context.Context, writer, writePath string, value any,
	read func() (map[string]any, error), matches func(map[string]any) bool,
) (map[string]any, error) {
	data, err := read()
	if err != nil {
		return nil, err
	}
	var writeErr error
	if data == nil {
		body, err := json.Marshal(value)
		if err != nil {
			return nil, errors.New("could not encode OpenBao database enrollment record")
		}
		writeErr = b.write(ctx, writePath, writer, body)
		data, err = read()
	}
	if err != nil || !matches(data) {
		return nil, errors.Join(fmt.Errorf("OpenBao database enrollment record %s is not confirmed", writePath), writeErr, err)
	}
	return data, nil
}

func (b baoClient) readDatabaseEnrollmentRecord(ctx context.Context, token, path string) (map[string]any, error) {
	return b.observeDatabaseEnrollment(ctx, http.MethodGet, token, path, nil)
}

func (b baoClient) readDatabaseEnrollmentAlias(ctx context.Context, token, base, accessor, name string) (map[string]any, error) {
	body, err := json.Marshal(map[string]string{"alias_mount_accessor": accessor, "alias_name": name})
	if err != nil {
		return nil, err
	}
	return b.observeDatabaseEnrollment(ctx, http.MethodPost, token, base+"identity/lookup/entity", body)
}

func (b baoClient) observeDatabaseEnrollment(ctx context.Context, method, token, path string, requestBody []byte) (map[string]any, error) {
	request, err := http.NewRequestWithContext(ctx, method, b.origin+"/v1/"+path, bytes.NewReader(requestBody))
	if err != nil {
		return nil, errors.New("invalid OpenBao database enrollment readback")
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := b.http.Do(request)
	if err != nil {
		return nil, errors.New("OpenBao database enrollment readback unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenBao database enrollment readback %s returned HTTP %d", path, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxJSON+1))
	defer clear(raw)
	if err != nil || len(raw) > maxJSON || ctx.Err() != nil {
		return nil, errors.New("OpenBao database enrollment readback incomplete")
	}
	root, err := nativecreate.DecodeObject(raw)
	data, _ := root["data"].(map[string]any)
	if err != nil || data == nil || root["auth"] != nil || root["wrap_info"] != nil || root["errors"] != nil {
		return nil, errors.New("invalid OpenBao database enrollment readback")
	}
	return data, nil
}
