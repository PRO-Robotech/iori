// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

var projectionReadbackPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

const nilProjectionID = "00000000-0000-0000-0000-000000000000"

type projectionReadbackRole struct {
	Role                  string `json:"role"`
	Policy                string `json:"policy"`
	EntityID              string `json:"entityId"`
	CertificateSPKISHA256 string `json:"certificateSpkiSha256"`
}

type projectionReadback struct {
	Version                  int                                          `json:"version"`
	AuthMount                string                                       `json:"authMount"`
	ServerSPKISHA256         string                                       `json:"serverSpkiSha256"`
	InstallationID           string                                       `json:"installationId"`
	ProfileDigest            string                                       `json:"profileDigest"`
	JWTMountAccessor         string                                       `json:"jwtMountAccessor"`
	JWTWorkloadMountAccessor string                                       `json:"jwtWorkloadMountAccessor"`
	Subjects                 struct{}                                     `json:"subjects"`
	Workloads                map[string]map[string]projectionReadbackRole `json:"workloads"`
	HumanTokenPolicies       map[string]string                            `json:"humanTokenPolicies"`
}

type projectionPublicRead func(context.Context, string) (map[string]any, error)

// verifiedProjectionProfile verifies the certificate auth and identity records
// for the closed application bootstrap. The caller verifies JWT configuration,
// OAuth enrollment and the serving certificate before supplying their pins.
func verifiedProjectionProfile(ctx context.Context, read func(context.Context, string) (map[string]any, error),
	issuerCA, profileDigest, serverSPKI, clientID string, pins map[string]string,
) ([]byte, error) {
	if ctx == nil || read == nil || !strings.HasPrefix(profileDigest, "sha256:") ||
		!validProjectionPin(strings.TrimPrefix(profileDigest, "sha256:")) || !validProjectionPin(serverSPKI) ||
		!kanameauthority.ValidInteractiveOAuthClientID(clientID) || len(pins) != len(projectionAccessors) {
		return nil, errors.New("invalid OpenBao projection readback inputs")
	}
	if len(issuerCA) > maxJSON || strings.Count(issuerCA, "-----BEGIN CERTIFICATE-----") != 1 {
		return nil, errors.New("invalid OpenBao projection issuing CA")
	}
	issuer, err := trustedKindCA(issuerCA, "Iori Kind projection-client CA", kindPKICATTL, 0, time.Now())
	if err != nil {
		return nil, errors.New("invalid OpenBao projection issuing CA")
	}
	issuerSPKI := digest(issuer.RawSubjectPublicKeyInfo)
	if issuerSPKI == serverSPKI {
		return nil, errors.New("OpenBao serving and projection issuing keys must differ")
	}
	seenPins := map[string]bool{serverSPKI: true, issuerSPKI: true}
	for _, binding := range projectionAccessors {
		pin := pins[binding.name()+".spki.sha256"]
		if !validProjectionPin(pin) || seenPins[pin] {
			return nil, errors.New("OpenBao projection requires four distinct issued certificate key pins")
		}
		seenPins[pin] = true
	}

	public := projectionPublicRead(read)
	humanAccessor, err := public.mount(ctx, platformLoginHumanMount, "jwt")
	if err != nil {
		return nil, err
	}
	workloadAccessor, err := public.mount(ctx, platformLoginWorkloadMount, "jwt")
	if err != nil {
		return nil, err
	}
	certAuthAccessor, err := public.mount(ctx, projectionAuth, "cert")
	if err != nil {
		return nil, err
	}
	if humanAccessor == workloadAccessor {
		return nil, errors.New("OpenBao projection requires separate human and workload JWT mounts")
	}

	profile := projectionReadback{
		Version: 2, AuthMount: projectionAuth, ServerSPKISHA256: serverSPKI, InstallationID: platformInstallationID,
		ProfileDigest: profileDigest, JWTMountAccessor: humanAccessor, JWTWorkloadMountAccessor: workloadAccessor,
		Workloads:          map[string]map[string]projectionReadbackRole{"proof": {}, "reconcile": {}},
		HumanTokenPolicies: map[string]string{"installationId": platformInstallationID, "clientId": clientID},
	}
	seenIDs := make(map[string]bool, 2*len(projectionAccessors))
	for _, binding := range projectionAccessors {
		role := binding.name()
		if err := public.certRole(ctx, role, issuer.Raw); err != nil {
			return nil, err
		}
		if err := public.policy(ctx, binding, humanAccessor); err != nil {
			return nil, err
		}
		purpose := binding.purpose
		if purpose == "profile" {
			purpose = "profileRead"
		}
		entity, alias, err := public.entity(ctx, role, binding.stage, purpose, certAuthAccessor)
		if err != nil {
			return nil, err
		}
		if seenIDs[entity] || seenIDs[alias] || entity == alias {
			return nil, errors.New("OpenBao projection roles share an entity or alias")
		}
		seenIDs[entity], seenIDs[alias] = true, true
		profile.Workloads[binding.stage][purpose] = projectionReadbackRole{
			Role: role, Policy: role, EntityID: entity, CertificateSPKISHA256: pins[role+".spki.sha256"],
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(profile)
}

func validProjectionPin(value string) bool {
	return projectionReadbackPin.MatchString(value) && value != strings.Repeat("0", 64)
}

func (read projectionPublicRead) get(ctx context.Context, path string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := read(ctx, path)
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("could not read OpenBao public configuration at %s", path)
	}
	return data, nil
}

func (read projectionPublicRead) mount(ctx context.Context, name, kind string) (string, error) {
	data, err := read.get(ctx, "sys/mounts/auth/"+name)
	if err != nil {
		return "", err
	}
	accessor, _ := data["accessor"].(string)
	config, _ := data["config"].(map[string]any)
	if !mountID.MatchString(accessor) || !strings.HasPrefix(accessor, "auth_"+kind+"_") ||
		data["type"] != kind || data["local"] != false || config["case_sensitive_alias"] != true ||
		(config["token_type"] != "service" && config["token_type"] != "default-service") ||
		!projectionEmptyLists(config, "audit_non_hmac_request_keys", "audit_non_hmac_response_keys") {
		return "", fmt.Errorf("unexpected OpenBao auth mount %s", name)
	}
	if kind == "cert" && (!projectionNumber(config["default_lease_ttl"], 30) || !projectionNumber(config["max_lease_ttl"], 30)) {
		return "", fmt.Errorf("unexpected OpenBao auth mount lease settings for %s", name)
	}
	return accessor, nil
}

func (read projectionPublicRead) certRole(ctx context.Context, role string, issuerDER []byte) error {
	data, err := read.get(ctx, "auth/"+projectionAuth+"/certs/"+role)
	if err != nil {
		return err
	}
	certificate, _ := data["certificate"].(string)
	if len(certificate) > maxJSON || strings.Count(certificate, "-----BEGIN CERTIFICATE-----") != 1 ||
		!bytes.Equal(decodeKindPKIPEM(certificate, "CERTIFICATE"), issuerDER) ||
		data["display_name"] != role ||
		!reflect.DeepEqual(data["allowed_common_names"], []any{role}) ||
		!reflect.DeepEqual(data["token_policies"], []any{role}) ||
		data["token_no_default_policy"] != true || data["token_type"] != "service" ||
		!projectionEmptyLists(data, "allowed_names", "allowed_dns_sans", "allowed_email_sans", "allowed_uri_sans",
			"allowed_organizational_units", "required_extensions", "allowed_metadata_extensions",
			"token_bound_cidrs", "bound_cidrs", "ocsp_servers_override") {
		return fmt.Errorf("unexpected OpenBao certificate trust or privileges for %s", role)
	}
	if legacy, found := data["policies"]; found && !reflect.DeepEqual(legacy, []any{role}) {
		return fmt.Errorf("unexpected OpenBao legacy token policy for %s", role)
	}
	for field, expected := range map[string]int64{
		"token_ttl": 30, "token_max_ttl": 30, "token_explicit_max_ttl": 30, "token_period": 0, "token_num_uses": 0,
	} {
		if !projectionNumber(data[field], expected) {
			return fmt.Errorf("unexpected OpenBao token setting %s for %s", field, role)
		}
	}
	for field, expected := range map[string]int64{"ttl": 30, "max_ttl": 30, "period": 0} {
		if legacy, found := data[field]; found && !projectionNumber(legacy, expected) {
			return fmt.Errorf("unexpected OpenBao legacy token setting %s for %s", field, role)
		}
	}
	for _, field := range []string{"token_strictly_bind_ip", "ocsp_enabled", "ocsp_fail_open", "ocsp_query_all_servers"} {
		if value := data[field]; value != nil && value != false {
			return fmt.Errorf("unexpected OpenBao certificate role setting %s for %s", field, role)
		}
	}
	if value := data["ocsp_ca_certificates"]; value != nil && value != "" {
		return fmt.Errorf("unexpected OpenBao certificate role OCSP trust for %s", role)
	}
	return nil
}

func (read projectionPublicRead) policy(ctx context.Context, binding projectionAccess, humanAccessor string) error {
	role := binding.name()
	data, err := read.get(ctx, "sys/policies/acl/"+role)
	if err != nil {
		return err
	}
	policy, _ := data["policy"].(string)
	if data["name"] != role || policy == "" || len(policy) > maxJSON {
		return fmt.Errorf("unexpected OpenBao policy for %s", role)
	}
	expected, err := json.Marshal(map[string]any{"path": projectionPaths(binding)})
	if err != nil {
		return errors.New("cannot encode expected OpenBao projection ACL")
	}
	expected, err = jcs.Transform(bytes.ReplaceAll(expected, []byte(jwtAccessor), []byte(humanAccessor)))
	if err != nil {
		return errors.New("cannot encode expected OpenBao projection ACL")
	}
	actual, err := jcs.Transform([]byte(policy))
	if err != nil || !bytes.Equal(actual, expected) {
		return fmt.Errorf("unexpected OpenBao ACL for %s", role)
	}
	return nil
}

func (read projectionPublicRead) entity(ctx context.Context, role, stage, purpose, certAuthAccessor string) (string, string, error) {
	data, err := read.get(ctx, entityPrefix+role)
	if err != nil {
		return "", "", err
	}
	entity, _ := data["id"].(string)
	aliases, _ := data["aliases"].([]any)
	metadata, _ := data["metadata"].(map[string]any)
	if !entityID.MatchString(entity) || entity == nilProjectionID || data["name"] != role ||
		data["namespace_id"] != "root" || data["disabled"] != false || len(aliases) != 1 ||
		len(metadata) != 2 || metadata["iori_workload"] != stage || metadata["iori_purpose"] != purpose ||
		!projectionEmptyLists(data, "policies", "group_ids", "direct_group_ids", "inherited_group_ids", "merged_entity_ids") {
		return "", "", fmt.Errorf("unexpected OpenBao entity for %s", role)
	}
	alias, _ := aliases[0].(map[string]any)
	aliasID, _ := alias["id"].(string)
	// OpenBao renders mount identity on the single alias returned with the
	// entity. This avoids granting a separate alias read capability.
	if !entityID.MatchString(aliasID) || aliasID == nilProjectionID || alias["name"] != role ||
		alias["canonical_id"] != entity || alias["mount_accessor"] != certAuthAccessor ||
		alias["mount_type"] != "cert" || alias["mount_path"] != "auth/"+projectionAuth+"/" || alias["local"] != false ||
		!projectionEmptyLists(alias, "merged_from_canonical_ids") {
		return "", "", fmt.Errorf("unexpected OpenBao certificate alias for %s", role)
	}
	return entity, aliasID, nil
}

func projectionEmptyLists(data map[string]any, fields ...string) bool {
	for _, field := range fields {
		if value := data[field]; value != nil && !reflect.DeepEqual(value, []any{}) {
			return false
		}
	}
	return true
}

func projectionNumber(value any, expected int64) bool {
	switch value := value.(type) {
	case float64:
		return value == float64(expected)
	case json.Number:
		number, err := value.Int64()
		return err == nil && number == expected
	case int:
		return int64(value) == expected
	case int64:
		return value == expected
	default:
		return false
	}
}
