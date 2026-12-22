// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	OpenBaoDatabaseDataKubernetesMount     = "iori-database-data-k8s"
	OpenBaoDatabaseDataKubernetesNamespace = "prt-iori"
	OpenBaoDatabaseDataKubernetesAccount   = "iori-api"
	OpenBaoDatabaseDataKubernetesHost      = "https://kubernetes.default.svc:443"
	OpenBaoDatabaseDataMountMetadata       = "iori_database_data_mount"
	openBaoDatabaseDataAudiencePrefix      = "iori://kind/iori-database-data-read/"
)

// OpenBaoDatabaseDataKubernetesAudience binds the TokenRequest to one
// provider namespace, generation and source. A JWT for one source cannot
// authenticate to the data role for another source.
func OpenBaoDatabaseDataKubernetesAudience(namespace, generation, source string) (string, error) {
	role, err := OpenBaoDatabaseDataRoleName(generation, source)
	if err != nil || !jwsv1.ValidID(namespace) {
		return "", ErrInvalid
	}
	id := sha256.Sum256([]byte("iori/database/openbao/data-kubernetes-audience/v1\x00" + namespace + "\x00" + role))
	return openBaoDatabaseDataAudiencePrefix + hex.EncodeToString(id[:]), nil
}

type OpenBaoDatabaseDataKubernetesIdentity struct {
	Audience           string
	ServiceAccountUID  string
	KubernetesCASHA256 [sha256.Size]byte
}

func (k OpenBaoDatabaseDataKubernetesIdentity) Valid(namespace, generation, source string) bool {
	audience, err := OpenBaoDatabaseDataKubernetesAudience(namespace, generation, source)
	return err == nil && audience == k.Audience && jwsv1.ValidJTI(k.ServiceAccountUID) &&
		k.KubernetesCASHA256 != ([sha256.Size]byte{})
}

func (k OpenBaoDatabaseDataKubernetesIdentity) EntityName() string {
	return "db-data-kubernetes-" + k.ServiceAccountUID
}

// OpenBaoDatabaseDataKubernetesPolicyPath leaves the mount unresolved for
// identities other than the registered service-account UID. A same-name
// replacement gets an independent alias without the pinned mount metadata.
func OpenBaoDatabaseDataKubernetesPolicyPath(path string) string {
	_, suffix, _ := strings.Cut(path, "/")
	return "{{identity.entity.metadata." + OpenBaoDatabaseDataMountMetadata + "}}/" + suffix
}

func OpenBaoDatabaseDataKubernetesConfigMatches(data map[string]any, caHash [sha256.Size]byte) bool {
	ca, _ := data["kubernetes_ca_cert"].(string)
	return data["kubernetes_host"] == OpenBaoDatabaseDataKubernetesHost && strings.TrimSpace(ca) != "" &&
		sha256.Sum256([]byte(strings.TrimSpace(ca))) == caHash && data["token_reviewer_jwt_set"] == false &&
		data["disable_local_ca_jwt"] == false && data["disable_iss_validation"] == true && data["issuer"] == "" &&
		(data["use_annotations_as_alias_metadata"] == nil || data["use_annotations_as_alias_metadata"] == false) &&
		openBaoBindingEmptyArray(data["pem_keys"])
}

func OpenBaoDatabaseDataKubernetesRoleMatches(data map[string]any, role, audience string) bool {
	ttl := json.Number("5")
	return openBaoBindingExactlyPolicy(data["bound_service_account_names"], OpenBaoDatabaseDataKubernetesAccount) &&
		openBaoBindingExactlyPolicy(data["bound_service_account_namespaces"], OpenBaoDatabaseDataKubernetesNamespace) &&
		data["bound_service_account_namespace_selector"] == "" && data["audience"] == audience &&
		data["alias_name_source"] == "serviceaccount_uid" && openBaoBindingExactlyPolicy(data["token_policies"], role) &&
		(openBaoBindingEmptyArray(data["policies"]) || openBaoBindingExactlyPolicy(data["policies"], role)) &&
		data["token_type"] == "service" && data["token_no_default_policy"] == true && data["token_strictly_bind_ip"] == false &&
		data["token_ttl"] == ttl && data["token_max_ttl"] == ttl && data["token_explicit_max_ttl"] == ttl &&
		data["token_num_uses"] == json.Number("1") && data["token_period"] == json.Number("0") &&
		openBaoDatabaseDataEmptyLists(data, "token_bound_cidrs", "bound_cidrs")
}

func (i *openBaoDatabaseDataIssuer) loginKubernetes(ctx context.Context, pin OpenBaoDatabaseDataFencePin) (string, time.Time, error) {
	bearer, bearerExpiry, err := i.config.KubernetesJWT(ctx, pin)
	started := time.Now()
	if err != nil || ctx.Err() != nil || bearer == "" || !started.Add(pin.Enrollment.TokenTTL).Before(bearerExpiry) {
		return "", time.Time{}, ErrUnavailable
	}
	body, err := json.Marshal(map[string]string{"role": pin.Role, "jwt": bearer})
	defer clear(body)
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	endpoint := i.config.Vault.Origin + "/v1/auth/" + OpenBaoDatabaseDataKubernetesMount + "/login"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Vault-Namespace", pin.Vault.Namespace)
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	response, err := i.probe.http.Do(request)
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoMetadataBody {
		return "", time.Time{}, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoMetadataBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoMetadataBody || ctx.Err() != nil {
		return "", time.Time{}, ErrUnavailable
	}
	token, ttl := decodeOpenBaoDatabaseDataKubernetesLogin(raw, pin)
	expiry := started.Add(ttl).UTC()
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expiry) {
		expiry = deadline.UTC()
	}
	if token == "" || !time.Now().Before(expiry) {
		return "", time.Time{}, ErrUnavailable
	}
	return token, expiry, nil
}

func decodeOpenBaoDatabaseDataKubernetesLogin(raw []byte, pin OpenBaoDatabaseDataFencePin) (string, time.Duration) {
	root := openBaoBindingEnrollmentObject(raw)
	id, _ := root["request_id"].(string)
	if !openBaoBindingFields(root, "request_id", "lease_id", "lease_duration", "renewable", "data", "warnings", "wrap_info", "auth", "mount_type") ||
		!validOpenBaoBindingEntity(id) || root["lease_id"] != "" || root["lease_duration"] != json.Number("0") ||
		root["renewable"] != false || root["data"] != nil || root["wrap_info"] != nil || !openBaoBindingEmptyArray(root["warnings"]) ||
		(root["mount_type"] != nil && root["mount_type"] != "kubernetes") {
		return "", 0
	}
	auth, _ := root["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	seconds, validTTL := openBaoBindingEnrollmentInt(auth["lease_duration"])
	metadata, _ := auth["metadata"].(map[string]any)
	_, hasRenewable := auth["renewable"].(bool)
	if !openBaoBindingFields(auth, "client_token", "accessor", "policies", "token_policies", "identity_policies", "metadata",
		"lease_duration", "renewable", "entity_id", "token_type", "orphan", "num_uses", "mfa_requirement") ||
		!validTTL || seconds < 1 || seconds > int64(pin.Enrollment.TokenTTL/time.Second) ||
		len(token) > maxOpenBaoDatabaseDataToken || !openBaoMetadataToken.MatchString(token) || len(accessor) > 128 ||
		!openBaoMetadataToken.MatchString(accessor) || token == accessor ||
		auth["entity_id"] != pin.Enrollment.EntityID || auth["token_type"] != "service" || auth["orphan"] != true ||
		!hasRenewable || auth["num_uses"] != json.Number("1") || auth["mfa_requirement"] != nil ||
		metadata["role"] != pin.Role || metadata["service_account_name"] != OpenBaoDatabaseDataKubernetesAccount ||
		metadata["service_account_namespace"] != OpenBaoDatabaseDataKubernetesNamespace ||
		metadata["service_account_uid"] != pin.Enrollment.Kubernetes.ServiceAccountUID ||
		!openBaoBindingExactlyPolicy(auth["policies"], pin.Role) || !openBaoBindingExactlyPolicy(auth["token_policies"], pin.Role) ||
		!openBaoBindingEmptyArray(auth["identity_policies"]) {
		return "", 0
	}
	return token, time.Duration(seconds) * time.Second
}
