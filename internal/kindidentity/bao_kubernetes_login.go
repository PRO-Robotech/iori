// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// Reopen the projected file on each login so atomic kubelet rotations are visible.
// Local checks bind the intended credential to this Pod and role. OpenBao
// authenticates it against the Kubernetes TokenReview API.
func readPodCredential(path, audience string, identity FoundationRole, podName, podUID string) (string, databaseTokenClaims, error) {
	raw, err := readProjected(path)
	defer clear(raw)
	if err != nil {
		return "", databaseTokenClaims{}, errDatabaseKubernetesToken
	}
	credential := strings.TrimSpace(string(raw))
	claims, err := checkPodCredential(credential, audience, kubernetesIssuer, podName, podUID, identity, time.Now())
	if err != nil {
		return "", databaseTokenClaims{}, err
	}
	return credential, claims, nil
}

func checkPodCredential(token, audience, issuer, podName, podUID string, controller FoundationRole, now time.Time) (databaseTokenClaims, error) {
	var none databaseTokenClaims
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Namespace != controller.Namespace || actor.ServiceAccount != controller.ServiceAccount ||
		actor.PodName != podName || actor.PodUID != podUID || !jwsv1.ValidJTI(actor.UID) {
		return none, errDatabaseKubernetesToken
	}
	_, encoded, _ := strings.Cut(token, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if err != nil {
		return none, errDatabaseKubernetesToken
	}
	claims, err := nativecreate.DecodeObject(raw)
	iat := databaseTokenInteger(claims["iat"])
	nbf := databaseTokenInteger(claims["nbf"])
	exp := databaseTokenInteger(claims["exp"])
	latest := now.Add(databaseKubernetesClockSkew).Unix()
	if err != nil || claims["iss"] != issuer || !databaseTokenAudience(claims["aud"], audience) || iat <= 0 || iat > latest ||
		nbf < iat || nbf > latest || exp <= now.Unix() || exp <= nbf || exp > jwsv1.MaxSafeEpoch {
		return none, errDatabaseKubernetesToken
	}
	return databaseTokenClaims{issuedAt: iat, expiresAt: exp, accountUID: actor.UID, hasCredentialID: actor.CredentialID != ""}, nil
}

func (b baoClient) loginKubernetesBatch(ctx context.Context, path, credential, accountUID string, identity FoundationRole,
	maxTTL time.Duration,
) (string, time.Time, error) {
	if err := databaseEnrollmentContextErr(ctx); err != nil {
		return "", time.Time{}, err
	}
	body, err := json.Marshal(map[string]string{"role": identity.Name, "jwt": credential})
	if err != nil {
		return "", time.Time{}, errors.New("could not encode OpenBao Kubernetes login")
	}
	defer clear(body)
	var raw json.RawMessage
	defer func() { clear(raw) }()
	started := time.Now()
	if err := b.call(ctx, http.MethodPost, path, "", body, &raw); err != nil {
		return "", time.Time{}, err
	}
	token, ttl, ok := decodeKubernetesBatchLogin(raw, accountUID, identity, maxTTL)
	if !ok {
		return "", time.Time{}, errors.New("OpenBao Kubernetes login returned unexpected authority")
	}
	expiry := started.Add(ttl)
	if err := checkDatabaseEnrollmentDeadline(ctx, expiry); err != nil {
		return "", time.Time{}, err
	}
	return token, expiry, nil
}

func decodeKubernetesBatchLogin(raw []byte, accountUID string, identity FoundationRole, maxTTL time.Duration) (string, time.Duration, bool) {
	response, err := nativecreate.DecodeObject(raw)
	auth, _ := response["auth"].(map[string]any)
	metadata, _ := auth["metadata"].(map[string]any)
	token, _ := auth["client_token"].(string)
	entity, _ := auth["entity_id"].(string)
	seconds := databaseTokenInteger(auth["lease_duration"])
	external, hasExternal := auth["external_namespace_policies"].(map[string]any)
	if err != nil || response["wrap_info"] != nil || response["errors"] != nil || response["data"] != nil ||
		(response["mount_type"] != nil && response["mount_type"] != "kubernetes") || !databaseDataEmptyArray(response["warnings"]) ||
		len(token) > 16<<10 || !databaseDataProbeToken.MatchString(token) ||
		(!strings.HasPrefix(token, "hvb.") && !strings.HasPrefix(token, "b.")) || !jwsv1.ValidID(entity) ||
		auth["accessor"] != "" || auth["token_type"] != FoundationTokenType || auth["renewable"] != false || auth["orphan"] != true ||
		auth["num_uses"] != json.Number("0") || (auth["external_namespace_policies"] != nil && (!hasExternal || len(external) != 0)) ||
		seconds <= 0 || seconds > int64(maxTTL/time.Second) || auth["mfa_requirement"] != nil ||
		!baoAuditSingleton(auth["policies"], identity.Name) || !baoAuditSingleton(auth["token_policies"], identity.Name) ||
		!databaseDataEmptyArray(auth["identity_policies"]) || metadata["role"] != identity.Name ||
		metadata["service_account_name"] != identity.ServiceAccount || metadata["service_account_namespace"] != identity.Namespace ||
		metadata["service_account_uid"] != accountUID {
		return "", 0, false
	}
	return token, time.Duration(seconds) * time.Second, true
}
