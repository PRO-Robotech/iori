// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// OpenBaoDatabaseDataTokenSource obtains an audience-specific TokenRequest
// for the actual infrastructure-controller Pod. The database issuer calls the
// returned function only inside an authorized fence and after its readback.
func OpenBaoDatabaseDataTokenSource(caFile, apiTokenFile, podName, podUID string) (
	func(context.Context, dborderowner.OpenBaoDatabaseDataFencePin) (string, time.Time, error), func(), error,
) {
	if !databaseOfferMaterialPaths(caFile, apiTokenFile) || !jwsv1.ValidJTI(podUID) || len(podName) > 253 {
		return nil, nil, errDatabaseKubernetesToken
	}
	for label := range strings.SplitSeq(podName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return nil, nil, errDatabaseKubernetesToken
		}
	}
	pem, err := readProjected(caFile)
	if err != nil {
		return nil, nil, errDatabaseKubernetesToken
	}
	pem = []byte(strings.TrimSpace(string(pem)))
	roots, err := openBaoCARoots(pem, time.Now())
	if err != nil {
		return nil, nil, errDatabaseKubernetesToken
	}
	caDigest := sha256.Sum256(pem)
	endpoint, _ := url.Parse(FoundationKubernetesHost)
	api := kubernetesAPI{client: newAPIClient(roots, endpoint.Hostname()), origin: *endpoint}
	pod := databaseTokenBinding{Version: "v1", Kind: "Pod", Name: podName, UID: podUID}
	actor := databaseDataProbeAuth().identity
	check := func(token, audience string, at time.Time) (databaseTokenClaims, error) {
		return checkPodCredential(token, audience, kubernetesIssuer, podName, podUID, actor, at)
	}
	source := func(ctx context.Context, pin dborderowner.OpenBaoDatabaseDataFencePin) (string, time.Time, error) {
		entry := pin.Enrollment
		identity := entry.Kubernetes
		role, err := dborderowner.OpenBaoDatabaseDataRoleName(entry.Enrollment.Generation, entry.SourceID)
		if ctx == nil || ctx.Err() != nil || err != nil || pin.Role != role || identity.KubernetesCASHA256 != caDigest ||
			!identity.Valid(entry.Enrollment.NamespaceID, entry.Enrollment.Generation, entry.SourceID) {
			return "", time.Time{}, errDatabaseKubernetesAudience
		}
		bearer, caller, err := readPodCredential(apiTokenFile, kubernetesIssuer, actor, podName, podUID)
		if err != nil || caller.accountUID != identity.ServiceAccountUID {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		return requestDatabasePodToken(ctx, api, pod, actor, bearer, identity.Audience, caller, check)
	}
	return source, api.client.CloseIdleConnections, nil
}
