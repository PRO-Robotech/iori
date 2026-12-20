// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"os"
	"time"
)

// Each task logs in with its own projected audience and holds only that
// role's short-lived batch token. Reopening the file observes kubelet rotation.
type platformKubernetesSession struct {
	bao   baoClient
	token string
	until time.Time
}

func openPlatformKubernetesSession(ctx context.Context, role FoundationRole, tokenFile string) (platformKubernetesSession, func(), error) {
	jwt, claims, err := readPlatformPodToken(ctx, tokenFile, role.Audience(), kubernetesIssuer,
		os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID"))
	if err != nil {
		return platformKubernetesSession{}, nil, errors.New("OpenBao platform controller Pod token is unavailable")
	}
	bao, err := openBootstrapListener(platformLoginOrigin, foundationRoleWriterCAFile, "")
	if err != nil {
		return platformKubernetesSession{}, nil, err
	}
	login, cancel := context.WithDeadline(ctx, time.Unix(claims.expiresAt, 0))
	defer cancel()
	token, until, err := bao.loginKubernetesBatch(login, "auth/"+FoundationAuthMount+"/login", jwt, claims.accountUID,
		role, FoundationTokenTTLSeconds*time.Second)
	if err != nil {
		bao.http.CloseIdleConnections()
		return platformKubernetesSession{}, nil, err
	}
	if expires := time.Unix(claims.expiresAt, 0); expires.Before(until) {
		until = expires
	}
	return platformKubernetesSession{bao: bao, token: token, until: until}, bao.http.CloseIdleConnections, nil
}
