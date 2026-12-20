// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"time"
)

const foundationRoleWriterCAFile = "/etc/iori/openbao-trust/ca.crt"
const foundationRoleWriterTokenFile = "/var/run/iori/bao-role-writer-auth/token"

type foundationRoleCreator func(context.Context, string, map[string]string) error

func newPlatformFoundationRoleWriter(profile kindPKIProfile) foundationRoleCreator {
	return platformFoundationRoleWriter(profile, foundationRoleWriterTokenFile,
		os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID"), func() (baoClient, error) {
			return openBootstrapListener(platformLoginOrigin, foundationRoleWriterCAFile, "")
		})
}

// This login is management-only. The literal routes and parameters are the
// same as the server's create-only ACL. Secret delivery remains with Agent.
func platformFoundationRoleWriter(profile kindPKIProfile, tokenFile, podName, podUID string,
	open func() (baoClient, error),
) foundationRoleCreator {
	allowed := foundationRoleWritesAllowed(profile)
	actor := foundationRoleWriter()
	return func(ctx context.Context, path string, parameters map[string]string) error {
		if expect, ok := allowed[path]; !ok || !maps.Equal(expect, parameters) {
			return errors.New("unconfigured OpenBao foundation role creation")
		}
		jwt, claims, err := readPlatformPodToken(ctx, tokenFile, actor.Audience(), kubernetesIssuer, podName, podUID)
		if err != nil {
			return errors.New("OpenBao foundation role writer Pod token is unavailable")
		}
		bao, err := open()
		if err != nil {
			return err
		}
		defer bao.http.CloseIdleConnections()
		ctx, cancel := context.WithDeadline(ctx, time.Unix(claims.expiresAt, 0))
		defer cancel()
		token, until, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", jwt, claims.accountUID, actor, FoundationTokenTTLSeconds*time.Second)
		if err != nil {
			return err
		}
		ctx, expire := context.WithDeadline(ctx, until)
		defer expire()
		body, err := json.Marshal(parameters)
		if err != nil {
			return errors.New("invalid OpenBao foundation role creation parameters")
		}
		return bao.call(ctx, http.MethodPost, path, token, body, nil)
	}
}
