// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

var (
	errInstallationKubernetesCredential = errors.New("installation workload requires a current Pod-bound Kubernetes API credential")
	installationProjectedJWT            = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

type installationKubernetesTokenScope struct {
	issuer, audience          string
	namespace, serviceAccount string
	podName, podUID           string
}

func (s installationKubernetesTokenScope) writerUsername() string {
	return "system:serviceaccount:" + s.namespace + ":" + s.serviceAccount
}

func openInstallationKubernetesTokenScope(kube controllerTokenRequest, audience string) (installationKubernetesTokenScope, error) {
	scope := installationKubernetesTokenScope{
		issuer: kube.Issuer, audience: audience, serviceAccount: kube.ServiceAccount,
		namespace: os.Getenv("IORI_CONTROLLER_POD_NAMESPACE"), podName: os.Getenv("IORI_CONTROLLER_POD_NAME"),
		podUID: os.Getenv("IORI_CONTROLLER_POD_UID"),
	}
	if scope.issuer == "" || scope.audience == "" || len(scope.audience) > 512 ||
		!jwsv1.ValidID(scope.namespace) || !jwsv1.ValidID(scope.serviceAccount) || !jwsv1.ValidID(scope.podName) ||
		!jwsv1.ValidJTI(scope.podUID) {
		return installationKubernetesTokenScope{}, errInstallationKubernetesCredential
	}
	for _, character := range scope.audience {
		if character < '!' || character > '~' {
			return installationKubernetesTokenScope{}, errInstallationKubernetesCredential
		}
	}
	return scope, nil
}

func (s installationKubernetesTokenScope) credential(ctx context.Context, file string) (kubeobserve.CredentialProvider, error) {
	read, err := WALGenesisTokenFile(file)
	if err != nil {
		return nil, err
	}
	provider := func(ctx context.Context) (string, error) {
		token, err := read(ctx)
		if err != nil {
			return "", err
		}
		if !s.matches(token, time.Now()) {
			return "", errInstallationKubernetesCredential
		}
		return token, nil
	}
	if _, err := provider(ctx); err != nil {
		return nil, err
	}
	return provider, nil
}

// This check confines the mounted token to the installed API audience and Pod.
// Its signature and Kubernetes identity are authenticated by the pinned API.
func (s installationKubernetesTokenScope) matches(token string, now time.Time) bool {
	if !installationProjectedJWT.MatchString(token) {
		return false
	}
	_, payload, _ := strings.Cut(token, ".")
	payload, _, _ = strings.Cut(payload, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	if err != nil {
		return false
	}
	canonical, err := jcs.Transform(raw)
	defer clear(canonical)
	if err != nil {
		return false
	}
	var claims map[string]json.RawMessage
	var issuer, subject string
	var audience []string
	var expiration int64
	var native map[string]json.RawMessage
	var namespace string
	var pod, account map[string]json.RawMessage
	var podName, podUID, accountName string
	return json.Unmarshal(canonical, &claims) == nil &&
		json.Unmarshal(claims["iss"], &issuer) == nil && issuer == s.issuer &&
		json.Unmarshal(claims["sub"], &subject) == nil && subject == s.writerUsername() &&
		json.Unmarshal(claims["aud"], &audience) == nil && len(audience) == 1 && audience[0] == s.audience &&
		json.Unmarshal(claims["exp"], &expiration) == nil && expiration > now.Unix() &&
		json.Unmarshal(claims["kubernetes.io"], &native) == nil &&
		json.Unmarshal(native["namespace"], &namespace) == nil && namespace == s.namespace &&
		json.Unmarshal(native["pod"], &pod) == nil &&
		json.Unmarshal(pod["name"], &podName) == nil && podName == s.podName &&
		json.Unmarshal(pod["uid"], &podUID) == nil && podUID == s.podUID &&
		json.Unmarshal(native["serviceaccount"], &account) == nil &&
		json.Unmarshal(account["name"], &accountName) == nil && accountName == s.serviceAccount
}
