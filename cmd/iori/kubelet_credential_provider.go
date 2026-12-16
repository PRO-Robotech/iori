// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/distribution/reference"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	credentialProviderVersion    = "credentialprovider.kubelet.k8s.io/v1"
	credentialProviderMaxRequest = 32 << 10
	credentialProviderUsage      = "Usage: iori kubelet-credential-provider --registry HOST[:PORT] [--carrier-image IMAGE@sha256:DIGEST]"
	referenceCheckDigest         = "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

var compactServiceAccountJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

type credentialProviderRequest struct {
	APIVersion                string            `json:"apiVersion"`
	Kind                      string            `json:"kind"`
	Image                     string            `json:"image"`
	ServiceAccountToken       string            `json:"serviceAccountToken"`
	ServiceAccountAnnotations map[string]string `json:"serviceAccountAnnotations"`
}

type credentialProviderResponse struct {
	APIVersion    string                            `json:"apiVersion"`
	Kind          string                            `json:"kind"`
	CacheKeyType  string                            `json:"cacheKeyType"`
	CacheDuration string                            `json:"cacheDuration"`
	Auth          map[string]credentialProviderAuth `json:"auth"`
}

type credentialProviderAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func runKubeletCredentialProvider(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("kubelet-credential-provider", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	registryHost := flags.String("registry", "", "exact OCI registry host and optional port")
	carrierRef := flags.String("carrier-image", "", "digest-pinned carrier image on the same registry")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, credentialProviderUsage)
		return 0
	} else if err != nil || flags.NArg() != 0 || !validCredentialRegistry(*registryHost) {
		fmt.Fprintln(stderr, credentialProviderUsage)
		return 2
	}
	var carrier spec.Image
	if *carrierRef != "" {
		var err error
		carrier, err = spec.ParseImage(*carrierRef)
		if err != nil || carrier.Registry != *registryHost || registry.IsApplicationRepository(carrier.Repository) {
			fmt.Fprintln(stderr, "invalid kubelet carrier image")
			return 2
		}
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, credentialProviderMaxRequest+1))
	defer clear(raw)
	var request credentialProviderRequest
	if err != nil || len(raw) > credentialProviderMaxRequest || json.Unmarshal(raw, &request) != nil ||
		request.APIVersion != credentialProviderVersion || request.Kind != "CredentialProviderRequest" || request.Image == "" {
		fmt.Fprintln(stderr, "invalid kubelet credential provider request")
		return 1
	}
	response := credentialProviderResponse{
		APIVersion: credentialProviderVersion, Kind: "CredentialProviderResponse", CacheKeyType: "Image", CacheDuration: "0s",
	}
	if repository := request.authorizedRepository(*registryHost, carrier); repository != "" {
		response.Auth = map[string]credentialProviderAuth{
			*registryHost + "/" + repository: {Username: "zot", Password: request.ServiceAccountToken},
		}
	}
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		fmt.Fprintln(stderr, "cannot write kubelet credential provider response")
		return 1
	}
	return 0
}

func validCredentialRegistry(host string) bool {
	probe := host + "/probe" + referenceCheckDigest
	image, err := spec.ParseImage(probe)
	if err != nil || image.Registry != host {
		return false
	}
	// Kubelet applies distribution name normalization before looking up credentials.
	normalized, err := reference.ParseNormalizedNamed(probe)
	return err == nil && reference.Domain(normalized) == host
}

func (request credentialProviderRequest) authorizedRepository(host string, carrier spec.Image) string {
	// The kubelet image manager looks up credentials by normalized repository,
	// after stripping the tag and digest. Reuse Iori's strict reference parser.
	value := request.Image
	hasDigest := strings.Contains(value, "@")
	if !hasDigest {
		value += referenceCheckDigest
	}
	image, err := spec.ParseImage(value)
	if err != nil || image.Registry != host {
		return ""
	}
	application, ok := projectedApplicationRepository(request.ServiceAccountToken)
	if !ok {
		return ""
	}
	if image.Repository == application ||
		(image.Repository == carrier.Repository && (!hasDigest || image.Digest == carrier.Digest)) {
		return image.Repository
	}
	return ""
}

// These unverified claims only narrow where the token is returned. Zot
// verifies the signature, issuer, lifetime, audience and bound identity.
func projectedApplicationRepository(token string) (string, bool) {
	if !compactServiceAccountJWT.MatchString(token) {
		return "", false
	}
	_, rest, _ := strings.Cut(token, ".")
	payload, _, _ := strings.Cut(rest, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	var claims struct {
		Subject    string `json:"sub"`
		Kubernetes struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"serviceaccount"`
			Pod struct {
				UID string `json:"uid"`
			} `json:"pod"`
		} `json:"kubernetes.io"`
	}
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return "", false
	}
	workload := claims.Kubernetes
	if workload.Pod.UID == "" || workload.ServiceAccount.UID == "" ||
		claims.Subject != "system:serviceaccount:"+workload.Namespace+":"+workload.ServiceAccount.Name {
		return "", false
	}
	return registry.WorkloadApplicationRepository(workload.Namespace, workload.ServiceAccount.Name)
}
