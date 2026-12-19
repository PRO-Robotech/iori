// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	kindServiceCheckSyntax   = "kind-service-check <openbao|trust-manager|zot-anonymous|zot-reader sha256:DIGEST>"
	kindServiceCheckCA       = "/trust/ca.crt"
	kindServiceCheckToken    = "/identity/token"
	kindServiceCheckBudget   = 10 * time.Second
	kindServiceCheckBao      = "https://openbao.prt-openbao.svc.cluster.local:8200/v1/sys/health"
	kindServiceCheckZotHost  = "zot.prt-zot.svc.cluster.local:5000"
	kindServiceCheckZot      = "https://" + kindServiceCheckZotHost
	kindServiceCheckCarrier  = "iori/system/iori-launch-init"
	kindServiceCheckManifest = kindServiceCheckZot + "/v2/" + kindServiceCheckCarrier + "/manifests/"
	kindServiceCheckAccept   = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, " +
		"application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json"
	kindServiceCheckMaxHealth   = 64 << 10
	kindServiceCheckMaxManifest = 4 << 20
)

var kindServiceCheckJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

func runKindServiceCheck(ctx context.Context, args []string, stderr io.Writer) int {
	digest, valid := kindServiceCheckArgs(args)
	if !valid {
		fmt.Fprintln(stderr, "usage: iori-adapter "+kindServiceCheckSyntax)
		return 2
	}
	ca, err := readKindServiceFile(kindServiceCheckCA, 64<<10)
	if err != nil {
		fmt.Fprintln(stderr, "could not read the service CA bundle")
		return 1
	}
	if args[0] == "trust-manager" {
		if err := runKindTrustManagerCheck(ctx, ca); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	client, err := newKindServiceCheckClient(ca)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, kindServiceCheckBudget)
	defer cancel()
	readToken := func() ([]byte, error) { return readKindServiceFile(kindServiceCheckToken, 16<<10) }
	if err := checkKindService(ctx, client, args[0], digest, readToken); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func kindServiceCheckArgs(args []string) (string, bool) {
	if len(args) == 1 && (args[0] == "openbao" || args[0] == "trust-manager" || args[0] == "zot-anonymous") {
		return "", true
	}
	if len(args) != 2 || args[0] != "zot-reader" {
		return "", false
	}
	image, err := spec.ParseImage(kindServiceCheckZotHost + "/" + kindServiceCheckCarrier + "@" + args[1])
	return image.Digest, err == nil
}

func newKindServiceCheckClient(ca []byte) (*http.Client, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid service CA bundle")
	}
	return &http.Client{
		Timeout: kindServiceCheckBudget,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: kindServiceCheckBudget}).DialContext,
			TLSHandshakeTimeout:    kindServiceCheckBudget,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func checkKindService(ctx context.Context, client *http.Client, mode, digest string, readToken func() ([]byte, error)) error {
	switch mode {
	case "openbao":
		return checkKindOpenBao(ctx, client)
	case "zot-anonymous":
		return checkKindZotAnonymous(ctx, client)
	case "zot-reader":
		return checkKindZotReader(ctx, client, digest, readToken)
	default:
		return errors.New("unknown service check")
	}
}

func checkKindOpenBao(ctx context.Context, client *http.Client) error {
	response, err := kindServiceGet(ctx, client, kindServiceCheckBao, "application/json", "")
	if err != nil {
		return errors.New("OpenBao health request failed")
	}
	defer response.Body.Close()
	var health struct {
		Initialized *bool `json:"initialized"`
		Sealed      *bool `json:"sealed"`
		Standby     *bool `json:"standby"`
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return errors.New("OpenBao health did not return HTTP 200 with an unencoded response")
	}
	data, err := readKindServiceBounded(response.Body, kindServiceCheckMaxHealth)
	if err != nil || json.Unmarshal(data, &health) != nil {
		return errors.New("invalid OpenBao health response")
	}
	if health.Initialized == nil || !*health.Initialized || health.Sealed == nil || *health.Sealed || health.Standby == nil || *health.Standby {
		return errors.New("OpenBao is not initialized, unsealed and active")
	}
	return nil
}

func checkKindZotAnonymous(ctx context.Context, client *http.Client) error {
	ready, err := kindServiceGet(ctx, client, kindServiceCheckZot+"/readyz", "", "")
	if err != nil {
		return errors.New("Zot readiness request failed")
	}
	_ = ready.Body.Close()
	if ready.StatusCode != http.StatusOK {
		return errors.New("Zot readiness did not return HTTP 200")
	}
	catalog, err := kindServiceGet(ctx, client, kindServiceCheckZot+"/v2/_catalog", "", "")
	if err != nil {
		return errors.New("Zot anonymous catalog request failed")
	}
	defer catalog.Body.Close()
	if catalog.StatusCode == http.StatusUnauthorized {
		for _, challenge := range catalog.Header.Values("WWW-Authenticate") {
			fields := strings.Fields(challenge)
			if len(fields) != 0 && strings.EqualFold(fields[0], "Bearer") {
				return nil
			}
		}
	}
	return errors.New("Zot anonymous catalog did not return HTTP 401 with a Bearer challenge")
}

func checkKindZotReader(ctx context.Context, client *http.Client, digest string, readToken func() ([]byte, error)) error {
	endpoint := kindServiceCheckManifest + digest
	anonymous, err := kindServiceGet(ctx, client, endpoint, kindServiceCheckAccept, "")
	if err != nil {
		return errors.New("Zot anonymous manifest request failed")
	}
	_ = anonymous.Body.Close()
	if anonymous.StatusCode != http.StatusUnauthorized {
		return errors.New("Zot anonymous manifest did not return HTTP 401")
	}
	credential, err := readToken()
	defer clear(credential)
	token := bytes.TrimSpace(credential)
	if err != nil || !kindServiceCheckJWT.Match(token) {
		return errors.New("invalid projected Zot reader credential")
	}
	manifest, err := kindServiceGet(ctx, client, endpoint, kindServiceCheckAccept, string(token))
	if err != nil {
		return errors.New("Zot reader manifest request failed")
	}
	defer manifest.Body.Close()
	if manifest.StatusCode != http.StatusOK || manifest.Header.Get("Content-Encoding") != "" {
		return errors.New("Zot reader manifest did not return HTTP 200 with an unencoded response")
	}
	if advertised := manifest.Header.Values("Docker-Content-Digest"); len(advertised) > 0 && (len(advertised) != 1 || advertised[0] != digest) {
		return errors.New("Zot reader manifest advertises a different digest")
	}
	data, err := readKindServiceBounded(manifest.Body, kindServiceCheckMaxManifest)
	if err != nil {
		return errors.New("invalid Zot reader manifest response")
	}
	if actual := fmt.Sprintf("sha256:%x", sha256.Sum256(data)); actual != digest {
		return errors.New("Zot reader manifest differs from the pinned digest")
	}
	return nil
}

func kindServiceGet(ctx context.Context, client *http.Client, endpoint, accept, token string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return client.Do(request)
}

func readKindServiceFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readKindServiceBounded(file, limit)
}

func readKindServiceBounded(source io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(source, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("invalid bounded service check input")
	}
	return data, nil
}
