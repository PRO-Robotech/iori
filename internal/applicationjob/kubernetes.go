// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gowebpki/jcs"
)

const (
	kubernetesCA    = "/inputs/kubernetes/ca.crt"
	kubernetesToken = "/inputs/kubernetes/token"
	requestBudget   = 5 * time.Second
	maxReply        = 96 << 10
)

var (
	errMissing = errors.New("application publication object is absent")
	errAPI     = errors.New("application publication Kubernetes API request failed")
	projected  = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

type kubernetes struct {
	client *http.Client
	origin string
	token  func() (string, error)
}

type session struct {
	*kubernetes
	bearer string
}

func openKubernetes(endpoint string) (*kubernetes, error) {
	ca, err := readLocal(kubernetesCA, 64<<10)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid application publisher Kubernetes CA")
	}
	return &kubernetes{
		origin: "https://" + endpoint,
		client: &http.Client{Timeout: requestBudget, Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: requestBudget}).DialContext,
			TLSHandshakeTimeout: requestBudget, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "kubernetes.default.svc", MinVersion: tls.VersionTLS12},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		token: func() (string, error) {
			raw, err := readLocal(kubernetesToken, 32<<10)
			defer clear(raw)
			token := strings.TrimSpace(string(raw))
			if err != nil || !projected.MatchString(token) {
				return "", errors.New("invalid projected application publisher Kubernetes credential")
			}
			return token, nil
		},
	}, nil
}

func readLocal(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("invalid bounded application publisher input")
	}
	return raw, nil
}

func (api *kubernetes) session() (session, error) {
	token, err := api.token()
	return session{kubernetes: api, bearer: token}, err
}

func (s session) request(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	expected := s.origin + path
	req, err := http.NewRequestWithContext(ctx, method, expected, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errAPI
	}
	req.Header.Set("Authorization", "Bearer "+s.bearer)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost || method == http.MethodDelete {
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
	}
	reply, err := s.client.Do(req)
	if err != nil {
		return 0, nil, errAPI
	}
	defer reply.Body.Close()
	if reply.Request.URL.String() != expected {
		return 0, nil, errAPI
	}
	if reply.StatusCode != http.StatusOK && reply.StatusCode != http.StatusCreated && reply.StatusCode != http.StatusAccepted &&
		reply.StatusCode != http.StatusNotFound && reply.StatusCode != http.StatusConflict {
		return reply.StatusCode, nil, errAPI
	}
	media, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return reply.StatusCode, nil, errAPI
	}
	raw, err := io.ReadAll(io.LimitReader(reply.Body, maxReply+1))
	if err != nil || len(raw) == 0 || len(raw) > maxReply || ctx.Err() != nil {
		return reply.StatusCode, nil, errAPI
	}
	if _, err := jcs.Transform(raw); err != nil {
		return reply.StatusCode, nil, errAPI
	}
	return reply.StatusCode, raw, nil
}

func (s session) read(ctx context.Context, path, resource, group, name string) (nativeObject, error) {
	var result nativeObject
	code, raw, err := s.request(ctx, http.MethodGet, path+"/"+name, nil)
	if err == nil && code == http.StatusNotFound && matchesAPIStatus(raw, code, "NotFound", resource, group, name) {
		return result, errMissing
	}
	if err != nil || code != http.StatusOK || json.Unmarshal(raw, &result) != nil {
		return nativeObject{}, errAPI
	}
	return result, nil
}

func (s session) ensure(ctx context.Context, path, resource, group string, expected nativeObject, permitUntil time.Time) (nativeObject, error) {
	name := expected.Metadata.Name
	current, err := s.read(ctx, path, resource, group, name)
	if !errors.Is(err, errMissing) || permitUntil.IsZero() {
		return current, err
	}
	body, err := json.Marshal(expected)
	if err != nil {
		return nativeObject{}, errAPI
	}
	// Check again immediately before each POST, including a Job after an SA
	// readback. Only the caller's own unexpired permit can authorize a create.
	if ctx.Err() != nil || !time.Now().Before(permitUntil) {
		return nativeObject{}, errors.New("application publisher create permit expired")
	}
	code, raw, createErr := s.request(ctx, http.MethodPost, path, body)
	var created nativeObject
	switch {
	case code == http.StatusCreated:
		if createErr != nil || json.Unmarshal(raw, &created) != nil || !created.hasIdentity(expected) {
			return nativeObject{}, errAPI
		}
	case code == http.StatusConflict:
		if createErr != nil || !matchesAPIStatus(raw, code, "AlreadyExists", resource, group, name) {
			return nativeObject{}, errAPI
		}
	case code == 0, code >= 500:
		// A lost response can hide a committed create. Resolve it only by
		// reading the same name. The write is never repeated in this call.
	default:
		return nativeObject{}, errAPI
	}
	saved, err := s.read(ctx, path, resource, group, name)
	if err != nil || (created.Metadata.UID != "" && saved.Metadata.UID != created.Metadata.UID) {
		return nativeObject{}, errAPI
	}
	return saved, nil
}

func matchesAPIStatus(raw []byte, code int, reason, resource, group, name string) bool {
	var status struct {
		APIVersion, Kind, Status, Reason string
		Code                             int
		Details                          struct {
			Name, Group, Kind string
		}
	}
	return json.Unmarshal(raw, &status) == nil && status.APIVersion == "v1" && status.Kind == "Status" &&
		status.Code == code && status.Reason == reason && status.Status == "Failure" &&
		status.Details.Name == name && status.Details.Group == group && status.Details.Kind == resource
}

func (s session) delete(ctx context.Context, path, resource, group string, object nativeObject, until time.Time) error {
	meta := object.Metadata
	if !uidPattern.MatchString(meta.UID) || meta.ResourceVersion == "" || meta.DeletionTime != nil ||
		ctx.Err() != nil || !time.Now().Before(until) {
		return errors.New("invalid image publisher cleanup authorization")
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Foreground",
		"preconditions": map[string]string{"uid": meta.UID, "resourceVersion": meta.ResourceVersion},
	})
	if err != nil {
		return err
	}
	code, raw, err := s.request(ctx, http.MethodDelete, path+"/"+meta.Name, body)
	switch {
	case err == nil && (code == http.StatusOK || code == http.StatusAccepted):
		return nil
	case err == nil && code == http.StatusNotFound && matchesAPIStatus(raw, code, "NotFound", resource, group, meta.Name):
		return nil
	default:
		return errAPI
	}
}
