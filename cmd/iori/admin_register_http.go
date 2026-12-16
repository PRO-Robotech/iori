// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/cookiejar"

	"golang.org/x/net/publicsuffix"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	adminRegistrationAuthBase   = "/iam/v1/auth/"
	adminRegistrationFormLimit  = 16 << 10 // Kaname loginlanehttp maximum body size.
	adminRegistrationReplyLimit = 16 << 10
)

var errAdminRegistrationResponse = errors.New("Kaname returned an invalid response")

type adminRegistrationClient struct {
	origin string
	http   *http.Client
}

func newAdminRegistrationClient(configuredOrigin, caFile string) (*adminRegistrationClient, error) {
	origin, err := ioriclient.NormalizeOrigin(configuredOrigin)
	if err != nil {
		return nil, errors.New("IORI_ADMIN_KANAME_ORIGIN must specify the approved HTTPS origin")
	}
	ca, err := trustedfile.Read(caFile, maxCertFileSize, false)
	if err != nil {
		return nil, errors.New("cannot read the Kaname CA from IORI_ADMIN_CA_FILE")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("IORI_ADMIN_CA_FILE must contain a PEM certificate authority")
	}
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, errors.New("cannot start the Kaname cookie session")
	}
	return &adminRegistrationClient{origin: origin, http: &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
		},
		Timeout: requestTimeout,
		Jar:     jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func (c *adminRegistrationClient) register(ctx context.Context, email string, password []byte) error {
	token, err := c.csrf(ctx, "register")
	if err != nil {
		return err
	}
	return c.submit(ctx, "register", struct {
		Email     string `json:"email"`
		Password  string `json:"password"`
		CSRFToken string `json:"csrfToken"`
	}{Email: email, Password: string(password), CSRFToken: token}, false)
}

func (c *adminRegistrationClient) confirmEmail(ctx context.Context, code []byte) error {
	token, err := c.csrf(ctx, "verify-email-confirm")
	if err != nil {
		return err
	}
	return c.submit(ctx, "verify-email/confirm", struct {
		Code      string `json:"code"`
		CSRFToken string `json:"csrfToken"`
	}{Code: string(code), CSRFToken: token}, true)
}

func (c *adminRegistrationClient) csrf(ctx context.Context, form string) (string, error) {
	var reply struct {
		Token string `json:"csrfToken"`
	}
	if err := c.request(ctx, http.MethodGet, "csrf?form="+form, nil, &reply); err != nil {
		return "", err
	}
	if reply.Token == "" {
		return "", errAdminRegistrationResponse
	}
	return reply.Token, nil
}

func (c *adminRegistrationClient) submit(ctx context.Context, verb string, form any, verified bool) error {
	body, err := json.Marshal(form)
	if err != nil || len(body) > adminRegistrationFormLimit {
		return errors.New("the submitted form exceeds the Kaname size limit")
	}
	var reply struct {
		Session struct {
			EmailVerified *bool `json:"emailVerified"`
		} `json:"session"`
	}
	if err := c.request(ctx, http.MethodPost, verb, body, &reply); err != nil {
		return err
	}
	if reply.Session.EmailVerified == nil || *reply.Session.EmailVerified != verified {
		return errors.New("Kaname returned an unexpected email verification state")
	}
	return nil
}

func (c *adminRegistrationClient) request(ctx context.Context, method, route string, body []byte, reply any) error {
	request, err := http.NewRequestWithContext(ctx, method, c.origin+adminRegistrationAuthBase+route, bytes.NewReader(body))
	if err != nil {
		return errAdminRegistrationResponse
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if method == http.MethodPost {
		request.Header.Set("Origin", c.origin)
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return errors.New("could not connect to the configured Kaname HTTPS origin")
	}
	defer response.Body.Close()
	switch status := response.StatusCode; {
	case status >= 300 && status < 400:
		return errors.New("Kaname returned an unexpected redirect")
	case status == http.StatusTooManyRequests:
		return errors.New("Kaname rate limited the request, try again later")
	case status >= 500:
		return errors.New("Kaname is temporarily unavailable, try again later")
	case status >= 400:
		return errors.New("Kaname rejected the request, check the supplied values")
	case status != http.StatusOK:
		return errAdminRegistrationResponse
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return errAdminRegistrationResponse
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, adminRegistrationReplyLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > adminRegistrationReplyLimit || json.Unmarshal(raw, reply) != nil {
		return errAdminRegistrationResponse
	}
	return nil
}
