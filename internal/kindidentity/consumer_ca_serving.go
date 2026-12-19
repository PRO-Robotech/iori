// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	consumerCAServingAnchor = "openbao-server.ca.crt"
	consumerCAServingName   = "openbao-serving-ca"
	consumerCAHealthURL     = "https://" + OpenBaoServerName + ":8200/v1/sys/health"
	maxConsumerCAHealth     = 16 << 10
)

func verifyConsumerServingCA(ctx context.Context, ca []byte) error {
	client, err := newConsumerServingCAClient(ca)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return readConsumerCAHealth(ctx, client)
}

func newConsumerServingCAClient(ca []byte) (*http.Client, error) {
	issuer, err := trustedKindCA(string(ca), "Iori Kind openbao-server CA", kindPKICATTL, 0, time.Now())
	if err != nil || string(trustManagerPEM(issuer)) != string(ca) {
		return nil, errors.New("invalid OpenBao serving CA projection")
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	client := newAPIClient(roots, OpenBaoServerName)
	transport := client.Transport.(*http.Transport)
	transport.DisableKeepAlives = true
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	return client, nil
}

func readConsumerCAHealth(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, consumerCAHealthURL, nil)
	if err != nil {
		return errors.New("could not prepare the OpenBao serving health check")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("OpenBao serving health TLS request failed")
	}
	defer resp.Body.Close()
	types := resp.Header.Values("Content-Type")
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		len(resp.Header.Values("Content-Encoding")) != 0 || len(types) != 1 {
		return errors.New("OpenBao serving health did not return a verified HTTP 200 JSON response")
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil || media != "application/json" ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return errors.New("OpenBao serving health did not return a verified HTTP 200 JSON response")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxConsumerCAHealth+1))
	if err != nil || len(raw) > maxConsumerCAHealth || ctx.Err() != nil {
		return errors.New("invalid OpenBao serving health diagnostics")
	}
	health, err := nativecreate.DecodeObject(raw)
	performanceStandby, reportsPerformanceStandby := health["performance_standby"]
	if err != nil || health["initialized"] != true || health["sealed"] != false || health["standby"] != false ||
		(reportsPerformanceStandby && performanceStandby != false) {
		return errors.New("OpenBao serving health is not active, initialized and unsealed")
	}
	return nil
}
