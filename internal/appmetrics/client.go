// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	queryTimeout = 1500 * time.Millisecond
	maxReply     = 128 << 10
	queryPath    = "/api/v1/query_range"
)

var ErrUnavailable = errors.New("application metrics backend unavailable")

type Client struct {
	endpoint string
	http     *http.Client
}

// New connects to an installed HTTPS query endpoint using a dedicated mTLS identity.
func New(queryRangeURL string, credentials *tls.Config) (*Client, error) {
	parsed, err := url.Parse(queryRangeURL)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" ||
		strings.ContainsAny(queryRangeURL, "?#\\%") || path.Clean(parsed.Path) != parsed.Path ||
		!strings.HasSuffix(parsed.Path, queryPath) || credentials == nil || credentials.InsecureSkipVerify ||
		credentials.RootCAs == nil || credentials.RootCAs.Equal(x509.NewCertPool()) || len(credentials.Certificates) != 1 ||
		len(credentials.Certificates[0].Certificate) == 0 || credentials.Certificates[0].PrivateKey == nil {
		return nil, errors.New("application metrics requires a fixed HTTPS query_range endpoint and dedicated mTLS credentials")
	}
	origin, err := ioriclient.NormalizeOrigin("https://" + parsed.Host)
	if err != nil {
		return nil, errors.New("application metrics requires a valid HTTPS origin")
	}

	// This transport never uses environment proxies, redirects or caller-supplied headers.
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: queryTimeout}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs: credentials.RootCAs.Clone(), Certificates: credentials.Certificates, MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout: queryTimeout, ResponseHeaderTimeout: queryTimeout,
		MaxIdleConnsPerHost: 4, MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
	}
	return &Client{
		endpoint: origin + parsed.EscapedPath(),
		http: &http.Client{
			Transport: transport, Timeout: queryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Read performs one bounded range query and projects its single unlabeled aggregate.
func (c *Client) Read(ctx context.Context, address store.Address, query Query) ([]Sample, error) {
	if !query.Valid(time.Now()) {
		return nil, ErrUnavailable
	}
	selectExpr, ok := expression(query, address)
	if !ok {
		return nil, ErrUnavailable
	}
	input := url.Values{
		"query": {selectExpr}, "start": {strconv.FormatInt(query.Start, 10)}, "end": {strconv.FormatInt(query.End, 10)},
		"step": {strconv.FormatInt(query.Step, 10)},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(input.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" || response.ContentLength > maxReply {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || len(raw) > maxReply || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return project(raw, query)
}

func project(raw []byte, query Query) ([]Sample, error) {
	var response struct {
		Status    string
		IsPartial bool
		Data      struct {
			ResultType string
			Result     *[]struct {
				Metric *map[string]string
				Values *[][]json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(raw, &response); err != nil || response.Status != "success" || response.IsPartial ||
		response.Data.ResultType != "matrix" || response.Data.Result == nil || len(*response.Data.Result) > 1 {
		return nil, ErrUnavailable
	}
	if len(*response.Data.Result) == 0 {
		return []Sample{}, nil
	}
	series := (*response.Data.Result)[0]
	if series.Metric == nil || len(*series.Metric) != 0 || series.Values == nil || int64(len(*series.Values)) > query.pointCount() {
		return nil, ErrUnavailable
	}
	samples := make([]Sample, 0, len(*series.Values))
	for _, pair := range *series.Values {
		if len(pair) != 2 {
			return nil, ErrUnavailable
		}
		timestamp, err := strconv.ParseInt(string(pair[0]), 10, 64)
		if err != nil || timestamp < query.Start || timestamp > query.End || (timestamp-query.Start)%query.Step != 0 ||
			(len(samples) != 0 && timestamp <= samples[len(samples)-1].Timestamp) {
			return nil, ErrUnavailable
		}
		var valueText string
		if err := json.Unmarshal(pair[1], &valueText); err != nil || valueText == "" {
			return nil, ErrUnavailable
		}
		value, err := strconv.ParseFloat(valueText, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return nil, ErrUnavailable
		}
		samples = append(samples, Sample{Timestamp: timestamp, Value: value})
	}
	return samples, nil
}
