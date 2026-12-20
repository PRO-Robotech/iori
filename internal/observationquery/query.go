// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

const (
	logsPath    = "/select/logsql/query"
	metricsPath = "/api/v1/query_range"
	formType    = "application/x-www-form-urlencoded"
	maxForm     = 4 << 10
)

type endpoint struct {
	url      string
	reply    string
	validate func(url.Values, time.Time) (store.Address, int64)
}

func backendTransport() *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 400 * time.Millisecond}).DialContext,
		ResponseHeaderTimeout: time.Second, IdleConnTimeout: 30 * time.Second,
		MaxConnsPerHost: 8, MaxIdleConnsPerHost: 8, MaxResponseHeaderBytes: 16 << 10,
		DisableCompression: true,
	}
}

type queryHandler struct {
	read            func() (*observationregistry.Registry, error)
	upstream        http.Client
	slots           chan struct{}
	workloadCluster string
}

func newQueryHandler(read func() (*observationregistry.Registry, error), transport http.RoundTripper) *queryHandler {
	return &queryHandler{
		read: read, slots: make(chan struct{}, 16),
		upstream: http.Client{
			Transport: transport, Timeout: 1200 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (h *queryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var backend endpoint
	requestLimit := int64(maxForm)
	switch r.RequestURI {
	case logsPath:
		backend = endpoint{"http://vlsingle-iori-observability.prt-observability.svc:9428" + logsPath,
			"application/stream+json", ingresslogs.ValidateQueryForm}
	case metricsPath:
		backend = endpoint{"http://vmsingle-iori-observability.prt-observability.svc:8428" + metricsPath,
			"application/json", appmetrics.ValidateQueryForm}
	case cnpgmetrics.QueryPath:
		if !jwsv1.ValidID(h.workloadCluster) {
			http.NotFound(w, r)
			return
		}
		backend = endpoint{url: "http://vmsingle-iori-observability.prt-observability.svc:8428" + cnpgmetrics.ExportPath,
			reply: cnpgmetrics.StreamType}
	case workloadusage.QueryPath:
		if !jwsv1.ValidID(h.workloadCluster) {
			http.NotFound(w, r)
			return
		}
		backend = endpoint{url: "http://vmsingle-iori-observability.prt-observability.svc:8428" + workloadusage.PromExport,
			reply: workloadusage.StreamType}
		requestLimit = workloadusage.MaxQueryBytes
	default:
		http.NotFound(w, r)
		return
	}
	if !singleHeader(r.Header, "Content-Type", formType) || !singleHeader(r.Header, "Accept", backend.reply) ||
		len(r.Header.Values("Content-Encoding")) != 0 {
		fail(w, http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, requestLimit) {
		fail(w, http.StatusRequestEntityTooLarge)
		return
	}

	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		fail(w, http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(r.Body)
	var overLimit *http.MaxBytesError
	if errors.As(err, &overLimit) {
		fail(w, http.StatusRequestEntityTooLarge)
		return
	}
	form, parseErr := url.ParseQuery(string(body))
	if err != nil || parseErr != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	switch r.RequestURI {
	case workloadusage.QueryPath:
		export, ok := workloadusage.VictoriaForm(form, h.workloadCluster, time.Now())
		h.serveMetricsExport(w, r, backend, export, ok, workloadusage.MaxReplyBytes)
		return
	case cnpgmetrics.QueryPath:
		export, ok := cnpgmetrics.VictoriaForm(form, h.workloadCluster, time.Now())
		h.serveMetricsExport(w, r, backend, export, ok, cnpgmetrics.MaxReplyBytes)
		return
	}
	address, maxReply := backend.validate(form, time.Now())
	if maxReply == 0 || !spec.ValidComponentID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		fail(w, http.StatusBadRequest)
		return
	}
	logs := r.RequestURI == logsPath
	if logs && (!singleHeader(r.Header, "X-Iori-Account-Id", address.AccountID) ||
		!singleHeader(r.Header, "X-Iori-Application-Id", address.ApplicationID)) {
		http.NotFound(w, r)
		return
	}
	registry, err := h.read()
	if err != nil || registry == nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	tenant, ok, err := registry.LookupScopedTenant(address.AccountID, address.ProjectID, address.ApplicationID)
	if errors.Is(err, observationregistry.ErrConflict) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if !ok {
		w.Header().Set("Content-Type", backend.reply)
		if logs {
			w.WriteHeader(http.StatusOK)
		} else {
			_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"matrix","result":[]}}`)
		}
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, backend.url, strings.NewReader(form.Encode()))
	if err != nil {
		fail(w, http.StatusBadGateway)
		return
	}
	request.Header.Set("Content-Type", formType)
	request.Header.Set("Accept", backend.reply)
	if logs {
		request.Header.Set("AccountID", strconv.FormatUint(uint64(tenant.AccountID), 10))
		request.Header.Set("ProjectID", strconv.FormatUint(uint64(tenant.ProjectID), 10))
	}
	h.reply(w, request, backend.reply, maxReply)
}

func (h *queryHandler) serveMetricsExport(w http.ResponseWriter, r *http.Request, backend endpoint, export url.Values, ok bool, maxReply int64) {
	if !ok {
		fail(w, http.StatusBadRequest)
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, backend.url, strings.NewReader(export.Encode()))
	if err != nil {
		fail(w, http.StatusBadGateway)
		return
	}
	request.Header.Set("Content-Type", formType)
	request.Header.Set("Accept", backend.reply)
	h.reply(w, request, backend.reply, maxReply)
}

func (h *queryHandler) reply(w http.ResponseWriter, request *http.Request, replyType string, maxReply int64) {
	response, err := h.upstream.Do(request)
	if err != nil {
		fail(w, http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Content-Encoding")) != 0 ||
		len(response.Header.Values("Content-Type")) != 1 || err != nil || mediaType != replyType || response.ContentLength > maxReply {
		fail(w, http.StatusBadGateway)
		return
	}
	// Read the bounded reply before writing headers so a truncated or oversized
	// upstream response cannot escape as a partial success.
	body, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || int64(len(body)) > maxReply || request.Context().Err() != nil {
		fail(w, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", replyType)
	_, _ = w.Write(body)
}

func singleHeader(header http.Header, name, expected string) bool {
	values := header.Values(name)
	return len(values) == 1 && values[0] == expected
}

func fail(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}
