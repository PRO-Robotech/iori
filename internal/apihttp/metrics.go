// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics measures the HTTP edge through the final response using fixed RPC names.
type Metrics struct {
	duration *prometheus.HistogramVec
	handled  *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "iori_http_server_handling_seconds",
		Help: "Elapsed time from Iori HTTP admission through the final response.",
		// Include the contractual latency thresholds and the 3s attempt budget.
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.45, 0.6, 0.7, 0.8, 1, 1.2, 1.5, 2, 2.2, 2.5, 2.8, 3, 5, 10},
	}, []string{"rpc", "variant", "outcome"})
	handled := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "iori_http_server_handled_total",
		Help: "Number of Iori HTTP responses by RPC and status.",
	}, []string{"rpc", "variant", "http_status"})
	if err := reg.Register(duration); err != nil {
		return nil, err
	}
	if err := reg.Register(handled); err != nil {
		reg.Unregister(duration)
		return nil, err
	}
	return &Metrics{duration: duration, handled: handled}, nil
}

func (m *Metrics) observe(rpc, variant string, status int, elapsed time.Duration) {
	outcome := "error"
	code := "none"
	if status != 0 {
		code = strconv.Itoa(status)
		if status < 400 {
			outcome = "ok"
		}
	}
	m.duration.WithLabelValues(rpc, variant, outcome).Observe(elapsed.Seconds())
	m.handled.WithLabelValues(rpc, variant, code).Inc()
}

type responseStatus struct {
	http.ResponseWriter
	code int
}

func (w *responseStatus) WriteHeader(code int) {
	if w.code == 0 && code >= 200 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseStatus) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *responseStatus) Unwrap() http.ResponseWriter { return w.ResponseWriter }
