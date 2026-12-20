// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	carrierRetry       = 10 * time.Second
	carrierAuditPeriod = 30 * time.Second
	carrierMaxAge      = 90 * time.Second
	carrierTimeout     = 175 * time.Second
)

type publisherReadiness struct {
	lastSuccess atomic.Pointer[time.Time]
}

func (p *publisherReadiness) available(now time.Time) bool {
	last := p.lastSuccess.Load()
	return last != nil && now.Sub(*last) < carrierMaxAge
}

func (p *publisherReadiness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.RequestURI != "/readyz" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !p.available(time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (p *publisherReadiness) run(ctx context.Context, log io.Writer, reconcile func(context.Context) error) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var lastStatus string
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		attempt, cancel := context.WithTimeout(ctx, carrierTimeout)
		err := reconcile(attempt)
		if err == nil {
			err = attempt.Err()
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		interval := carrierAuditPeriod
		status := "Launcher publication verified in Zot"
		if err != nil {
			p.lastSuccess.Store(nil)
			interval = carrierRetry
			status = "Launcher publication unavailable: " + err.Error()
		} else {
			p.lastSuccess.Store(&now)
		}
		if status != lastStatus {
			fmt.Fprintln(log, status)
			lastStatus = status
		}
		timer.Reset(interval)
	}
}
