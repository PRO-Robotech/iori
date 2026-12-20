// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/adapterstage"
	"github.com/PRO-Robotech/iori/internal/applicationjob"
	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/kindpublisher"
)

func runApplicationPublisher(ctx context.Context, args []string, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 1 && args[0] == "application-publisher":
		err = serveImagePublisher(ctx, stderr)
	case len(args) == 1 && args[0] == "install-application-publisher":
		err = adapterstage.Install("/work")
	case len(args) == 5 && args[0] == "publish-application":
		deadline, cancel := context.WithTimeout(ctx, 175*time.Second)
		defer cancel()
		err = kindpublisher.RunApplication(deadline, kindpublisher.ApplicationConfig{AccountID: args[1], ApplicationID: args[2], Source: args[3], Registry: args[4]})
	default:
		fmt.Fprintln(stderr, "invalid application publisher arguments")
		return 2
	}
	if err != nil {
		// Worker errors are already sanitized by kindpublisher. Server errors
		// can contain transport details and must not be relayed to Pod logs.
		if args[0] == "publish-application" {
			fmt.Fprintln(stderr, err)
		} else {
			fmt.Fprintln(stderr, "could not start or serve the application publisher")
		}
		return 1
	}
	return 0
}

func serveImagePublisher(ctx context.Context, log io.Writer) error {
	raw, err := os.ReadFile("/inputs/config/server.json")
	if err != nil || len(raw) > 4096 {
		return errors.New("missing image publisher profile")
	}
	var cfg struct {
		Installation  string `json:"installationId"`
		Registry      string `json:"registry"`
		APIEndpoint   string `json:"apiEndpoint"`
		AdapterImage  string `json:"adapterImage"`
		ToolingImage  string `json:"toolingImage"`
		CarrierDigest string `json:"carrierDigest"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid publisher settings")
	}
	if err := kindpublisher.ValidateCarrierPublication(cfg.CarrierDigest, cfg.APIEndpoint); err != nil {
		return err
	}
	if cfg.Installation != applicationpublish.KindInstallationID {
		return errors.New("invalid application publisher installation")
	}
	controller, err := applicationjob.New(applicationjob.Config{Installation: cfg.Installation, Registry: cfg.Registry, APIEndpoint: cfg.APIEndpoint, AdapterImage: cfg.AdapterImage, ToolingImage: cfg.ToolingImage})
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	trust, err := os.ReadFile("/inputs/client/ca.crt")
	if err != nil || !roots.AppendCertsFromPEM(trust) {
		return errors.New("invalid publisher client trust")
	}
	server, err := applicationpublish.Server(cfg.Registry, cfg.Installation, func() (tls.Certificate, error) {
		return tls.LoadX509KeyPair("/inputs/tls/tls.crt", "/inputs/tls/tls.key")
	}, roots, controller)
	if err != nil {
		return err
	}
	defer server.Close()
	server.SetKeepAlivesEnabled(false)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var carrier publisherReadiness
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		carrier.run(ctx, log, func(attempt context.Context) error {
			return kindpublisher.ReconcileCarrier(attempt, cfg.CarrierDigest, cfg.APIEndpoint)
		})
	}()
	handler := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !carrier.available(time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	})
	status := &http.Server{
		Addr: ":8080", Handler: &carrier, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 3 * time.Second,
		MaxHeaderBytes: 8 << 10,
	}
	defer status.Close()
	stopped := make(chan error, 2)
	go func() { stopped <- status.ListenAndServe() }()
	go func() { stopped <- server.ListenAndServeTLS("", "") }()
	var serveErr error
	select {
	case serveErr = <-stopped:
	case <-ctx.Done():
	}
	cancel()
	shutdown, finish := context.WithTimeout(context.Background(), 8*time.Second)
	defer finish()
	shutdownErr := server.Shutdown(shutdown)
	<-workerDone
	return errors.Join(serveErr, shutdownErr)
}
