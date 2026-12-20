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
	"sync"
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
	case len(args) == 6 && args[0] == "publish-application":
		deadline, cancel := context.WithTimeout(ctx, 175*time.Second)
		defer cancel()
		err = kindpublisher.RunApplication(deadline, kindpublisher.ApplicationConfig{AccountID: args[1], ApplicationID: args[2], Source: args[3], Registry: args[4], ServiceAccountUID: args[5]})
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
	trust, err := os.ReadFile("/inputs/import/backend-ca.crt")
	if err != nil || !roots.AppendCertsFromPEM(trust) {
		return errors.New("invalid image import authority trust")
	}
	queue, err := applicationpublish.NewQueueClient(cfg.Registry, roots, func() (tls.Certificate, error) {
		return tls.LoadX509KeyPair("/inputs/import/tls.crt", "/inputs/import/tls.key")
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var carrier publisherReadiness
	var workers sync.WaitGroup
	workers.Go(func() {
		carrier.run(ctx, log, func(attempt context.Context) error {
			return kindpublisher.ReconcileCarrier(attempt, cfg.CarrierDigest, cfg.APIEndpoint)
		})
	})
	// Installation readiness is the carrier's readiness. The application
	// queue is allowed to come up after this Deployment and recover itself.
	workers.Go(func() { controller.Run(ctx, queue, log) })
	status := &http.Server{
		Addr: ":8080", Handler: &carrier, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 3 * time.Second,
		MaxHeaderBytes: 8 << 10,
	}
	defer status.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- status.ListenAndServe() }()
	var serveErr error
	select {
	case serveErr = <-stopped:
	case <-ctx.Done():
	}
	cancel()
	shutdown, finish := context.WithTimeout(context.Background(), 8*time.Second)
	defer finish()
	shutdownErr := status.Shutdown(shutdown)
	workers.Wait()
	return errors.Join(serveErr, shutdownErr)
}
