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
		err = serveImagePublisher(ctx)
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

func serveImagePublisher(ctx context.Context) error {
	raw, err := os.ReadFile("/inputs/config/server.json")
	if err != nil || len(raw) > 4096 {
		return errors.New("missing image publisher profile")
	}
	var cfg struct {
		Registry     string `json:"registry"`
		APIServiceIP string `json:"apiServiceIp"`
		AdapterImage string `json:"adapterImage"`
		ToolingImage string `json:"toolingImage"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid publisher settings")
	}
	controller, err := applicationjob.New(applicationjob.Config{Registry: cfg.Registry, APIServiceIP: cfg.APIServiceIP, AdapterImage: cfg.AdapterImage, ToolingImage: cfg.ToolingImage})
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	trust, err := os.ReadFile("/inputs/client/ca.crt")
	if err != nil || !roots.AppendCertsFromPEM(trust) {
		return errors.New("invalid publisher client trust")
	}
	server, err := applicationpublish.Server(cfg.Registry, func() (tls.Certificate, error) {
		return tls.LoadX509KeyPair("/inputs/tls/tls.crt", "/inputs/tls/tls.key")
	}, roots, controller)
	if err != nil {
		return err
	}
	server.SetKeepAlivesEnabled(false)
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServeTLS("", "") }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return err
		}
		if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
