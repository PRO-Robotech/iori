// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package applicationjob provisions the platform worker for an authorized
// application image order and observes its exact Kubernetes Job.
package applicationjob

import (
	"errors"
	"net/netip"
	"regexp"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	namespace       = "prt-oci-publish"
	accountsPath    = "/api/v1/namespaces/" + namespace + "/serviceaccounts"
	jobsPath        = "/apis/batch/v1/namespaces/" + namespace + "/jobs"
	ownerLabel      = "app.kubernetes.io/managed-by"
	ownerName       = "application-publisher"
	workerName      = "application-publisher-worker"
	accountUIDKey   = "iori.pro-robotech.io/publisher-service-account-uid"
	accountOrderKey = "iori.pro-robotech.io/publisher-import-order"
)

var uidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Config struct {
	Installation string
	Registry     string
	APIEndpoint  string
	AdapterImage string
	ToolingImage string
}

type Controller struct {
	cfg Config
	api *kubernetes
}

func New(cfg Config) (*Controller, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	api, err := openKubernetes(cfg.APIEndpoint)
	if err != nil {
		return nil, err
	}
	return &Controller{cfg: cfg, api: api}, nil
}

func (cfg Config) validate() error {
	endpoint, err := netip.ParseAddrPort(cfg.APIEndpoint)
	if err != nil || endpoint.String() != cfg.APIEndpoint || endpoint.Port() != 6443 ||
		!endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() ||
		!applicationpublish.ValidRegistry(cfg.Registry) || cfg.Installation == "" {
		return errors.New("invalid application publisher registry or Kubernetes API pin")
	}
	for _, image := range []string{cfg.AdapterImage, cfg.ToolingImage} {
		if _, err := spec.ParseImage(image); err != nil {
			return errors.New("application publisher worker images must be pinned by SHA-256")
		}
	}
	return nil
}
