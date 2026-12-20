// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package applicationjob provisions the platform worker for an authorized
// application image order and observes its exact Kubernetes Job.
package applicationjob

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	namespace     = "prt-oci-publish"
	accountsPath  = "/api/v1/namespaces/" + namespace + "/serviceaccounts"
	jobsPath      = "/apis/batch/v1/namespaces/" + namespace + "/jobs"
	ownerLabel    = "app.kubernetes.io/managed-by"
	ownerName     = "application-publisher"
	workerName    = "application-publisher-worker"
	accountUIDKey = "iori.pro-robotech.io/publisher-service-account-uid"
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

func (c *Controller) Reconcile(ctx context.Context, request applicationpublish.ReconcileRequest) (applicationpublish.Result, error) {
	order := request.Order
	image, ok := order.Image(c.cfg.Registry)
	if !ok || request.Installation != c.cfg.Installation {
		return applicationpublish.Result{}, errors.New("invalid application image publication order")
	}
	ctx, cancel := context.WithTimeout(ctx, reconcileBudget)
	defer cancel()
	if !request.PermitUntil.IsZero() {
		if !request.AllowsWrite(time.Now()) {
			return applicationpublish.Result{}, errors.New("invalid or expired image publication permit")
		}
		bounded, finish := context.WithDeadline(ctx, request.PermitUntil)
		defer finish()
		ctx = bounded
	}
	client, err := c.api.session()
	if err != nil {
		return applicationpublish.Result{}, err
	}

	account := serviceAccount(order.AccountID + "--" + order.ApplicationID)
	sa, err := client.ensure(ctx, accountsPath, "serviceaccounts", "", account, request.PermitUntil)
	if errors.Is(err, errMissing) && request.PermitUntil.IsZero() {
		return applicationpublish.Result{State: "missing"}, nil
	}
	if err != nil || !matchesAccount(sa, account) {
		return applicationpublish.Result{}, errors.New("could not confirm the owned application publisher ServiceAccount")
	}
	_, digest, _ := strings.Cut(image, "@")
	sum := sha256.Sum256([]byte(order.AccountID + "/" + order.ApplicationID + "/" + digest))
	name := "import-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
	expected := c.cfg.job(order, name, sa.Metadata.UID)
	job, err := client.ensure(ctx, jobsPath, "jobs", "batch", expected, request.PermitUntil)
	if errors.Is(err, errMissing) && request.PermitUntil.IsZero() {
		return applicationpublish.Result{State: "missing"}, nil
	}
	if err != nil || !matchesJob(job, expected) {
		return applicationpublish.Result{}, errors.New("could not confirm the exact application publisher Job")
	}
	confirmed, err := client.read(ctx, accountsPath, "serviceaccounts", "", account.Metadata.Name)
	if err != nil || !matchesAccount(confirmed, account) || confirmed.Metadata.UID != sa.Metadata.UID {
		return applicationpublish.Result{}, errors.New("the application publisher ServiceAccount changed")
	}
	return readJobResult(job.Status, image)
}
