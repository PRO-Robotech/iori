// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package controllerclient provides separate read and report connections for
// an external controller using Iori's private gRPC API.
package controllerclient

import (
	"context"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"

	"github.com/PRO-Robotech/iori/internal/controllerreport"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Config pins the private origin, its peer URI, and the installed controller.
// Credential returns the current original Kaname bearer for the configured
// private audience and must honor cancellation.
type Config controllertransport.Config

// Reader returns the targets visible to the installed controller.
type Reader interface {
	ListTargets(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error)
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
	Close() error
}

// AccountReader also discovers Projects with assignments to the enrolled actor.
type AccountReader interface {
	Reader
	ListAssignedProjects(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error)
}

// Reporter submits the controller's own signed evidence. Preserve the request
// and idempotency key together before sending and use them to retry.
type Reporter interface {
	ReportAssignmentBarrier(context.Context, *ioriv1.ReportAssignmentBarrierRequest, string) (*operation.Operation, error)
	ReportStatus(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error)
	Close() error
}

// OpenReader returns the reader for controllers with configured Projects.
func OpenReader(cfg Config) (Reader, error) {
	return OpenAccountReader(cfg)
}

// OpenAccountReader opens a read connection with assigned Project discovery.
func OpenAccountReader(cfg Config) (AccountReader, error) {
	client, err := controllertarget.OpenCoordinator(controllertransport.Config(cfg))
	if err != nil {
		return nil, err
	}
	return client, nil
}

// OpenReporter opens a separate connection limited to assignment and status reports.
func OpenReporter(cfg Config) (Reporter, error) {
	client, err := controllerreport.Open(controllertransport.Config(cfg))
	if err != nil {
		return nil, err
	}
	return client, nil
}
