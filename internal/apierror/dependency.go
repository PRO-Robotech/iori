// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apierror

import (
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// DependencySource is an operator-facing label. It is never serialized to a client.
type DependencySource string

const (
	SourceKaname           DependencySource = "kaname"
	SourceOCIResolver      DependencySource = "oci_resolver"
	SourceRouteResolver    DependencySource = "route_resolver"
	SourceDatabaseResolver DependencySource = "database_resolver"
	SourcePostgreSQL       DependencySource = "postgresql"
	SourceStorageCapacity  DependencySource = "postgresql_capacity"
	SourceWALAuthority     DependencySource = "wal_authority"
	SourceVictoriaMetrics  DependencySource = "victoria_metrics"
	SourceVictoriaLogs     DependencySource = "victoria_logs"
)

type dependencyFailure struct {
	source DependencySource
	cause  error
}

var dependencyStatus = status.Convert(Detail(codes.Unavailable, "DEPENDENCY_UNAVAILABLE",
	"required dependency is unavailable", "retry_same_request", true))

// DependencyFor preserves a dependency diagnosis across service boundaries
// while exposing only the canonical dependency error to clients.
func DependencyFor(source DependencySource, err error) error {
	var failure *dependencyFailure
	if errors.As(err, &failure) {
		return failure
	}
	return &dependencyFailure{source: source, cause: err}
}

func SourceOf(err error) DependencySource {
	var failure *dependencyFailure
	if errors.As(err, &failure) {
		return failure.source
	}
	return ""
}

func (f *dependencyFailure) Error() string { return Dependency().Error() }
func (f *dependencyFailure) Unwrap() error { return f.cause }
func (f *dependencyFailure) GRPCStatus() *status.Status {
	return dependencyStatus
}
