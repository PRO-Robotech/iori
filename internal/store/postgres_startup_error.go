// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

// WrapPostgresStartupError reports a fixed status and phase at startup while
// preserving the database cause for errors.Is and errors.As.
func WrapPostgresStartupError(status error, phase string, cause error) error {
	return &postgresStartupError{status: status, phase: phase, cause: cause}
}

type postgresStartupError struct {
	status error
	phase  string
	cause  error
}

func (e *postgresStartupError) Error() string {
	return e.status.Error() + ": " + e.phase
}

func (e *postgresStartupError) Unwrap() []error {
	return []error{e.status, e.cause}
}
