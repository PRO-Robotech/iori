// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
)

type unavailableRegistrationReader struct{ err error }

func (r unavailableRegistrationReader) CheckRegistration(context.Context, RegistrationQuery) (RegistrationSnapshot, error) {
	return RegistrationSnapshot{}, r.err
}

func TestRegistrationDependencyPreservesOnlyOperatorDiagnosis(t *testing.T) {
	for _, source := range []apierror.DependencySource{apierror.SourcePostgreSQL, apierror.SourceKaname, ""} {
		cause := errors.New("private failure detail")
		if source != "" {
			cause = fmt.Errorf("adapter: %w", apierror.DependencyFor(source, cause))
		}
		c := confirmation{config: ConfirmationConfig{Registry: unavailableRegistrationReader{cause}, Now: time.Now}}
		err := c.checkRegistry(t.Context(), RegistrationQuery{})
		for _, replay := range []bool{false, true} {
			got := confirmationError(registrationReadError(err, replay))
			if apierror.SourceOf(got) != source ||
				!proto.Equal(status.Convert(got).Proto(), status.Convert(apierror.Dependency()).Proto()) {
				t.Fatalf("source %q, replay %v: wrong public status or operator label %q", source, replay, apierror.SourceOf(got))
			}
		}
	}
}
