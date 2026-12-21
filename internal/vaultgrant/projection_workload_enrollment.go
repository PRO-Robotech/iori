// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// WorkloadEnrollmentReader reads the latest WAL-confirmed selection for an
// exact application and cluster. Only a nil result with no error means absence.
type WorkloadEnrollmentReader interface {
	ReadWorkloadEnrollment(ctx context.Context, address store.Address, clusterID string) (*store.WorkloadEnrollment, error)
}

func validNativeWorkload(identity RuntimeBindingIdentity) bool {
	return validNativeWorkloadKey(identity.AccountID, identity.SubjectID, identity.ClientID)
}

func validNativeWorkloadKey(accountID, subjectID, clientID string) bool {
	serviceAccount, ok := strings.CutPrefix(subjectID, "service_account:")
	return ok && ids.IsValid(accountID, "acc") && ids.IsValid(serviceAccount, "sva") && ids.IsValid(clientID, "soc")
}

func validNativeWorkloadAudience(audience string) bool {
	return len(audience) <= 512 && workloaddelivery.ValidSubjectTokenAudience(audience)
}

// checkWorkloadEnrollment returns the selected key's expiry and whether it is current.
// A zero expiry with current=true identifies an enrollment without a Store pin.
func (h *projectionAuthorityHandler) checkWorkloadEnrollment(ctx context.Context, identity RuntimeBindingIdentity,
) (expiresAt time.Time, current bool, err error) {
	if h.nativeWorkloadEnrollments != nil {
		return CurrentWorkloadEnrollment(ctx, h.nativeWorkloadEnrollments, identity, h.nativeWorkloadAudience)
	}
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, false, vaultkv.ErrUnavailable
	}
	return time.Time{}, true, nil
}

// CurrentWorkloadEnrollment verifies the claimed subject and client against the
// current application enrollment in the installed cluster and audience.
// The caller supplies the cluster and audience from its installed configuration.
func CurrentWorkloadEnrollment(ctx context.Context, reader WorkloadEnrollmentReader, identity RuntimeBindingIdentity,
	audience string,
) (time.Time, bool, error) {
	if ctx == nil || ctx.Err() != nil || !protectedDependencies(reader) || !validNativeWorkloadAudience(audience) ||
		!validNativeWorkload(identity) || !jwsv1.ValidID(identity.ProjectID) ||
		!jwsv1.ValidApplicationID(identity.ApplicationID) || !jwsv1.ValidID(identity.ClusterID) {
		return time.Time{}, false, vaultkv.ErrUnavailable
	}
	address := store.Address{AccountID: identity.AccountID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID}
	selection, err := reader.ReadWorkloadEnrollment(ctx, address, identity.ClusterID)
	if err != nil || ctx.Err() != nil {
		return time.Time{}, false, vaultkv.ErrUnavailable
	}
	if selection == nil {
		return time.Time{}, false, nil
	}
	if selection.Address != address || selection.ClusterID != identity.ClusterID ||
		!ids.IsValid(selection.ServiceAccountID, "sva") || !ids.IsValid(selection.ClientID, "soc") ||
		!validNativeWorkloadAudience(selection.Audience) || !registrationversion.Valid(selection.NativeSourceVersion) ||
		!registrationversion.Valid(selection.ExpiresAt) {
		return time.Time{}, false, vaultkv.ErrUnavailable
	}
	if "service_account:"+selection.ServiceAccountID != identity.SubjectID || selection.ClientID != identity.ClientID ||
		selection.Audience != audience || !time.Now().Before(selection.ExpiresAt) {
		return time.Time{}, false, nil
	}
	return selection.ExpiresAt, true, nil
}
