// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type workloadEnrollmentClient interface {
	EnrollWorkloadIdentity(context.Context, ioriclient.WorkloadEnrollmentInput, string, string,
		ioriclient.CredentialProvider) (*operation.Operation, ioriclient.ResponseMeta, error)
}

// enrollWorkloadIdentity uses the durable Kaname issuance even if an earlier
// version of the CLI stopped after recording it.
func enrollWorkloadIdentity(ctx context.Context, journal *cliintent.Journal, client workloadEnrollmentClient,
	credentials ioriclient.CredentialProvider,
) (ioriclient.ResponseMeta, error) {
	record := journal.Record()
	key, err := record.WorkloadEnrollmentKey()
	if err != nil {
		return ioriclient.ResponseMeta{}, err
	}
	progress := record.NativeRegistration.WorkloadIdentity
	if progress.EnrollmentOperationID != "" {
		return ioriclient.ResponseMeta{}, nil
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, progress.ExpiresAt)
	if err != nil {
		return ioriclient.ResponseMeta{}, cliintent.ErrInvalidReceipt
	}
	address := record.Receipt.ReservationTarget
	input := ioriclient.WorkloadEnrollmentInput{
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		ClusterID: record.NativeRegistration.Pin.WorkloadClusterID, ServiceAccountID: progress.ServiceAccountID,
		ServiceAccountOperationID: progress.AccountOperationID,
		ClientID:                  progress.ClientID, KanameOperationID: progress.KeyOperationID, ExpiresAt: expiresAt,
	}
	op, meta, err := client.EnrollWorkloadIdentity(ctx, input, key, record.Actor.SubjectID, credentials)
	if err != nil {
		return meta, err
	}
	if !ids.IsValid(op.GetId(), "ior") {
		return meta, ioriclient.ErrAmbiguous
	}
	progress.EnrollmentOperationID = op.GetId()
	if err := journal.SaveWorkloadIdentity(progress); err != nil {
		return meta, fmt.Errorf("cannot save Iori workload enrollment receipt: %w", err)
	}
	return meta, nil
}
