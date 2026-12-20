// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

type workloadFederationProfile struct {
	ClusterID     string `json:"clusterId"`
	OIDCIssuer    string `json:"oidcIssuer"`
	PublicKeyFile string `json:"publicKeyFile"`
	VaultAudience string `json:"vaultAudience"`
	TTLSeconds    int64  `json:"ttlSeconds"`
}

type workloadIdentityClient interface {
	SubmitWorkloadServiceAccount(context.Context, string, string, string, string, func() error) (ioriclient.WorkloadServiceAccountTicket, ioriclient.ResponseMeta, error)
	PollWorkloadServiceAccount(context.Context, string, string, string, ioriclient.WorkloadServiceAccountTicket) (bool, ioriclient.ResponseMeta, error)
	SubmitWorkloadFederation(context.Context, ioriclient.WorkloadFederationInput, string, func() error) (ioriclient.WorkloadFederationTicket, ioriclient.ResponseMeta, error)
	PollWorkloadFederation(context.Context, ioriclient.WorkloadFederationInput, ioriclient.WorkloadFederationTicket, string) (*ioriclient.WorkloadFederationReceipt, ioriclient.ResponseMeta, error)
}

type workloadIdentityRegistration struct {
	client workloadIdentityClient
	workloadIdentityTrust
}

type workloadIdentityTrust struct {
	trustDigest string
	clusterID   string
	trust       ioriclient.WorkloadFederationInput
}

func newWorkloadIdentityRegistration(p profile, client workloadIdentityClient) (*workloadIdentityRegistration, error) {
	w, err := loadWorkloadIdentityTrust(p)
	if err != nil || w == nil {
		return nil, err
	}
	return &workloadIdentityRegistration{client: client, workloadIdentityTrust: *w}, nil
}

func loadWorkloadIdentityTrust(p profile) (*workloadIdentityTrust, error) {
	configured := p.Registration.WorkloadFederation
	if configured == nil {
		return nil, nil
	}
	if !jwsv1.ValidID(configured.ClusterID) || configured.VaultAudience == p.Audience ||
		configured.VaultAudience == p.Issuer || (p.Vault != nil && configured.VaultAudience == p.Vault.Audience) {
		return nil, errors.New("Iori workload federation requires a cluster and an independent workload Vault audience")
	}
	publicKey, err := trustedfile.Read(configured.PublicKeyFile, 16<<10, false)
	if err != nil {
		return nil, errors.New("cannot read the trusted Kubernetes federation key")
	}
	trust := ioriclient.WorkloadFederationInput{Issuer: configured.OIDCIssuer, IssuerPublicKeyPEM: string(publicKey),
		VaultAudience: configured.VaultAudience, TTLSeconds: configured.TTLSeconds}
	if err := ioriclient.ValidateWorkloadFederationTrust(trust.Issuer, trust.IssuerPublicKeyPEM, trust.VaultAudience, trust.TTLSeconds); err != nil {
		return nil, err
	}
	pin, err := json.Marshal(struct {
		ClusterID string
		Issuer    ioriclient.WorkloadFederationInput
	}{configured.ClusterID, trust})
	if err != nil {
		return nil, errors.New("cannot bind the platform workload identity profile")
	}
	return &workloadIdentityTrust{trustDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(pin)),
		clusterID: configured.ClusterID, trust: trust}, nil
}

func (w *workloadIdentityRegistration) federationInput(record cliintent.Record, progress cliintent.WorkloadIdentityProgress) ioriclient.WorkloadFederationInput {
	address := record.Receipt.ReservationTarget
	input := w.trust
	input.AccountID, input.ApplicationID, input.ServiceAccountID = address.AccountID, address.ApplicationID, progress.ServiceAccountID
	input.ServiceAccountOperationID = progress.AccountOperationID
	input.ReservationOperationID = record.Receipt.OperationID
	return input
}

func (w *workloadIdentityRegistration) register(ctx context.Context, journal *cliintent.Journal,
	subjectID string,
) (ioriclient.ResponseMeta, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	record := journal.Record()
	native := record.NativeRegistration
	if record.Receipt == nil || native == nil || record.Kind != cliintent.ReserveApplication {
		return ioriclient.ResponseMeta{}, cliintent.ErrInvalidRecord
	}
	if native.Pin.WorkloadTrustDigest != w.trustDigest || native.Pin.WorkloadClusterID != w.clusterID {
		return ioriclient.ResponseMeta{}, cliintent.ErrIdentityMismatch
	}
	progress := native.WorkloadIdentity
	address := record.Receipt.ReservationTarget
	if progress.ExpiresAt != "" {
		return ioriclient.ResponseMeta{}, nil
	}
	if meta, err := w.registerAccount(ctx, journal, address, subjectID, &progress); err != nil {
		return meta, err
	}

	input := w.federationInput(record, progress)
	digest, err := ioriclient.PrepareWorkloadFederation(input)
	if err != nil {
		return ioriclient.ResponseMeta{}, err
	}
	if progress.KeyIntentDigest != "" && progress.KeyIntentDigest != digest {
		return ioriclient.ResponseMeta{}, cliintent.ErrBodyMismatch
	}
	if progress.KeyOperationID == "" && progress.KeyIntentDigest != "" {
		return ioriclient.ResponseMeta{}, fmt.Errorf("%w: Kaname workload key operation ID was not received", ioriclient.ErrAmbiguous)
	}
	var rollback *ioriclient.WorkloadFederationAbort
	for {
		if progress.KeyOperationID == "" || rollback != nil {
			if meta, err := w.submitKey(ctx, journal, input, subjectID, digest, rollback); err != nil {
				return meta, err
			}
			progress = journal.Record().NativeRegistration.WorkloadIdentity
		}
		ticket := ioriclient.WorkloadFederationTicket{OperationID: progress.KeyOperationID, ClientID: progress.ClientID,
			IntentDigest: progress.KeyIntentDigest, Origin: native.Pin.Origin, SubjectID: subjectID}
		meta, err := pollNativeWorkloadOperation(ctx, func() (bool, ioriclient.ResponseMeta, error) {
			receipt, meta, err := w.client.PollWorkloadFederation(ctx, input, ticket, subjectID)
			if err != nil || receipt == nil {
				return false, meta, err
			}
			progress.ExpiresAt = receipt.ExpiresAt.UTC().Format(time.RFC3339Nano)
			return true, meta, journal.SaveWorkloadIdentity(progress)
		})
		// Only the original operation's authenticated GET can prove that
		// Kaname rolled back issuance. The journal also bounds replacement
		// to one accepted operation across crashes and explicit resumes.
		if record.Recovered || progress.AbortedKeyOperationID != "" || rollback != nil ||
			!errors.As(err, &rollback) || !rollback.Confirms(ticket) {
			return meta, err
		}
	}
}

func (w *workloadIdentityRegistration) submitKey(ctx context.Context, journal *cliintent.Journal,
	input ioriclient.WorkloadFederationInput, subjectID, digest string, rollback *ioriclient.WorkloadFederationAbort,
) (ioriclient.ResponseMeta, error) {
	var marked bool
	ticket, meta, err := w.client.SubmitWorkloadFederation(ctx, input, subjectID, func() error {
		var err error
		if rollback != nil {
			err = journal.BeginWorkloadKeyReplacement(rollback)
		} else {
			progress := journal.Record().NativeRegistration.WorkloadIdentity
			progress.KeyIntentDigest = digest
			err = journal.SaveWorkloadIdentity(progress)
		}
		marked = err == nil
		return err
	})
	if ticket.OperationID == "" {
		if marked && errors.Is(err, ioriclient.ErrNativeKanameRequestDenied) {
			return meta, errors.Join(err, journal.ClearDeniedWorkloadSubmission())
		}
		if err == nil {
			return meta, ioriclient.ErrAmbiguous
		}
		return meta, err
	}
	progress := journal.Record().NativeRegistration.WorkloadIdentity
	progress.KeyOperationID, progress.ClientID = ticket.OperationID, ticket.ClientID
	if saveErr := journal.SaveWorkloadIdentity(progress); saveErr != nil {
		return meta, fmt.Errorf("%w for Kaname operation %s", saveErr, ticket.OperationID)
	}
	// A terminal response to POST still requires an independent GET.
	var refused *ioriclient.WorkloadFederationAbort
	if errors.As(err, &refused) {
		return meta, nil
	}
	return meta, err
}

func (w *workloadIdentityRegistration) registerAccount(ctx context.Context, journal *cliintent.Journal, address cliintent.Target,
	subjectID string, progress *cliintent.WorkloadIdentityProgress,
) (ioriclient.ResponseMeta, error) {
	if progress.AccountConfirmed {
		return ioriclient.ResponseMeta{}, nil
	}
	if progress.AccountOperationID == "" {
		if progress.AccountStarted {
			return ioriclient.ResponseMeta{}, fmt.Errorf("%w: Kaname workload service account operation ID was not received", ioriclient.ErrAmbiguous)
		}
		ticket, meta, err := w.client.SubmitWorkloadServiceAccount(ctx, address.AccountID, address.ApplicationID, subjectID, journal.Record().Receipt.OperationID, func() error {
			progress.AccountStarted = true
			return journal.SaveWorkloadIdentity(*progress)
		})
		if ticket.OperationID != "" {
			progress.AccountOperationID, progress.ServiceAccountID = ticket.OperationID, ticket.ServiceAccountID
			if saveErr := journal.SaveWorkloadIdentity(*progress); saveErr != nil {
				return meta, fmt.Errorf("%w for Kaname operation %s", saveErr, ticket.OperationID)
			}
		}
		if err != nil {
			if ticket.OperationID == "" && errors.Is(err, ioriclient.ErrNativeKanameRequestDenied) {
				return meta, errors.Join(err, journal.ClearDeniedWorkloadSubmission())
			}
			return meta, err
		}
	}
	ticket := ioriclient.WorkloadServiceAccountTicket{OperationID: progress.AccountOperationID, ServiceAccountID: progress.ServiceAccountID}
	return pollNativeWorkloadOperation(ctx, func() (bool, ioriclient.ResponseMeta, error) {
		done, meta, err := w.client.PollWorkloadServiceAccount(ctx, address.AccountID, address.ApplicationID, subjectID, ticket)
		if err != nil || !done {
			return false, meta, err
		}
		progress.AccountConfirmed = true
		return true, meta, journal.SaveWorkloadIdentity(*progress)
	})
}

func pollNativeWorkloadOperation(ctx context.Context, poll func() (bool, ioriclient.ResponseMeta, error)) (ioriclient.ResponseMeta, error) {
	for {
		done, meta, err := poll()
		if err != nil || done {
			return meta, err
		}
		select {
		case <-ctx.Done():
			return meta, ctx.Err()
		case <-time.After(max(250*time.Millisecond, meta.RetryAfter)):
		}
	}
}
