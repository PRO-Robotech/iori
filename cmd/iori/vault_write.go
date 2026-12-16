// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errVaultValues = errors.New("cannot read a protected Iori values file containing one nonempty JSON object of string values")
	errVaultWait   = errors.New("Iori Vault operations do not wait for an application revision")
)

func runVaultWrite(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	kind, action, _ := vaultCommand(cmd.name)
	mutation := cliintent.VaultMutation{
		Action: action, EnvironmentID: cmd.envID, ItemID: cmd.vaultID, Name: cmd.vaultName,
		ExpectedVersion: cmd.vaultVersion,
	}
	if cmd.valuesFile != "" {
		path, err := filepath.Abs(cmd.valuesFile)
		if err != nil {
			fmt.Fprintln(stderr, errVaultValues)
			return 2
		}
		mutation.ValuesPath = path
	}
	write, err := prepareVaultWrite(kind, mutation)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return mutationExitCode(err)
	}
	defer clear(write.Body())

	session, code, err := profileClient(ctx, cmd.profile, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	journal, err := cliintent.CreateVault(ctx, cmd.intentFile, cliintent.Kind(kind), session.client.Origin(), session.actor, mutation, write.Body())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return mutationExitCode(err)
	}
	defer journal.Close()
	result, err := applyVaultIntent(ctx, session, journal, write, stderr)
	if err != nil {
		writeRequestError(stderr, result.meta, err)
	}
	return writeVaultResult(stdout, stderr, result, mutationExitCode(err))
}

func prepareVaultWrite(kind string, mutation cliintent.VaultMutation) (ioriclient.VaultWrite, error) {
	var values map[string]string
	var err error
	targetID := mutation.ItemID
	if mutation.Action == "create" {
		targetID = mutation.EnvironmentID
	}
	if mutation.Action != "delete" {
		values, err = readVaultValues(mutation.ValuesPath)
		if err != nil {
			return ioriclient.VaultWrite{}, err
		}
	}
	return ioriclient.PrepareVaultWrite(vaultinput.Input{
		Kind: kind, Operation: mutation.Action, TargetID: targetID, Name: mutation.Name,
		ExpectedVersion: mutation.ExpectedVersion, Values: values,
	})
}

func readVaultValues(path string) (map[string]string, error) {
	raw, err := trustedfile.Read(path, 256<<10, true)
	if err != nil {
		return nil, errVaultValues
	}
	defer clear(raw)
	if !json.Valid(raw) {
		return nil, errVaultValues
	}
	body := append([]byte(`{"values":`), raw...)
	body = append(body, '}')
	defer clear(body)
	values := new(ioriv1.CreateVaultItemRequest)
	if wirejson.Validate(body, values.ProtoReflect().Descriptor()) != nil ||
		(protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(body, values) != nil ||
		len(values.GetValues()) == 0 {
		return nil, errVaultValues
	}
	return values.GetValues(), nil
}

func applyVaultIntent(ctx context.Context, session profileSession, journal *cliintent.Journal,
	write ioriclient.VaultWrite, stderr io.Writer,
) (mutationResult, error) {
	if err := checkVaultIntent(session, journal, write); err != nil {
		return mutationResult{}, err
	}
	if _, err := fmt.Fprintln(stderr, "Iori intent file", journal.Path()); err != nil {
		return mutationResult{}, errors.New("cannot report the Iori intent path")
	}
	policy, enabled := ctx.Value(vaultRecoveryPolicyKey{}).(vaultRecoveryPolicy)
	action := journal.Record().Vault.Action
	if enabled && (action == "create" || action == "update") {
		return recoverVaultIntent(ctx, policy, session, journal, write, stderr)
	}
	return submitVaultIntent(ctx, session, journal, write, stderr, false)
}

func checkVaultIntent(session profileSession, journal *cliintent.Journal, write ioriclient.VaultWrite) error {
	record := journal.Record()
	if err := record.CheckIdentity(session.client.Origin(), session.actor); err != nil {
		return err
	}
	method, path := write.Request()
	if method != record.Method || path != record.Path {
		return cliintent.ErrBodyMismatch
	}
	return journal.CheckVaultBody(write.Body())
}

func submitVaultIntent(ctx context.Context, session profileSession, journal *cliintent.Journal,
	write ioriclient.VaultWrite, stderr io.Writer, recovering bool,
) (mutationResult, error) {
	record := journal.Record()
	op, meta, err := session.client.WriteVaultItem(ctx, write, record.IdempotencyKey)
	if err != nil {
		if recovering && meta.HTTPStatus == http.StatusOK && meta.Failure == "" && errors.Is(err, ioriclient.ErrAmbiguous) {
			err = fmt.Errorf("Iori Vault returned an invalid HTTP 200 operation response: %w", err)
		}
		return vaultFailedAttempt(journal, meta, err, stderr, recovering)
	}
	receipt, err := ioriclient.DecodeVaultReceipt(op, session.actor.SubjectID)
	if err != nil || !write.MatchesKeys(receipt.GetItem().GetKeys()) || record.CheckVaultReceipt(op.GetId(), receipt) != nil {
		err = ioriclient.ErrAmbiguous
		if recovering {
			err = fmt.Errorf("Iori Vault operation receipt differs from the saved intent: %w", err)
		}
		return vaultFailedAttempt(journal, meta, err, stderr, recovering)
	}
	err = journal.SaveVaultReceipt(op.GetId(), receipt, meta.RequestID)
	if err != nil && recovering {
		return mutationResult{meta: meta}, fmt.Errorf("Iori Vault receipt could not be durably saved: %w", err)
	}
	return mutationResult{operation: op, vaultReceipt: receipt, meta: meta}, err
}

func vaultFailedAttempt(journal *cliintent.Journal, meta ioriclient.ResponseMeta, requestErr error,
	stderr io.Writer, recovering bool,
) (mutationResult, error) {
	if err := saveFailedAttempt(journal, meta, requestErr); err != nil {
		if recovering {
			return mutationResult{meta: meta}, fmt.Errorf("Iori Vault attempt could not be durably saved: %w", err)
		}
		fmt.Fprintln(stderr, err)
	}
	return mutationResult{meta: meta}, requestErr
}

func resumeVault(ctx context.Context, session profileSession, journal *cliintent.Journal,
	record cliintent.Record, stderr io.Writer,
) (mutationResult, error) {
	if record.Receipt != nil {
		op, meta, err := session.client.GetOperation(ctx, record.Receipt.OperationID)
		if err != nil {
			return mutationResult{meta: meta}, err
		}
		receipt, err := ioriclient.DecodeVaultReceipt(op, session.actor.SubjectID)
		if err != nil {
			return mutationResult{meta: meta}, err
		}
		if err := record.CheckVaultReceipt(op.GetId(), receipt); err != nil {
			return mutationResult{meta: meta}, err
		}
		return mutationResult{operation: op, vaultReceipt: receipt, meta: meta}, nil
	}
	if record.Attempt != nil && record.Attempt.Conflict != "" {
		return mutationResult{meta: ioriclient.ResponseMeta{RequestID: record.Attempt.RequestID}},
			fmt.Errorf("%w (%s)", errSavedConflict, record.Attempt.Conflict)
	}
	write, err := prepareVaultWrite(string(record.Kind), *record.Vault)
	if err != nil {
		return mutationResult{}, err
	}
	defer clear(write.Body())
	return applyVaultIntent(ctx, session, journal, write, stderr)
}

func writeVaultResult(stdout, stderr io.Writer, result mutationResult, code int) int {
	if result.vaultReceipt != nil {
		if err := writeResult(stdout, "operation get", result.operation); err != nil {
			fmt.Fprintln(stderr, "cannot write the Iori response")
			return 1
		}
	}
	return code
}
