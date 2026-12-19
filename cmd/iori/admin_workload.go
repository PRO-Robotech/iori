// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const adminWorkloadUsage = `Usage in iori admin attach console:
  workload grant --app-intent FILE --env ENV_ID (--secret SECRET_ID | --config CONFIG_ID | --database REQUEST_ID) [--binding BINDING_ID]
  workload revoke --app-intent FILE --env ENV_ID (--secret SECRET_ID | --config CONFIG_ID | --database REQUEST_ID) --binding BINDING_ID
Use --binding with grant to confirm an existing binding.
Recover the PostgreSQL registration version with --binding in the console that submitted the grant.
Sign in with auth login --acr 2 and auth login --registration --acr 2.`

const adminWorkloadGrantTimeout = 60 * time.Second

var (
	errAdminWorkloadPrimaryLogin      = errors.New("workload commands require the current Iori browser login at ACR 2")
	errAdminWorkloadRegistrationLogin = errors.New("workload commands require the current Kaname registration login at ACR 2")
	errAdminWorkloadGrantDeadline     = errors.New("Kaname workload grant confirmation deadline")
)

type adminWorkloadOptions struct {
	revoke                                         bool
	intentFile, envID, itemKind, itemID, bindingID string
}

func parseAdminWorkload(args []string) (adminWorkloadOptions, error) {
	var options adminWorkloadOptions
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return options, flag.ErrHelp
	}
	if args[0] != "grant" && args[0] != "revoke" {
		return options, errors.New("use workload grant or workload revoke")
	}
	options.revoke = args[0] == "revoke"
	flags := flag.NewFlagSet("workload "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	seen := make(map[string]bool)
	bind := func(name string, into *string) {
		flags.Func(name, "", func(value string) error {
			if value == "" || seen[name] {
				return errors.New("expected one explicit value")
			}
			seen[name] = true
			*into = value
			return nil
		})
	}
	var secret, config, database string
	bind("app-intent", &options.intentFile)
	bind("env", &options.envID)
	bind("secret", &secret)
	bind("config", &config)
	bind("database", &database)
	bind("binding", &options.bindingID)
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return options, err
	} else if err != nil || flags.NArg() != 0 {
		return options, errors.New("invalid workload arguments")
	}
	switch {
	case vaultinput.ValidItemID("secret", secret) && config == "" && database == "":
		options.itemKind, options.itemID = "secret", secret
	case vaultinput.ValidItemID("config", config) && secret == "" && database == "":
		options.itemKind, options.itemID = "config", config
	case databaseidentity.ValidRequestID(database) && secret == "" && config == "":
		options.itemKind, options.itemID = "database", database
	default:
		return options, errors.New("select one Secret ID, Config ID or PostgreSQL request ID")
	}
	if options.intentFile == "" || !validPromotionEnvironmentID(options.envID) {
		return options, errors.New("specify an Application intent file and one canonical Environment ID")
	}
	if (options.revoke || options.bindingID != "") && !ids.IsValid(options.bindingID, "acb") {
		return options, errors.New("specify a canonical Kaname binding ID")
	}
	return options, nil
}

func runAdminWorkload(ctx context.Context, primary profile, args []string, stdout, stderr io.Writer) int {
	options, err := parseAdminWorkload(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, adminWorkloadUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	workspace := adminTunnelWorkspace(ctx)
	if !filepath.IsAbs(workspace) || !validAdminTunnelFile(workspace, options.intentFile) {
		fmt.Fprintln(stderr, "The attached console uses files in the current session only.")
		return 2
	}
	options.intentFile = filepath.Join(workspace, filepath.Base(options.intentFile))
	if err := executeAdminWorkload(ctx, primary, options, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, errAdminWorkloadPrimaryLogin) || errors.Is(err, errAdminWorkloadRegistrationLogin) {
			return 3
		}
		if errors.Is(err, ioriclient.ErrProjectGrantConflict) {
			return 6
		}
		return mutationExitCode(err)
	}
	return 0
}

func executeAdminWorkload(ctx context.Context, primary profile, options adminWorkloadOptions, stdout, stderr io.Writer) error {
	if _, file := os.LookupEnv("IORI_TOKEN_FILE"); file || vaultFileMode() {
		return errors.New("workload commands require the console's browser login and registration login")
	}
	const name = "default"
	native, err := primary.registrationLoginProfile()
	if err != nil {
		return err
	}
	trust, err := newWorkloadIdentityRegistration(primary, nil)
	if err != nil {
		return err
	}
	if trust == nil {
		return errors.New("workload federation is unavailable for this installation")
	}
	verifier, err := primary.verifier()
	if err != nil {
		return err
	}
	path, err := credentialPath(name)
	if err != nil {
		return err
	}
	primarySource := verifiedStoredCredentialProvider(verifier, primary, path, false)
	primaryCredentials := func(ctx context.Context) (ioriclient.Credential, error) {
		verified, err := primarySource(ctx)
		if err != nil || !acrlevel.Satisfies(verified.ACR, registrationACR) {
			return ioriclient.Credential{}, errAdminWorkloadPrimaryLogin
		}
		return verified.Credential, nil
	}
	current, err := primaryCredentials(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	user, human := strings.CutPrefix(current.SubjectID, "user:")
	if err != nil || !human || !ids.IsValid(user, "usr") {
		return errAdminWorkloadPrimaryLogin
	}
	actor := credentialActor(current)
	nativeCredentials, err := primary.registrationCredentialProvider(name, actor, verifier, native)
	if err != nil {
		return err
	}
	if _, err := nativeCredentials(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errAdminWorkloadRegistrationLogin
	}
	iori, err := ioriclient.New(ioriclient.Config{
		Origin: primary.APIURL, CAFile: primary.CAFile,
		Credentials: actorProvider(primaryCredentials, actor), RetryRateLimitedReads: true,
	})
	if err != nil {
		return err
	}
	defer iori.CloseIdleConnections()
	kaname, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: native.Audience, CAFile: native.CAFile, Credentials: nativeCredentials,
	})
	if err != nil {
		return err
	}
	defer kaname.CloseIdleConnections()

	journal, err := cliintent.Open(ctx, options.intentFile)
	if err != nil {
		return err
	}
	defer journal.Close()
	pin := cliintent.NativeRegistrationPin{Origin: native.Audience, ClientID: native.PortalClientID,
		WorkloadTrustDigest: trust.trustDigest, WorkloadClusterID: trust.clusterID}
	grant, deadline, err := resolveAdminWorkloadGrant(ctx, iori, kaname, journal.Record(), actor, pin, trust.trust.VaultAudience, options)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if !options.revoke {
		var stopGrant context.CancelFunc
		ctx, stopGrant = context.WithTimeoutCause(ctx, adminWorkloadGrantTimeout, errAdminWorkloadGrantDeadline)
		defer stopGrant()
	}

	state, err := ioriStateDir()
	if err != nil {
		return err
	}
	file, err := adminProjectGrantFile(state, native.Audience, actor.SubjectID, grant)
	if err != nil {
		return err
	}
	var ticket ioriclient.KanameProjectGrantTicket
	var databaseVersion string
	status := "ACTIVE"
	switch {
	case options.revoke:
		status = "REVOKED"
		revokeCtx, done := context.WithTimeout(ctx, adminProjectPollTimeout)
		ticket, err = kaname.RevokeWorkloadGrant(revokeCtx, actor.SubjectID, grant, options.bindingID)
		done()
		if err != nil {
			reportWorkloadRevokeRecovery(ctx, stderr, options, ticket, err)
			return err
		}
		if err := clearRevokedWorkloadTicket(file, ticket.BindingID); err != nil {
			return err
		}
	case options.bindingID != "":
		ticket.BindingID = options.bindingID
	default:
		var registerDatabase func(context.Context) (*adminDatabaseGrantRegistration, error)
		if options.itemKind == "database" {
			registerDatabase = func(ctx context.Context) (*adminDatabaseGrantRegistration, error) {
				source := grant.Targets[0].GetId()
				version, err := kaname.RegisterDatabase(ctx, grant.ProjectID, options.envID, source, actor.SubjectID)
				if err != nil {
					return nil, fmt.Errorf("register the PostgreSQL order in Kaname before granting workload access: %w", err)
				}
				return &adminDatabaseGrantRegistration{SourceID: source, Version: version}, nil
			}
		}
		ticket, _, err = completeAdminProjectGrant(ctx, kaname, actor.SubjectID, grant, file, stderr, registerDatabase)
		if err != nil {
			if ticket.BindingID != "" {
				fmt.Fprintln(stderr, "Kaname workload binding", ticket.BindingID)
			}
			var operationTimeout *adminProjectPollTimeoutError
			if errors.As(err, &operationTimeout) {
				return fmt.Errorf("workload_grant_operation_timeout while waiting for Kaname operation %s. Resume the same grant command. %w", ticket.OperationID, err)
			}
			return err
		}
	}
	if !options.revoke {
		read := func(ctx context.Context, subject string, grant ioriclient.KanameProjectGrant, bindingID string) (*iamv1.AccessBinding, error) {
			current, err := primaryCredentials(ctx)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil || credentialActor(current) != actor {
				return nil, errAdminWorkloadPrimaryLogin
			}
			return kaname.ReadWorkloadGrant(ctx, subject, grant, bindingID)
		}
		databaseVersion, err = confirmAdminWorkloadGrant(ctx, read, actor.SubjectID, grant, ticket.BindingID, file)
		if err != nil {
			fmt.Fprintln(stderr, "Kaname workload binding", ticket.BindingID)
			return err
		}
	}
	return json.NewEncoder(stdout).Encode(struct {
		BindingID        string             `json:"bindingId"`
		OperationID      string             `json:"operationId,omitempty"`
		Status           string             `json:"status"`
		ProjectID        string             `json:"projectId"`
		EnvironmentID    string             `json:"environmentId"`
		ServiceAccountID string             `json:"serviceAccountId"`
		RoleID           string             `json:"roleId"`
		DatabaseVersion  string             `json:"databaseVersion,omitempty"`
		Target           *iamv1.ResourceRef `json:"target"`
	}{
		BindingID: ticket.BindingID, OperationID: ticket.OperationID, Status: status, ProjectID: grant.ProjectID,
		EnvironmentID: options.envID, ServiceAccountID: grant.Subject.GetId(), RoleID: grant.RoleID, Target: grant.Targets[0], DatabaseVersion: databaseVersion,
	})
}

func reportWorkloadRevokeRecovery(ctx context.Context, out io.Writer, options adminWorkloadOptions,
	ticket ioriclient.KanameProjectGrantTicket, err error,
) {
	interactive, _ := ctx.Value(reservationGuidanceKey{}).(bool)
	if !interactive || (!errors.Is(err, ioriclient.ErrAmbiguous) && ticket.OperationID == "") {
		return
	}
	args := fmt.Sprintf("--app-intent %s --env %s --%s %s --binding %s",
		filepath.Base(options.intentFile), options.envID, options.itemKind, options.itemID, options.bindingID)
	fmt.Fprintln(out, "Verify the exact workload binding in this console.")
	fmt.Fprintln(out, "  workload grant", args)
	fmt.Fprintln(out, "Run the following command only after Kaname confirms that it revoked the exact workload grant.")
	fmt.Fprintln(out, "  workload revoke", args)
}

func resolveAdminWorkloadGrant(ctx context.Context, iori *ioriclient.Client, kaname *ioriclient.ChildRegistrationClient,
	record cliintent.Record, actor cliintent.Actor, pin cliintent.NativeRegistrationPin, audience string, options adminWorkloadOptions,
) (ioriclient.KanameProjectGrant, time.Time, error) {
	var empty ioriclient.KanameProjectGrant
	var noDeadline time.Time
	invalid := errors.New("the Application intent does not match the current Iori workload enrollment")
	registration := record.NativeRegistration
	if record.Kind != cliintent.ReserveApplication || record.Receipt == nil || registration == nil ||
		record.CheckIdentity(iori.Origin(), actor) != nil || registration.Pin != pin {
		return empty, noDeadline, invalid
	}
	progress := registration.WorkloadIdentity
	if progress.EnrollmentOperationID == "" {
		return empty, noDeadline, errors.New("resume the Application intent to finish workload enrollment")
	}
	write, err := record.ReservationRequest()
	if err != nil {
		return empty, noDeadline, err
	}
	reservation, _, err := iori.GetOperation(ctx, record.Receipt.OperationID)
	if err != nil {
		return empty, noDeadline, err
	}
	address, err := write.DecodeReceipt(reservation, actor.SubjectID)
	if err != nil || cliintent.TargetFrom(address) != record.Receipt.ReservationTarget {
		return empty, noDeadline, invalid
	}
	app := &ioriv1.ApplicationAddress{AccountId: address.GetAccountId(), ProjectId: address.GetProjectId(), ApplicationId: address.GetApplicationId()}
	enrollment, err := iori.ReadWorkloadEnrollment(ctx, app, progress.EnrollmentOperationID, actor.SubjectID)
	if err != nil {
		return empty, noDeadline, err
	}
	expiry := enrollment.GetExpiresAt().AsTime()
	if enrollment.GetClusterId() != pin.WorkloadClusterID || enrollment.GetAudience() != audience ||
		enrollment.GetServiceAccountId() != progress.ServiceAccountID || enrollment.GetClientId() != progress.ClientID ||
		enrollment.GetKanameOperationId() != progress.KeyOperationID || registrationversion.Format(expiry) != progress.ExpiresAt {
		return empty, noDeadline, invalid
	}

	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	view, _, err := iori.GetEnvironment(ctx, options.envID)
	if err != nil {
		return empty, noDeadline, err
	}
	environment := view.GetEnvironment()
	expected := &ioriv1.EnvironmentAddress{AccountId: app.AccountId, ProjectId: app.ProjectId,
		ApplicationId: app.ApplicationId, EnvironmentId: options.envID}
	if environment.GetRegistration() != "confirmed" || environment.GetAccountId() != expected.AccountId ||
		environment.GetProjectId() != expected.ProjectId || environment.GetApplicationId() != expected.ApplicationId {
		return empty, noDeadline, errors.New("the Environment is outside this confirmed Application")
	}
	kind, itemID := options.itemKind, options.itemID
	if kind == "database" {
		itemID = ""
		for _, target := range view.GetDatabaseOrderTargets() {
			if target.GetRequestId() == options.itemID {
				itemID = target.GetSourceId()
				break
			}
		}
		if itemID == "" {
			return empty, noDeadline, errors.New("no accepted PostgreSQL order with this request ID in the selected Environment")
		}
	} else {
		item, _, _, err := iori.GetVaultItem(ctx, kind, itemID, false)
		if err != nil {
			return empty, noDeadline, err
		}
		if item.GetKind() != kind || item.GetId() != itemID || item.GetRegistration() != "registered" || !proto.Equal(item.GetAddress(), expected) {
			return empty, noDeadline, errors.New("the registered Vault item must belong to the selected Environment")
		}
	}
	if err := kaname.VerifyActiveWorkloadIdentity(ctx, ioriclient.NativeWorkloadEnrollment{
		AccountID: app.AccountId, ApplicationID: app.ApplicationId, ServiceAccountID: enrollment.GetServiceAccountId(),
		ClientID: enrollment.GetClientId(), OperationID: enrollment.GetKanameOperationId(), SubjectID: actor.SubjectID,
		Audience: enrollment.GetAudience(), ExpiresAt: expiry,
	}, progress.AccountOperationID); err != nil {
		return empty, noDeadline, err
	}
	current, err := iori.ReadWorkloadEnrollment(ctx, app, enrollment.GetOperationId(), actor.SubjectID)
	if err != nil {
		return empty, noDeadline, err
	}
	if !proto.Equal(current, enrollment) {
		return empty, noDeadline, invalid
	}
	return ioriclient.WorkloadProjectGrant(app.ProjectId, enrollment.GetServiceAccountId(), kind, itemID), expiry, nil
}

type adminWorkloadBindingReader func(context.Context, string, ioriclient.KanameProjectGrant, string) (*iamv1.AccessBinding, error)

func confirmAdminWorkloadGrant(ctx context.Context, read adminWorkloadBindingReader, subject string,
	grant ioriclient.KanameProjectGrant, bindingID, file string,
) (string, error) {
	if err := waitActiveWorkloadGrant(ctx, read, subject, grant, bindingID); err != nil {
		return "", err
	}
	if len(grant.Targets) != 1 || grant.Targets[0].GetType() != "iori.database" {
		return "", nil
	}
	// The protected receipt binds the native registration version to this ticket.
	state, err := readAdminProjectGrant(file)
	if err != nil || state.Ticket.BindingID != bindingID || !ids.IsValid(state.Ticket.OperationID, "iop") ||
		!state.DatabaseRegistration.matches(grant) {
		return "", errAdminDatabaseGrantRegistration
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return state.DatabaseRegistration.Version, nil
}

func waitActiveWorkloadGrant(ctx context.Context, read adminWorkloadBindingReader, subject string,
	grant ioriclient.KanameProjectGrant, bindingID string,
) error {
	activation, stopActivation := context.WithTimeout(ctx, adminProjectPollTimeout)
	defer stopActivation()
	wait := activation
	const initialDelay = 300 * time.Millisecond
	delay := initialDelay
	active := false
	for wait.Err() == nil {
		binding, err := read(wait, subject, grant, bindingID)
		if err != nil {
			switch {
			case ctx.Err() != nil && context.Cause(ctx) != errAdminWorkloadGrantDeadline:
				return ctx.Err()
			case errors.Is(err, errAdminWorkloadPrimaryLogin), ioriclient.ExitCode(err) == 3:
				return err
			default:
				return fmt.Errorf("workload_grant_read_failed during the exact binding GET. %w", err)
			}
		}
		if wait.Err() != nil {
			break
		}
		switch binding.GetStatus() {
		case iamv1.AccessBinding_ACTIVE:
			if binding.GetMaterializedAt() != nil {
				return nil
			}
			if !active {
				active = true
				wait = ctx
				stopActivation()
			}
		case iamv1.AccessBinding_REVOKED:
			return errors.New("Kaname revoked the exact workload grant")
		case iamv1.AccessBinding_PENDING:
			if active {
				return errors.New("Kaname no longer reports the exact workload binding as ACTIVE")
			}
		default:
			return errors.New("Kaname did not confirm the exact workload binding status")
		}
		timer := time.NewTimer(delay)
		select {
		case <-wait.Done():
			timer.Stop()
		case <-timer.C:
		}
		if active {
			delay = min(2*delay, 2*time.Second)
		}
	}
	if ctx.Err() != nil && context.Cause(ctx) != errAdminWorkloadGrantDeadline {
		return ctx.Err()
	}
	if active {
		return fmt.Errorf("materialization_pending for the exact ACTIVE workload binding without materializedAt. Confirm with --binding. %w", wait.Err())
	}
	return fmt.Errorf("workload_grant_activation_timeout while waiting for the exact binding to become ACTIVE. %w", wait.Err())
}

func clearRevokedWorkloadTicket(file, bindingID string) error {
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errors.New("cannot inspect the protected workload grant record")
	}
	state, err := readAdminProjectGrant(file)
	if err != nil {
		return errors.New("cannot read the protected workload grant record")
	}
	if state.Ticket.BindingID == bindingID {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot remove the revoked workload grant record")
		}
	}
	return nil
}
