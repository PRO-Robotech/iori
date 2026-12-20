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
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const adminWorkloadUsage = `Usage in iori admin attach console:
  workload get (--app APP_ID | --app-intent FILE) --env ENV_ID (--secret SECRET_ID | --config CONFIG_ID | --database REQUEST_ID) [--binding BINDING_ID]
  workload grant (--app APP_ID | --app-intent FILE) --env ENV_ID (--secret SECRET_ID | --config CONFIG_ID | --database REQUEST_ID) [--binding BINDING_ID]
  workload revoke (--app APP_ID | --app-intent FILE) --env ENV_ID (--secret SECRET_ID | --config CONFIG_ID | --database REQUEST_ID) --binding BINDING_ID
Use --app to recover the current identity as the original creator after reconnecting.
Use --app-intent to pin the original enrollment in the current session.
In an interactive session, save the check command printed before confirmation.
Use workload get to find your existing grant after a lost reply. It sends only read requests.
Use --binding with get or grant to check that exact binding after reconnecting.
Use --database database/SOURCE_ID from get databases -o name, or --database REQUEST_ID.
A PostgreSQL binding check reads the exact databaseVersion from Kaname after reconnecting.
If Kaname cannot confirm the version, the check can report ACTIVE with databaseVersionStatus=unavailable.
Sign in with auth login --acr 2 and auth login --registration --acr 2.`

const adminWorkloadGrantTimeout = 60 * time.Second

const adminWorkloadDatabaseVersionUnavailable = "unavailable"

var (
	errAdminWorkloadPrimaryLogin      = errors.New("workload commands require the current Iori browser login at ACR 2")
	errAdminWorkloadRegistrationLogin = errors.New("workload commands require the current Kaname registration login at ACR 2")
	errAdminWorkloadGrantDeadline     = errors.New("Kaname workload grant confirmation deadline")
)

type adminWorkloadOptions struct {
	revoke, lookup                                        bool
	intentFile, appID, envID, itemKind, itemID, bindingID string
}

type adminWorkloadTarget struct {
	databaseRequestID string
	grant             ioriclient.KanameProjectGrant
	address           *ioriv1.EnvironmentAddress
	enrollment        *ioriv1.WorkloadEnrollment
}

type adminWorkloadResult struct {
	BindingID             string             `json:"bindingId"`
	OperationID           string             `json:"operationId,omitempty"`
	Status                string             `json:"status"`
	ProjectID             string             `json:"projectId"`
	EnvironmentID         string             `json:"environmentId"`
	ServiceAccountID      string             `json:"serviceAccountId"`
	RoleID                string             `json:"roleId"`
	DatabaseVersion       string             `json:"databaseVersion,omitempty"`
	DatabaseVersionStatus string             `json:"databaseVersionStatus,omitempty"`
	Target                *iamv1.ResourceRef `json:"target"`
}

func parseAdminWorkload(args []string) (adminWorkloadOptions, error) {
	var options adminWorkloadOptions
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return options, flag.ErrHelp
	}
	if args[0] != "get" && args[0] != "grant" && args[0] != "revoke" {
		return options, errors.New("use workload get, workload grant or workload revoke")
	}
	options.revoke = args[0] == "revoke"
	options.lookup = args[0] == "get"
	flags := newCommandFlags("workload " + args[0])
	flags.help = "workload " + args[0] + " --help in the admin console"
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
	bind("app", &options.appID)
	bind("app-intent", &options.intentFile)
	bind("env", &options.envID)
	bind("secret", &secret)
	bind("config", &config)
	bind("database", &database)
	bind("binding", &options.bindingID)
	if err := flags.parse(args[1:]); err != nil {
		return options, err
	}
	options.appID = resourceArgument("app", options.appID)
	options.envID = resourceArgument("env", options.envID)
	options.bindingID = resourceArgument("grant", options.bindingID)
	secret = resourceArgument("secret", secret)
	config = resourceArgument("config", config)
	switch {
	case vaultinput.ValidItemID("secret", secret) && config == "" && database == "":
		options.itemKind, options.itemID = "secret", secret
	case vaultinput.ValidItemID("config", config) && secret == "" && database == "":
		options.itemKind, options.itemID = "config", config
	case validOrderArgument(database) && secret == "" && config == "":
		options.itemKind, options.itemID = "database", database
	default:
		return options, errors.New("select one Secret ID, Config ID or PostgreSQL request ID")
	}
	if (options.appID == "") == (options.intentFile == "") || (options.appID != "" && !jwsv1.ValidApplicationID(options.appID)) ||
		!validPromotionEnvironmentID(options.envID) {
		return options, errors.New("specify one of --app APP_ID or --app-intent FILE with --env ENV_ID")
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
	if !filepath.IsAbs(workspace) || (options.intentFile != "" && !validAdminTunnelFile(workspace, options.intentFile)) {
		fmt.Fprintln(stderr, "The attached console uses files in the current session only.")
		return 2
	}
	if options.intentFile != "" {
		options.intentFile = filepath.Join(workspace, filepath.Base(options.intentFile))
	}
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
		if err != nil || !acrlevel.Satisfies(verified.ACR, registrationACR) ||
			checkCredentialAccount(ctx, verified.ActiveAccount, "Iori") != nil {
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

	var record cliintent.Record
	if options.intentFile != "" {
		journal, err := cliintent.Open(ctx, options.intentFile)
		if err != nil {
			return err
		}
		defer journal.Close()
		record = journal.Record()
	}
	pin := cliintent.NativeRegistrationPin{Origin: native.Audience, ClientID: native.PortalClientID,
		WorkloadTrustDigest: trust.trustDigest, WorkloadClusterID: trust.clusterID}
	target, err := resolveAdminWorkloadGrant(ctx, iori, kaname, record, actor, pin, trust.trust.VaultAudience, options)
	if err != nil {
		return err
	}
	if options.checksDatabaseBinding() {
		// Freeze the resolved request for the post-Kaname readback, even when the user selected a source.
		options.itemID = target.databaseRequestID
		ctx = context.WithValue(ctx, registrationAccountKey{}, target.address.GetAccountId())
	}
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
	state, err := ioriStateDir()
	if err != nil {
		return err
	}
	file, err := adminProjectGrantFile(state, native.Audience, actor.SubjectID, target.grant)
	if err != nil {
		return err
	}
	return completeAdminWorkload(ctx, iori, kaname, target, options, actor.SubjectID, file, read, stdout, stderr)
}

func (options adminWorkloadOptions) checksDatabaseBinding() bool {
	return !options.revoke && (options.lookup || options.bindingID != "") && options.itemKind == "database"
}

func completeAdminWorkload(ctx context.Context, iori *ioriclient.Client, kaname *ioriclient.ChildRegistrationClient,
	target adminWorkloadTarget, options adminWorkloadOptions, subject, file string, read adminWorkloadBindingReader, stdout, stderr io.Writer,
) error {
	grant := target.grant
	ctx, cancel := context.WithDeadline(ctx, target.enrollment.GetExpiresAt().AsTime())
	defer cancel()
	if !options.revoke {
		var stopGrant context.CancelFunc
		ctx, stopGrant = context.WithTimeoutCause(ctx, adminWorkloadGrantTimeout, errAdminWorkloadGrantDeadline)
		defer stopGrant()
	}

	var ticket ioriclient.KanameProjectGrantTicket
	var err error
	result := adminWorkloadResult{
		ProjectID: grant.ProjectID, EnvironmentID: options.envID, ServiceAccountID: grant.Subject.GetId(),
		RoleID: grant.RoleID, Target: grant.Targets[0],
	}
	switch {
	case options.revoke:
		revokeCtx, done := context.WithTimeout(ctx, adminProjectPollTimeout)
		ticket, err = kaname.RevokeWorkloadGrant(revokeCtx, subject, grant, options.bindingID)
		done()
		if err != nil {
			reportWorkloadRevokeRecovery(ctx, stderr, options, ticket, err)
			return err
		}
		if err := clearRevokedWorkloadTicket(file, ticket.BindingID); err != nil {
			return err
		}
		result.Status = "REVOKED"
	case options.bindingID != "":
		ticket.BindingID = options.bindingID
	case options.lookup:
		// Discovery cannot submit or revoke a binding, even if the original
		// intent was lost. Confirm the selected ID using the exact GET below.
		ticket.BindingID, err = kaname.FindWorkloadGrant(ctx, subject, grant)
		if err != nil {
			return err
		}
	default:
		var registerDatabase func(context.Context) (*adminDatabaseGrantRegistration, error)
		if options.itemKind == "database" {
			registerDatabase = func(ctx context.Context) (*adminDatabaseGrantRegistration, error) {
				source := grant.Targets[0].GetId()
				version, err := kaname.RegisterDatabase(ctx, grant.ProjectID, options.envID, source, subject)
				if err != nil {
					return nil, fmt.Errorf("register the PostgreSQL order in Kaname before granting workload access: %w", err)
				}
				return &adminDatabaseGrantRegistration{SourceID: source, Version: version}, nil
			}
		}
		reportRecovery := func(bindingID string) {
			reportWorkloadGrantRecovery(ctx, stderr, options, target.address.GetApplicationId(), bindingID)
		}
		ticket, _, err = completeAdminProjectGrant(ctx, kaname, subject, grant, file, stderr, registerDatabase, reportRecovery)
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
	result.BindingID, result.OperationID = ticket.BindingID, ticket.OperationID
	if !options.revoke {
		var recoverVersion adminDatabaseVersionReader
		if options.checksDatabaseBinding() {
			recoverVersion = func(ctx context.Context, savedVersion string) (string, error) {
				return target.recoverDatabaseVersion(ctx, iori, kaname, subject, options.itemID, result.BindingID, savedVersion, stderr)
			}
		}
		if err := result.confirmGrant(ctx, read, subject, grant, file, recoverVersion); err != nil {
			fmt.Fprintln(stderr, "Kaname workload binding", ticket.BindingID)
			return err
		}
	}

	return json.NewEncoder(stdout).Encode(result)
}

func reportWorkloadGrantRecovery(ctx context.Context, out io.Writer, options adminWorkloadOptions, appID, bindingID string) {
	interactive, _ := ctx.Value(reservationGuidanceKey{}).(bool)
	if !interactive || !jwsv1.ValidApplicationID(appID) {
		return
	}
	if bindingID == "" {
		fmt.Fprintln(out, "Look up the original grant before submitting another request.")
		fmt.Fprintf(out, "  workload get --app %s --env %s --%s %s\n", appID, options.envID, options.itemKind, options.itemID)
		return
	}
	if !ids.IsValid(bindingID, "acb") {
		return
	}
	fmt.Fprintln(out, "Save this command to check the exact workload binding after an interruption.")
	fmt.Fprintf(out, "  workload grant --app %s --env %s --%s %s --binding %s\n", appID, options.envID, options.itemKind, options.itemID, bindingID)
	if options.itemKind == "database" {
		fmt.Fprintln(out, "The check can recover databaseVersion from Kaname after you sign in again.")
	}
}

func reportWorkloadRevokeRecovery(ctx context.Context, out io.Writer, options adminWorkloadOptions,
	ticket ioriclient.KanameProjectGrantTicket, err error,
) {
	interactive, _ := ctx.Value(reservationGuidanceKey{}).(bool)
	if !interactive || (!errors.Is(err, ioriclient.ErrAmbiguous) && ticket.OperationID == "") {
		return
	}
	selector := "--app " + options.appID
	if options.intentFile != "" {
		selector = "--app-intent " + filepath.Base(options.intentFile)
	}
	args := fmt.Sprintf("%s --env %s --%s %s --binding %s",
		selector, options.envID, options.itemKind, options.itemID, options.bindingID)
	fmt.Fprintln(out, "Verify the exact workload binding in this console.")
	fmt.Fprintln(out, "  workload grant", args)
	fmt.Fprintln(out, "Run the following command only after Kaname confirms that it revoked the exact workload grant.")
	fmt.Fprintln(out, "  workload revoke", args)
}

func workloadEnrollmentFromIntent(ctx context.Context, iori *ioriclient.Client, record cliintent.Record,
	actor cliintent.Actor, pin cliintent.NativeRegistrationPin,
) (*ioriv1.ApplicationAddress, *ioriv1.WorkloadEnrollment, error) {
	invalid := errors.New("the Application intent does not match the current Iori workload enrollment")
	registration := record.NativeRegistration
	if record.Kind != cliintent.ReserveApplication || record.Receipt == nil || registration == nil ||
		record.CheckIdentity(iori.Origin(), actor) != nil || registration.Pin != pin {
		return nil, nil, invalid
	}
	progress := registration.WorkloadIdentity
	if progress.EnrollmentOperationID == "" {
		return nil, nil, errors.New("resume the Application intent to finish workload enrollment")
	}
	write, err := record.ReservationRequest()
	if err != nil {
		return nil, nil, err
	}
	reservation, _, err := iori.GetOperation(ctx, record.Receipt.OperationID)
	if err != nil {
		return nil, nil, err
	}
	address, err := write.DecodeReceipt(reservation, actor.SubjectID)
	if err != nil || cliintent.TargetFrom(address) != record.Receipt.ReservationTarget {
		return nil, nil, invalid
	}
	app := &ioriv1.ApplicationAddress{AccountId: address.GetAccountId(), ProjectId: address.GetProjectId(), ApplicationId: address.GetApplicationId()}
	enrollment, err := iori.ReadWorkloadEnrollment(ctx, app, progress.EnrollmentOperationID, actor.SubjectID)
	if err != nil {
		return nil, nil, err
	}
	if enrollment.GetServiceAccountId() != progress.ServiceAccountID || enrollment.GetClientId() != progress.ClientID ||
		enrollment.GetKanameOperationId() != progress.KeyOperationID || enrollment.GetServiceAccountOperationId() != progress.AccountOperationID ||
		registrationversion.Format(enrollment.GetExpiresAt().AsTime()) != progress.ExpiresAt {
		return nil, nil, invalid
	}
	return app, enrollment, nil
}

func resolveAdminWorkloadGrant(ctx context.Context, iori *ioriclient.Client, kaname *ioriclient.ChildRegistrationClient,
	record cliintent.Record, actor cliintent.Actor, pin cliintent.NativeRegistrationPin, audience string, options adminWorkloadOptions,
) (adminWorkloadTarget, error) {
	var empty adminWorkloadTarget
	view, _, err := iori.GetEnvironment(ctx, options.envID)
	if err != nil {
		return empty, err
	}
	environment := view.GetEnvironment()
	if environment.GetId() != options.envID || environment.GetRegistration() != "confirmed" {
		return empty, errors.New("select a confirmed Environment")
	}
	if options.checksDatabaseBinding() {
		ctx = context.WithValue(ctx, registrationAccountKey{}, environment.GetAccountId())
	}
	var app *ioriv1.ApplicationAddress
	var enrollment *ioriv1.WorkloadEnrollment
	if options.appID != "" {
		if options.intentFile != "" || options.appID != environment.GetApplicationId() {
			return empty, errors.New("the Environment is outside the specified Application")
		}
		app = &ioriv1.ApplicationAddress{AccountId: environment.GetAccountId(), ProjectId: environment.GetProjectId(), ApplicationId: options.appID}
		enrollment, err = iori.ReadCurrentWorkloadEnrollment(ctx, app, actor.SubjectID)
	} else {
		app, enrollment, err = workloadEnrollmentFromIntent(ctx, iori, record, actor, pin)
	}
	if err != nil {
		return empty, err
	}
	invalid := errors.New("workload enrollment changed or does not match this installation")
	if enrollment.GetClusterId() != pin.WorkloadClusterID || enrollment.GetAudience() != audience {
		return empty, invalid
	}
	expiry := enrollment.GetExpiresAt().AsTime()
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	expected := &ioriv1.EnvironmentAddress{AccountId: app.AccountId, ProjectId: app.ProjectId,
		ApplicationId: app.ApplicationId, EnvironmentId: options.envID}
	if environment.GetAccountId() != expected.AccountId || environment.GetProjectId() != expected.ProjectId ||
		environment.GetApplicationId() != expected.ApplicationId {
		return empty, errors.New("the Environment is outside this confirmed Application")
	}
	kind, itemID := options.itemKind, options.itemID
	var requestID string
	if kind == "database" {
		order, err := selectedDatabaseOrder(view, options.envID, options.itemID)
		if err != nil {
			return empty, err
		}
		requestID, itemID = order.RequestID, order.SourceID
	} else {
		item, _, _, err := iori.GetVaultItem(ctx, kind, itemID, false)
		if err != nil {
			return empty, err
		}
		if item.GetKind() != kind || item.GetId() != itemID || item.GetRegistration() != "registered" || !proto.Equal(item.GetAddress(), expected) {
			return empty, errors.New("the registered Vault item must belong to the selected Environment")
		}
	}
	if err := kaname.VerifyActiveWorkloadIdentity(ctx, ioriclient.NativeWorkloadEnrollment{
		AccountID: app.AccountId, ApplicationID: app.ApplicationId, ServiceAccountID: enrollment.GetServiceAccountId(),
		ServiceAccountOperationID: enrollment.GetServiceAccountOperationId(),
		ClientID:                  enrollment.GetClientId(), OperationID: enrollment.GetKanameOperationId(), SubjectID: actor.SubjectID,
		Audience: enrollment.GetAudience(), ExpiresAt: expiry,
	}, enrollment.GetServiceAccountOperationId()); err != nil {
		return empty, err
	}
	current, err := iori.ReadWorkloadEnrollment(ctx, app, enrollment.GetOperationId(), actor.SubjectID)
	if err != nil {
		return empty, err
	}
	if !proto.Equal(current, enrollment) {
		return empty, invalid
	}
	return adminWorkloadTarget{
		databaseRequestID: requestID,
		grant:             ioriclient.WorkloadProjectGrant(app.ProjectId, enrollment.GetServiceAccountId(), kind, itemID),
		address:           expected,
		enrollment:        enrollment,
	}, nil
}

type adminWorkloadBindingReader func(context.Context, string, ioriclient.KanameProjectGrant, string) (*iamv1.AccessBinding, error)

func (result *adminWorkloadResult) confirmGrant(ctx context.Context, read adminWorkloadBindingReader, subject string,
	grant ioriclient.KanameProjectGrant, file string, recoverVersion adminDatabaseVersionReader,
) error {
	if err := waitActiveWorkloadGrant(ctx, read, subject, grant, result.BindingID); err != nil {
		return err
	}
	if len(grant.Targets) == 1 && grant.Targets[0].GetType() == "iori.database" {
		// The protected receipt associates the original registration version with this ticket.
		state, err := readAdminProjectGrant(file)
		if err := ctx.Err(); err != nil {
			return err
		}
		var savedVersion string
		if err == nil && state.Ticket.BindingID == result.BindingID && ids.IsValid(state.Ticket.OperationID, "iop") &&
			state.DatabaseRegistration.matches(grant) {
			savedVersion = state.DatabaseRegistration.Version
		}
		if recoverVersion != nil {
			version, err := recoverVersion(ctx, savedVersion)
			if err != nil {
				return err
			}
			result.DatabaseVersion = version
			if version == "" {
				result.DatabaseVersionStatus = adminWorkloadDatabaseVersionUnavailable
			}
		} else if savedVersion == "" {
			return errAdminDatabaseGrantRegistration
		} else {
			result.DatabaseVersion = savedVersion
		}
	}

	result.Status = "ACTIVE"
	return nil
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
