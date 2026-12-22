// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/clispec"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type copyOptions struct {
	sourceApp, sourceEnv, targetEnv string
	connections                     string
	reuseImage, copyCommand         bool
	destination                     ioriclient.ReservationInput
	namedSource, namedTarget        *ioriv1.Environment
}

var (
	errCopyInput       = errors.New("cannot prepare the Iori copy")
	errCopyConflict    = errors.New("destination environment already has a revision. Choose a new environment")
	errCopyBaseChanged = errors.New("destination no longer has the revision requested by --if-revision. Read its current revision before proceeding")
)

func parseCopy(cmd *command, flags *commandFlags, args []string) (command, error) {
	var fromEnv, to, into, name, envName, baseRevision string
	var plan bool
	singleStringFlag(flags, "from-env", &fromEnv)
	singleStringFlag(flags, "to", &to)
	singleStringFlag(flags, "into", &into)
	singleStringFlag(flags, "name", &name)
	singleStringFlag(flags, "env-name", &envName)
	singleStringFlag(flags, "revision", &cmd.revision)
	singleStringFlag(flags, "if-revision", &baseRevision)
	singleStringFlag(flags, "intent-file", &cmd.intentFile)
	singleStringFlag(flags, "out-file", &cmd.outFile)
	singleStringFlag(flags, "connections", &cmd.copy.connections)
	singleStringFlag(flags, "confirm-grant", &cmd.firstApplyConfirmation)
	flags.BoolVar(&plan, "plan", false, "preview first deployment of a new copy")
	flags.DurationVar(&cmd.timeout, "timeout", cliwait.DefaultTimeout, "first deployment timeout")
	flags.BoolVar(&cmd.reserveOnly, "reserve-only", false, "return the new resource IDs for Kaname registration")
	flags.BoolVar(&cmd.copy.reuseImage, "reuse-image", false, "reuse the source image if the destination can use its repository")
	flags.BoolVar(&cmd.copy.copyCommand, "copy-command", false, "copy source command and args into the private file")
	positionals, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "name", "json"); err != nil {
		return *cmd, err
	}
	if len(positionals) == 1 {
		positionals = strings.Split(positionals[0], "/")
	}
	if len(positionals) != 2 {
		return *cmd, flags.argumentError("use a single source env/ID or app/ID")
	}
	switch getResourceKind(positionals[0]) {
	case "app":
		cmd.copy.sourceApp = positionals[1]
		cmd.copy.sourceEnv = resourceArgument("env", fromEnv)
		if !validApplicationSelection(cmd.copy.sourceApp) || !validEnvironmentSelection(cmd.copy.sourceEnv) {
			return *cmd, flags.argumentError("copy app requires app/ID or app/NAME and --from-env env/ID or env/NAME")
		}
	case "env":
		cmd.copy.sourceEnv = positionals[1]
		if !validEnvironmentSelection(cmd.copy.sourceEnv) || fromEnv != "" || envName != "" {
			return *cmd, flags.argumentError("copy env requires env/ID or env/NAME and uses --name for a new environment")
		}
	default:
		return *cmd, flags.argumentError("use a single source env/ID or app/ID")
	}
	cmd.sourceRevision = parseRevisionNumber(resourceArgument("revision", cmd.revision))
	if cmd.sourceRevision == 0 {
		return *cmd, flags.argumentError("copy requires an explicit positive --revision")
	}
	first := flagWasSet(flags, "plan") || flagWasSet(flags, "confirm-grant")
	if first {
		return parseFirstCopy(cmd, flags, plan, to, name)
	}
	if flagWasSet(flags, "timeout") {
		return *cmd, flags.argumentError("--timeout requires copy env with --plan or --confirm-grant")
	}
	if baseRevision != "" {
		cmd.baseRevision = parseRevisionNumber(resourceArgument("revision", baseRevision))
		if cmd.baseRevision == 0 {
			return *cmd, flags.argumentError("--if-revision requires a positive destination revision")
		}
	}
	if into != "" {
		cmd.copy.targetEnv = resourceArgument("env", into)
		if !validEnvironmentSelection(cmd.copy.targetEnv) || cmd.copy.targetEnv == cmd.copy.sourceEnv || cmd.copy.sourceApp != "" ||
			to != "" || name != "" || cmd.intentFile != "" || cmd.reserveOnly || cmd.outFile == "" {
			return *cmd, flags.argumentError("use copy env with a distinct --into env/ID or env/NAME and --out-file PATH to prepare a declaration")
		}
		return *cmd, nil
	}
	if to == "" || name == "" || cmd.outFile != "" || cmd.copy.connections != "" || cmd.copy.reuseImage || cmd.copy.copyCommand || cmd.baseRevision > 0 {
		return *cmd, flags.argumentError("use --to and --name to reserve a copy. Use --into and --out-file to prepare its declaration")
	}
	input := ioriclient.ReservationInput{Name: name, InitialEnvironmentName: envName}
	if cmd.copy.sourceApp != "" {
		input.ProjectID = resourceArgument("project", to)
	} else {
		input.ApplicationID = resourceArgument("app", to)
	}
	err = prepareCopyReservation(cmd, input)
	return *cmd, err
}

func parseFirstCopy(cmd *command, flags *commandFlags, plan bool, to, name string) (command, error) {
	if cmd.copy.sourceApp != "" || to == "" || name == "" || cmd.timeout < 0 {
		return *cmd, flags.argumentError("use copy env/SOURCE --revision N --to app/DEST --name NAME with a nonnegative timeout")
	}
	for _, flag := range []string{"from-env", "into", "env-name", "if-revision", "intent-file", "out-file", "reserve-only"} {
		if flagWasSet(flags, flag) {
			return *cmd, flags.argumentError("a first copy reserves a new environment, keeps its journals and waits for revision 1")
		}
	}
	if err := validateFirstDeploymentConfirmation(flags, plan, cmd.firstApplyConfirmation); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "json"); err != nil {
		return *cmd, err
	}
	cmd.name = "copy first"
	err := prepareCopyReservation(cmd, ioriclient.ReservationInput{
		ApplicationID: resourceArgument("app", to), Name: name,
	})
	return *cmd, err
}

func prepareCopyReservation(cmd *command, input ioriclient.ReservationInput) error {
	cmd.copy.destination = input
	if validContextName(input.ApplicationID) {
		if !ioriclient.ValidCatalogName(input.Name) {
			return errors.New("invalid name for the new environment")
		}
		return nil
	}
	var err error
	cmd.reservation, err = ioriclient.PrepareReservation(input)
	return err
}

type copyReport struct {
	Source                  cliintent.Target `json:"source"`
	SourceRevision          int64            `json:"sourceRevision"`
	SourceSpecDigest        string           `json:"sourceSpecDigest"`
	Destination             cliintent.Target `json:"destination"`
	DestinationBaseRevision int64            `json:"destinationBaseRevision,omitempty"`
	Phase                   string           `json:"phase"`
	ReservationOperationID  string           `json:"reservationOperationId,omitempty"`
	DatabaseRequests        int              `json:"databaseRequests,omitempty"`
	DatabaseMigration       bool             `json:"databaseMigration,omitempty"`
	Components              []copyComponent  `json:"components,omitempty"`
	saveJobBeforeAssignment bool
}

type copyComponent struct {
	ComponentID string        `json:"componentId"`
	CommandArgs bool          `json:"commandArgs,omitempty"`
	Route       bool          `json:"route,omitempty"`
	RunKey      bool          `json:"runKey,omitempty"`
	Bindings    []copyBinding `json:"bindings,omitempty"`
}

type copyBinding struct {
	Kind    string `json:"kind"`
	EnvName string `json:"envName"`
}

func runCopy(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	mode := boundReads
	if cmd.copy.targetEnv == "" {
		mode = boundWithRegistration
	}
	scoped := copyUsesContext(cmd.copy)
	ctx, session, scope, code := openResourceSession(ctx, cmd.profile, mode, scoped, stderr)
	if code != 0 {
		return code
	}
	defer session.client.CloseIdleConnections()
	if scoped {
		if meta, err := resolveContextCopy(ctx, session.client, scope, &cmd); err != nil {
			return reportContextNameError(stderr, meta, err)
		}
	}
	report, meta, err := executeCopy(ctx, session, cmd, stderr)
	if err != nil {
		writeRequestError(stderr, meta, err)
		var remote *ioriclient.APIError
		if errors.As(err, &remote) && remote.Reason == "NAME_CONFLICT" {
			fmt.Fprintln(stderr, "Check get envs for the original destination and read the reservation operation. If a reply was lost, use resume with the original intent. Keep the same name until the outcome is known.")
		}
	}
	if report.Phase != "" {
		if writeCopyReport(ctx, stdout, cmd, report) != nil {
			fmt.Fprintln(stderr, "cannot write the Iori copy result")
			return 1
		}
	}
	switch {
	case errors.Is(err, errCopyInput):
		return 2
	default:
		return mutationExitCode(err)
	}
}

func executeCopy(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (copyReport, ioriclient.ResponseMeta, error) {
	var report copyReport
	env, source, meta, err := readCopySource(ctx, session.client, cmd)
	if err != nil {
		return report, meta, err
	}
	report.Source = copyTarget(env)
	report.SourceRevision, report.SourceSpecDigest = cmd.sourceRevision, source.Digest
	report.DatabaseMigration = copyHasDatabaseMigration(source.Spec)
	report.saveJobBeforeAssignment = isInitialOrdinaryJob(source.Spec)
	if cmd.copy.targetEnv != "" {
		meta, err = prepareCopy(ctx, session.client, cmd, source.Spec, &report)
		return report, meta, err
	}
	if cmd.copy.sourceApp != "" {
		cmd.name = "app create"
		input := cmd.reservation.Input()
		if input.InitialEnvironmentName == "" {
			input.InitialEnvironmentName = env.GetName()
			cmd.reservation, err = ioriclient.PrepareReservation(input)
			if err != nil {
				return report, meta, err
			}
		}
	} else {
		cmd.name = "env create"
	}
	result, record, err := reserveWithRecord(ctx, session, cmd, stderr)
	receipt := record.Receipt
	if receipt == nil {
		receipt = result.reservation
	}
	if receipt == nil {
		return report, result.meta, err
	}
	report.Destination = receipt.ReservationTarget
	report.ReservationOperationID = receipt.OperationID
	report.Phase = "reserved"
	if err == nil && !cmd.reserveOnly && record.NativeRegistration != nil && record.NativeRegistration.Environment.OperationID != "" &&
		(record.Kind != cliintent.ReserveApplication || record.NativeRegistration.WorkloadIdentity.EnrollmentOperationID != "") {
		report.Phase = "registered"
	}
	report.DatabaseRequests = len(source.Spec.GetDatabaseRequests())
	for _, component := range source.Spec.GetComponents() {
		row := copyComponent{ComponentID: component.GetComponentId(), CommandArgs: component.GetCommand() != nil || component.GetArgs() != nil,
			Route: component.GetRoute() != nil, RunKey: component.GetKind() == "job"}
		for _, binding := range component.GetBindings() {
			row.Bindings = append(row.Bindings, copyBinding{binding.GetKind(), binding.GetEnvName()})
		}
		report.Components = append(report.Components, row)
	}
	return report, result.meta, err
}

func readCopySource(ctx context.Context, client *ioriclient.Client, cmd command) (*ioriv1.Environment, spec.Normalized, ioriclient.ResponseMeta, error) {
	var empty spec.Normalized
	view, meta, err := client.GetEnvironmentForDisplay(ctx, cmd.copy.sourceEnv)
	if err != nil {
		return nil, empty, meta, err
	}
	env := view.GetEnvironment()
	if !matchesNamedCopy(cmd.copy.namedSource, env) {
		return nil, empty, meta, errNamedScope
	}
	if env.GetRegistration() != "confirmed" {
		return nil, empty, meta, fmt.Errorf("%w: the source environment must be registered", errCopyInput)
	}
	if cmd.copy.sourceApp != "" {
		app, meta, err := client.GetApplication(ctx, cmd.copy.sourceApp)
		if err != nil {
			return nil, empty, meta, err
		}
		if app.GetRegistration() != "confirmed" || app.GetId() != env.GetApplicationId() ||
			app.GetAccountId() != env.GetAccountId() || app.GetProjectId() != env.GetProjectId() {
			return nil, empty, meta, fmt.Errorf("%w: --from-env must be a registered environment of the source application", errCopyInput)
		}
	}
	snapshot, meta, err := client.GetSpecRevision(ctx, env.GetId(), cmd.sourceRevision)
	if err != nil {
		return nil, empty, meta, err
	}
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != snapshot.GetSpecDigest() {
		return nil, empty, meta, fmt.Errorf("%w: source revision digest could not be verified", errCopyInput)
	}
	return env, normalized, meta, nil
}

func prepareCopy(ctx context.Context, client *ioriclient.Client, cmd command, source *ioriv1.ApplicationSpec, report *copyReport) (ioriclient.ResponseMeta, error) {
	view, meta, err := client.GetEnvironment(ctx, cmd.copy.targetEnv)
	if err != nil {
		return meta, err
	}
	env := view.GetEnvironment()
	if !matchesNamedCopy(cmd.copy.namedTarget, env) {
		return meta, errNamedScope
	}
	if env.GetRegistration() != "confirmed" {
		return meta, fmt.Errorf("%w: finish registering the destination environment", errCopyInput)
	}
	if cmd.baseRevision == 0 && view.GetSpecState() != "absent" {
		return meta, errCopyConflict
	}
	if cmd.baseRevision > 0 && view.GetCurrent().GetRevision() != cmd.baseRevision {
		return meta, errCopyBaseChanged
	}
	var connections *ioriv1.ApplicationSpec
	if cmd.copy.connections != "" {
		connections, err = readSpec(cmd.copy.connections)
		if err != nil {
			return meta, fmt.Errorf("%w: cannot read --connections as an Iori declaration", errCopyInput)
		}
	}
	declaration, err := clispec.Copy(source, connections, clispec.CopyOptions{
		AccountID: env.GetAccountId(), ApplicationID: env.GetApplicationId(), EnvironmentID: env.GetId(),
		ReuseImage: cmd.copy.reuseImage, CopyCommand: cmd.copy.copyCommand,
	})
	if err != nil {
		return meta, fmt.Errorf("%w: %s", errCopyInput, err)
	}
	validated, meta, err := client.ValidateSpec(ctx, env.GetId(), declaration)
	if err != nil {
		return meta, err
	}
	if validated.GetNormalizationVersion() != spec.WriteVersion(declaration) || !proto.Equal(validated.GetSpec(), declaration) {
		return meta, fmt.Errorf("%w: Iori returned a different validated declaration", errCopyInput)
	}
	if err := saveCopySpec(cmd.outFile, declaration); err != nil {
		return meta, err
	}
	report.Destination, report.Phase = copyTarget(env), "prepared"
	report.DestinationBaseRevision = cmd.baseRevision
	report.saveJobBeforeAssignment = cmd.baseRevision == 0 && isInitialOrdinaryJob(declaration)
	return meta, nil
}

func copyHasDatabaseMigration(declaration *ioriv1.ApplicationSpec) bool {
	for _, component := range declaration.GetComponents() {
		if component.GetDatabaseMigration() != nil {
			return true
		}
	}
	return false
}

func copyTarget(env *ioriv1.Environment) cliintent.Target {
	return cliintent.Target{AccountID: env.GetAccountId(), ProjectID: env.GetProjectId(),
		ApplicationID: env.GetApplicationId(), EnvironmentID: env.GetId()}
}

func saveCopySpec(path string, declaration *ioriv1.ApplicationSpec) error {
	raw, err := ioriclient.EncodeSpec(declaration)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	defer clear(raw)
	if err := savePrivateSpec(path, raw); err != nil {
		return fmt.Errorf("%w: %s", errCopyInput, err)
	}
	return nil
}

func writeCopyReport(ctx context.Context, out io.Writer, cmd command, report copyReport) error {
	switch cmd.output {
	case "json":
		return json.NewEncoder(out).Encode(report)
	case "name":
		if cmd.copy.sourceApp != "" {
			_, err := fmt.Fprintln(out, "app/"+report.Destination.ApplicationID)
			return err
		}
		_, err := fmt.Fprintln(out, "env/"+report.Destination.EnvironmentID)
		return err
	}
	var result strings.Builder
	fmt.Fprintf(&result, "%s env/%s in app/%s from env/%s revision %d\n", report.Phase, report.Destination.EnvironmentID,
		report.Destination.ApplicationID, report.Source.EnvironmentID, report.SourceRevision)
	if report.ReservationOperationID != "" {
		fmt.Fprintln(&result, "Reservation operation", report.ReservationOperationID)
	}
	switch report.Phase {
	case "reserved":
		fmt.Fprintf(&result, "Grant access for this destination reservation, then run resume --operation %s in the installed console.\n", report.ReservationOperationID)
		if report.saveJobBeforeAssignment {
			fmt.Fprintln(&result, "Prepare and save the Job before its first controller assignment.")
		}
	case "registered":
		var connections string
		switch {
		case report.DatabaseMigration:
			fmt.Fprintln(&result, "Prepare and save the migration Job before its first controller assignment.")
			connections = " --connections FILE"
		case report.saveJobBeforeAssignment:
			fmt.Fprintln(&result, "Prepare and save the Job before its first controller assignment.")
			connections = " --connections FILE"
		default:
			fmt.Fprintln(&result, "Assign the destination controller, then prepare its declaration.")
		}
		fmt.Fprintf(&result, "  copy env/%s --revision %d --into env/%s --out-file PATH%s\n", report.Source.EnvironmentID,
			report.SourceRevision, report.Destination.EnvironmentID, connections)
		fmt.Fprintln(&result, "See help copy for image, command and dependency choices.")
	case "prepared":
		file := guidanceFile(ctx, cmd.outFile)
		if file == "PATH" {
			fmt.Fprintln(&result, "Replace PATH with the file you just saved with --out-file.")
		}
		base := "--if-empty"
		if report.DestinationBaseRevision > 0 {
			base = fmt.Sprintf("--if-revision %d", report.DestinationBaseRevision)
		}
		switch {
		case report.DatabaseMigration:
			fmt.Fprintf(&result, "  deploy --env env/%s --spec %s %s\n", report.Destination.EnvironmentID, file, base)
			if report.DestinationBaseRevision == 0 {
				fmt.Fprintln(&result, "Save the migration Job before its first controller assignment.")
				fmt.Fprintf(&result, "  env assign --env env/%s --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1\n", report.Destination.EnvironmentID)
			}
			fmt.Fprintln(&result, "After assignment is active, ask the database owner to review and approve the new migration target.")
			fmt.Fprintf(&result, "  database migration preview --env env/%s\n", report.Destination.EnvironmentID)
		case report.saveJobBeforeAssignment:
			fmt.Fprintf(&result, "  deploy --env env/%s --spec %s %s\n", report.Destination.EnvironmentID, file, base)
			fmt.Fprintln(&result, "Save the Job, then request the first controller assignment.")
			fmt.Fprintf(&result, "  env assign --env env/%s --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1\n", report.Destination.EnvironmentID)
			fmt.Fprintf(&result, "  status env/%s --revision 1 --watch\n", report.Destination.EnvironmentID)
		default:
			fmt.Fprintf(&result, "  deploy --env env/%s --spec %s %s --wait\n", report.Destination.EnvironmentID, file, base)
		}
	}
	for _, component := range report.Components {
		fmt.Fprintf(&result, "Component %s needs a destination image choice", component.ComponentID)
		if component.CommandArgs {
			fmt.Fprint(&result, ", command and args confirmation")
		}
		if component.Route {
			fmt.Fprint(&result, ", a destination route")
		}
		if component.RunKey {
			fmt.Fprint(&result, ", a new Job run key")
		}
		for _, binding := range component.Bindings {
			fmt.Fprintf(&result, ", %s binding %s", binding.Kind, binding.EnvName)
		}
		fmt.Fprintln(&result, ".")
	}
	if report.DatabaseRequests != 0 {
		fmt.Fprintf(&result, "Prepare %d new database orders in the destination.\n", report.DatabaseRequests)
	}
	if report.DatabaseMigration && report.Phase != "prepared" {
		fmt.Fprintln(&result, "Supply an explicit databaseMigration for a different database in --connections.")
	}
	_, err := io.WriteString(out, result.String())
	return err
}
