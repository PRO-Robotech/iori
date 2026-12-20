// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate"

	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/spec"
	usagecontract "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type describedEnvironment struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	Registration  string `json:"registration"`
	CreatedAt     string `json:"createdAt,omitempty"`
}

type describedComponent struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`
	State            string `json:"state"`
	VerifiedEndpoint string `json:"verifiedEndpoint,omitempty"`
}

type describedDiagnostic struct {
	code, component, guidance string
}

type environmentDescription struct {
	Environment     describedEnvironment        `json:"environment"`
	SpecState       string                      `json:"specState,omitempty"`
	Revision        int64                       `json:"revision,string,omitempty"`
	DesiredRevision int64                       `json:"desiredRevision,string,omitempty"`
	State           string                      `json:"state,omitempty"`
	Result          string                      `json:"result,omitempty"`
	NextAction      string                      `json:"nextAction"`
	Hint            string                      `json:"hint,omitempty"`
	ObservedAt      string                      `json:"observedAt,omitempty"`
	Components      []describedComponent        `json:"components,omitempty"`
	ResourceUsage   *usagecontract.Snapshot     `json:"resourceUsage,omitempty"`
	StatusIssue     *describeObservationFailure `json:"statusIssue,omitempty"`
	ResourceIssue   *describeObservationFailure `json:"resourceIssue,omitempty"`
	Observability   *describeObservability      `json:"observability,omitempty"`

	diagnostics []describedDiagnostic
}

func runDescribeEnvironment(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	byName := validContextName(cmd.resourceID)
	ctx, session, scope, code := openResourceSession(ctx, cmd.profile, boundReads, byName, stderr)
	if code != 0 {
		return code
	}
	defer session.client.CloseIdleConnections()
	if cmd.observability.enabled {
		ctx = context.WithValue(ctx, specMutationAccountKey{}, session.activeAccount)
	}
	if byName {
		cmd.resourceName = cmd.resourceID
		id, meta, err := resolveContextEnvironment(ctx, session.client, scope, cmd.resourceName)
		if err != nil {
			return reportContextNameError(stderr, meta, err)
		}
		cmd.resourceID = id
	}
	view, meta, err := session.client.GetEnvironmentForDisplay(ctx, cmd.resourceID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}

	env := view.GetEnvironment()
	if byName && (!matchesSelectedName(scope, env, cmd.resourceName) || env.GetApplicationId() != scope.ApplicationID) {
		return reportContextNameError(stderr, meta, errNamedScope)
	}
	if validate.Name("name", env.GetName()) != nil {
		writeRequestError(stderr, meta, errors.New("invalid Iori environment name"))
		return 1
	}
	description := environmentDescription{
		Environment: describedEnvironment{
			ID: env.GetId(), Name: env.GetName(), AccountID: env.GetAccountId(),
			ProjectID: env.GetProjectId(), ApplicationID: env.GetApplicationId(),
			Registration: env.GetRegistration(), CreatedAt: catalogCreated(env.GetCreatedAt()),
		},
		SpecState: view.GetSpecState(),
	}
	if cmd.observability.enabled {
		description.Observability, err = collectDescribeObservability(ctx, session.client, description.Environment, cmd.observability.query, cmd.profile)
		if err != nil {
			writeRequestError(stderr, ioriclient.ResponseMeta{}, err)
			return ioriclient.ExitCode(err)
		}
		if env.GetRegistration() == "confirmed" {
			current, meta, err := session.client.GetEnvironmentForDisplay(ctx, cmd.resourceID)
			if err != nil {
				writeRequestError(stderr, meta, err)
				return ioriclient.ExitCode(err)
			}
			actual := current.GetEnvironment()
			if actual.GetRegistration() != env.GetRegistration() || actual.GetAccountId() != env.GetAccountId() ||
				actual.GetProjectId() != env.GetProjectId() || actual.GetApplicationId() != env.GetApplicationId() ||
				(byName && actual.GetName() != env.GetName()) {
				return reportContextNameError(stderr, meta, errNamedScope)
			}
			// The log and metric window belongs to the Environment. Read the
			// revision and resource state after those sources, using the
			// newest authorized view and the usual freshness checks.
			view = current
			description.SpecState = view.GetSpecState()
		}
	}
	switch description.SpecState {
	case "":
		// The client only accepts an absent specState for a pending registration.
		description.NextAction = "resume_registration"
	case "absent":
		description.NextAction = "deploy"
	case "present", "restricted":
		var snapshot cliwait.Result
		// Describe is a read, so a confirmed failure, a superseded revision
		// and ongoing reconciliation are all useful results. The ready path
		// must pass the same complete and fresh proof as deploy --wait.
		if description.SpecState == "restricted" {
			snapshot, err = cliwait.ReadCurrent(ctx, session.client, cmd.resourceID)
		} else {
			snapshot, err = cliwait.ReadReady(ctx, session.client, cmd.resourceID, view.GetCurrent().GetRevision())
		}
		noRevision := description.SpecState == "restricted" && errors.Is(err, cliwait.ErrSpecAbsent)
		if err != nil && !noRevision && !errors.Is(err, cliwait.ErrNotReady) &&
			!errors.Is(err, cliwait.ErrAttemptFailed) && !errors.Is(err, cliwait.ErrSuperseded) {
			if cmd.observability.enabled && ctx.Err() == nil {
				issue := describeObservationError(snapshot.Meta, err)
				description.StatusIssue = &issue
				break
			}
			writeRequestError(stderr, snapshot.Meta, err)
			return cliwait.ExitCode(err)
		}
		if err := description.setStatus(snapshot.Status, snapshot.Revision); err != nil {
			writeRequestError(stderr, snapshot.Meta, err)
			return 1
		}
		if cmd.output != "json" && description.Result != "ready" {
			description.setDiagnostics(snapshot.Status)
		}
	}

	description.Hint = description.nextActionHint()
	if cmd.resources && description.SpecState != "" {
		view, meta, err := session.client.ReadWorkloadUsage(ctx, env.GetId())
		if err != nil {
			if cmd.observability.enabled {
				issue := describeObservationError(meta, err)
				description.ResourceIssue = &issue
			} else {
				writeRequestError(stderr, meta, err)
				code = ioriclient.ExitCode(err)
			}
		} else if view.Address.AccountID != env.GetAccountId() || view.Address.ProjectID != env.GetProjectId() ||
			view.Address.ApplicationID != env.GetApplicationId() || (description.StatusIssue == nil && view.Revision != description.Revision) {
			if cmd.observability.enabled {
				description.ResourceIssue = &describeObservationFailure{State: "scope_or_revision_changed", ExitCode: 1, RequestID: meta.RequestID}
			} else {
				fmt.Fprintln(stderr, "The resource snapshot belongs to a different scope or revision. Repeat the describe command.")
				code = 1
			}
		} else {
			description.ResourceUsage = &view
		}
	}
	if err := description.write(stdout, cmd.output, cmd.profile); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	if description.ResourceUsage != nil && cmd.output != "json" {
		if _, err := fmt.Fprint(stdout, "\nResource usage\n"); err != nil {
			return 1
		}
		if err := writeWorkloadUsage(stdout, "table", *description.ResourceUsage); err != nil {
			fmt.Fprintln(stderr, "Could not write Iori workload usage.")
			return 1
		}
	}
	if description.Observability != nil && cmd.output != "json" {
		if err := description.Observability.write(stdout); err != nil {
			fmt.Fprintln(stderr, "Could not write Iori observability.")
			return 1
		}
	}
	return code
}

func (description *environmentDescription) setStatus(status *ioriv1.RevisionStatus, revision int64) error {
	env, address := description.Environment, status.GetAddress()
	if status.GetRevision() != revision || address.GetEnvironmentId() != env.ID ||
		address.GetApplicationId() != env.ApplicationID || address.GetProjectId() != env.ProjectID ||
		address.GetAccountId() != env.AccountID {
		return errors.New("Iori revision status does not match the selected environment and revision")
	}
	description.Revision = revision
	description.DesiredRevision = status.GetDesiredRevision()
	description.NextAction = status.GetNextAction()
	description.State = status.GetState()
	description.Result = status.GetResult()

	observation := status.GetLastObservation()
	components := observation.GetComponents()
	if len(components) == 0 {
		return nil
	}
	invalid := errors.New("invalid Iori component status")
	if observation.GetSpecRevision() != revision || len(components) > spec.MaxComponents {
		return invalid
	}
	description.ObservedAt = catalogCreated(observation.GetObservedAt())
	seen := make(map[string]bool, len(components))
	for _, component := range components {
		row := describedComponent{ID: component.GetComponentId(), Kind: component.GetKind(), State: component.GetState()}
		if !spec.ValidComponentID(row.ID) || seen[row.ID] {
			return invalid
		}
		seen[row.ID] = true
		switch row.Kind {
		case "web", "worker", "job":
		default:
			return invalid
		}
		switch row.State {
		case "pending", "ready", "retrying", "failed", "running", "succeeded", "suspended", "unknown":
		default:
			return invalid
		}
		if endpoint := component.GetVerifiedEndpoint(); endpoint != "" && status.GetState() == "ready" {
			route := component.GetRoute()
			serving := route.GetServingRevisions()
			if row.Kind != "web" || row.State != "ready" || route.GetState() != "current" ||
				len(serving) != 1 || serving[0] != revision || !describeEndpointSafe(endpoint) {
				return errors.New("invalid Iori verified endpoint")
			}
			if !slices.ContainsFunc(status.GetLastVerified().GetComponents(), func(other *ioriv1.ComponentStatus) bool {
				return other.GetComponentId() == row.ID && other.GetVerifiedEndpoint() == endpoint
			}) {
				return errors.New("Iori verified endpoints do not match")
			}
			row.VerifiedEndpoint = endpoint
		}
		description.Components = append(description.Components, row)
	}
	return nil
}

func (description *environmentDescription) setDiagnostics(status *ioriv1.RevisionStatus) {
	if observation := status.GetLastObservation(); observation != nil && observation.GetSpecRevision() != description.Revision {
		return
	}
	// The status client validates the revision but does not validate diagnostic strings.
	// Project only documented codes and component IDs already validated for this view.
	diagnostics := status.GetDiagnostics()
	for _, diagnostic := range diagnostics[:min(len(diagnostics), 32)] {
		row := describedDiagnostic{code: diagnostic.GetCode(), guidance: describeDiagnosticGuidance(diagnostic.GetCode())}
		if row.guidance == "" {
			continue
		}
		if id := diagnostic.GetComponentId(); slices.ContainsFunc(description.Components, func(component describedComponent) bool {
			return component.ID == id
		}) {
			row.component = id
		}
		if !slices.Contains(description.diagnostics, row) {
			description.diagnostics = append(description.diagnostics, row)
		}
	}
}

func describeDiagnosticGuidance(code string) string {
	switch code {
	case "IMAGE_UNAVAILABLE":
		return "Ask the registry owner to check image availability and runtime pull access."
	case "BINDING_NOT_AVAILABLE", "BINDING_VERSION_MISMATCH":
		return "Ask the binding owner to check access to the requested binding version."
	case "SCHEDULING_BLOCKED":
		return "Ask the platform operator to check why the workload cannot be scheduled."
	case "PROBE_FAILED":
		return "Review the component's probe configuration and application health."
	case "INSUFFICIENT_READY_INSTANCES":
		return "Check why the expected workload instances are not ready."
	case "MIXED_TRAFFIC", "ROUTE_UNVERIFIED", "ROUTE_RETIREMENT_PENDING":
		return "Check which revisions the route is serving with the platform operator."
	case "APPLIED_CONFIG_MISMATCH":
		return "Review the saved spec and ask the platform operator to check the applied configuration."
	case "JOB_FAILED":
		return "Investigate the job failure before starting a new run."
	case "JOB_OUTCOME_UNKNOWN":
		return "Confirm the outcome in the job ledger before starting a new run."
	case "WORKLOAD_RETIREMENT_PENDING":
		return "Wait for previous workload instances to be retired."
	case "UNVERIFIED_FENCE", "CONTROLLER_FAILURE", "CAUSE_UNKNOWN":
		return "Contact the platform operator with the environment ID and revision."
	default:
		return ""
	}
}

func describeEndpointSafe(raw string) bool {
	if len(raw) > 512 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "?#\\") ||
		strings.IndexFunc(raw, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return false
	}
	endpoint, err := url.Parse(raw)
	if err != nil || endpoint.User != nil || endpoint.String() != raw || !utf8.ValidString(endpoint.Path) ||
		strings.IndexFunc(endpoint.Path, func(r rune) bool { return r == '\\' || !strconv.IsPrint(r) }) >= 0 {
		return false
	}
	_, err = ioriclient.NormalizeOrigin("https://" + endpoint.Host)
	return err == nil
}

func (description environmentDescription) nextActionHint() string {
	id := description.Environment.ID
	if description.SpecState == "restricted" {
		if description.State == "spec_absent" {
			return "No revision has been deployed. Ask the environment owner to deploy the application."
		}
		if description.NextAction == "fix_spec" {
			return "Share the environment ID, revision and diagnostics with the application owner."
		}
	}
	switch description.NextAction {
	case "resume_registration":
		return "Finish registration with iori resume --intent-file PATH using the original intent."
	case "deploy":
		return fmt.Sprintf("Check iori get assignment --env %s before deploying with iori deploy --env %s --spec FILE.", id, id)
	case "wait":
		return fmt.Sprintf("Watch this revision with iori status --env %s --revision %d --watch.", id, description.Revision)
	case "contact_platform_operator":
		if description.State == "unassigned" {
			return fmt.Sprintf("Check iori get assignment --env %s -o wide. If you cannot assign the controller, contact the platform operator with the environment ID and revision.", id)
		}
		return "Contact the platform operator with the environment ID and revision."
	case "fix_spec":
		return fmt.Sprintf("Review the saved declaration with iori spec export env/%s --revision %d.", id, description.Revision)
	case "contact_dependency_owner":
		return "Contact the dependency owner with the environment ID and revision."
	case "inspect_desired_revision":
		return fmt.Sprintf("Inspect the desired revision with iori status --env %s --revision %d.", id, description.DesiredRevision)
	default:
		return ""
	}
}

// diagnosticChecks lists read-only follow-ups. Never interpolate diagnostic
// text, a slot, a binding ID, a log line, or a component name into a command.
func (description environmentDescription) diagnosticChecks() []string {
	if description.Revision < 1 || description.Result == "ready" || len(description.diagnostics) == 0 {
		return nil
	}
	target := "env/" + description.Environment.ID
	var commands []string
	add := func(command string) {
		if !slices.Contains(commands, command) {
			commands = append(commands, command)
		}
	}
	for _, problem := range description.diagnostics {
		switch problem.code {
		case "IMAGE_UNAVAILABLE", "APPLIED_CONFIG_MISMATCH", "BINDING_NOT_AVAILABLE", "BINDING_VERSION_MISMATCH", "PROBE_FAILED":
			if description.SpecState == "present" {
				add(fmt.Sprintf("spec export %s --revision %d", target, description.Revision))
			}
		}
		switch problem.code {
		case "IMAGE_UNAVAILABLE":
			add("logs " + target + " --source build --since 15m")
		case "PROBE_FAILED", "INSUFFICIENT_READY_INSTANCES", "JOB_FAILED":
			add("logs " + target + " --since 15m")
		case "MIXED_TRAFFIC", "ROUTE_UNVERIFIED", "ROUTE_RETIREMENT_PENDING":
			add("logs " + target + " --source ingress --since 15m")
		case "SCHEDULING_BLOCKED", "CONTROLLER_FAILURE", "UNVERIFIED_FENCE":
			add("get assignment --env " + target + " -o wide")
		}
	}
	add("get events --for " + target)
	return commands
}

func (description environmentDescription) write(out io.Writer, format, profile string) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(description)
	}
	var buffer bytes.Buffer
	tw := tabwriter.NewWriter(&buffer, 0, 4, 2, ' ', 0)
	env := description.Environment
	fmt.Fprintf(tw, "Name:\t%s\nID:\t%s\nAccount ID:\t%s\nProject ID:\t%s\nApp ID:\t%s\nRegistration:\t%s\n",
		env.Name, env.ID, env.AccountID, env.ProjectID, env.ApplicationID, env.Registration)
	if env.CreatedAt != "" {
		fmt.Fprintf(tw, "Created:\t%s\n", env.CreatedAt)
	}
	if description.SpecState != "" {
		fmt.Fprintf(tw, "Spec:\t%s\n", description.SpecState)
	}
	if description.State == "spec_absent" {
		fmt.Fprintln(tw, "State:\tspec_absent")
	}
	if description.Revision > 0 {
		fmt.Fprintf(tw, "Revision:\t%d\nState:\t%s\nResult:\t%s\n", description.Revision, description.State, description.Result)
		if description.DesiredRevision != description.Revision {
			fmt.Fprintf(tw, "Desired revision:\t%d\n", description.DesiredRevision)
		}
	}
	if description.StatusIssue == nil {
		fmt.Fprintf(tw, "Next action:\t%s\n", description.NextAction)
	} else {
		fmt.Fprintf(tw, "Revision status:\t%s %s\n", description.StatusIssue.State, description.StatusIssue.detail())
	}
	if description.ResourceIssue != nil {
		fmt.Fprintf(tw, "Resource usage:\t%s %s\n", description.ResourceIssue.State, description.ResourceIssue.detail())
	}
	if description.Hint != "" && (description.NextAction != "wait" || description.Revision == 0) {
		fmt.Fprintln(tw, description.Hint)
	}
	profileArg := ""
	if profile != "" && profile != "default" {
		profileArg = " --profile " + profile
	}
	if description.Revision > 0 && description.Result != "ready" {
		action, watch := "Inspect", ""
		if description.NextAction == "wait" && len(description.diagnostics) == 0 {
			action, watch = "Watch", " --watch"
		}
		fmt.Fprintf(tw, "%s this revision with iori status --env %s --revision %d%s%s\n", action, env.ID, description.Revision, profileArg, watch)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(description.diagnostics) != 0 {
		fmt.Fprintln(&buffer, "\nLast reported diagnostics")
		for _, diagnostic := range description.diagnostics {
			fmt.Fprint(&buffer, diagnostic.code)
			if diagnostic.component != "" {
				fmt.Fprintf(&buffer, " (%s)", diagnostic.component)
			}
			fmt.Fprintf(&buffer, "  %s\n", diagnostic.guidance)
		}
	}
	if len(description.Components) != 0 {
		fmt.Fprint(&buffer, "\nLast observed components")
		if description.ObservedAt != "" {
			fmt.Fprintf(&buffer, " (%s)", description.ObservedAt)
		}
		fmt.Fprintln(&buffer)
		table := resourceTable{header: []string{"ID", "KIND", "STATE", "VERIFIED ENDPOINT"}}
		for _, component := range description.Components {
			table.add(component.ID, component.Kind, component.State, component.VerifiedEndpoint)
		}
		if err := table.write(&buffer, "table"); err != nil {
			return err
		}
	}
	if checks := description.diagnosticChecks(); len(checks) > 0 {
		fmt.Fprintln(&buffer, "\nRead-only checks for this environment")
		for _, check := range checks {
			fmt.Fprintf(&buffer, "  iori %s%s\n", check, profileArg)
		}
	}
	_, err := buffer.WriteTo(out)
	return err
}
