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
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const notesDatabaseRequest = "notes-db"

type notesSpecOptions struct {
	stage, databaseEnv, configID, secretID string
	configVersion, secretVersion           int64
	image                                  spec.Image
}

func parseNotesSpecRender(cmd *command, flags *commandFlags, args []string) (command, error) {
	options := &cmd.notesSpec
	var configVersion, secretVersion, image string
	singleStringFlag(flags, "stage", &options.stage)
	singleStringFlag(flags, "image", &image)
	singleStringFlag(flags, "database-env", &options.databaseEnv)
	singleStringFlag(flags, "config", &options.configID)
	singleStringFlag(flags, "secret", &options.secretID)
	singleStringFlag(flags, "config-version", &configVersion)
	singleStringFlag(flags, "secret-version", &secretVersion)
	singleStringFlag(flags, "out-file", &cmd.outFile)
	positional, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if len(positional) != 2 || positional[0] != "notes" || !strings.HasPrefix(positional[1], "env/") {
		return *cmd, flags.argumentError("use spec render notes env/NAME or env/ID with the selected application")
	}
	cmd.envID = resourceArgument("env", positional[1])
	if !validEnvironmentSelection(cmd.envID) || !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("specify an exact environment name or ID and a valid Iori profile")
	}
	if image != "" {
		ref, err := spec.ParseImage(image)
		if err != nil || ref.Registry != imageImportRegistry || !registry.IsCanonicalApplicationRepository(ref.Repository) ||
			image != ref.Registry+"/"+ref.Repository+"@"+ref.Digest {
			return *cmd, flags.argumentError("--image requires the canonical digest-pinned Zot application image returned by image import")
		}
		options.image = ref
	}
	if options.stage != "migration" && options.databaseEnv != "" {
		return *cmd, flags.argumentError("--database-env requires --stage migration")
	}
	hasBindings := options.configID != "" || options.secretID != "" || configVersion != "" || secretVersion != ""
	switch options.stage {
	case "order":
		if hasBindings {
			return *cmd, flags.argumentError("the order stage uses only the database request. Use --stage application for bindings")
		}
	case "migration":
		if hasBindings {
			return *cmd, flags.argumentError("the migration stage receives its PostgreSQL login from Iori. Use --stage application for bindings")
		}
		databaseEnv, hasPrefix := strings.CutPrefix(options.databaseEnv, "env/")
		if !hasPrefix || !validEnvironmentSelection(databaseEnv) {
			return *cmd, flags.argumentError("the migration stage requires --database-env env/NAME or env/ID")
		}
		if databaseEnv == cmd.envID {
			return *cmd, flags.argumentError("choose different environments for the Job and PostgreSQL order")
		}
		options.databaseEnv = databaseEnv
	case "application":
		options.configID = resourceArgument("config", options.configID)
		options.secretID = resourceArgument("secret", options.secretID)
		if !vaultinput.ValidItemID("config", options.configID) || !vaultinput.ValidItemID("secret", options.secretID) {
			return *cmd, flags.argumentError("the application stage requires exact --config config/ID and --secret secret/ID")
		}
		options.configVersion = parseRevisionNumber(configVersion)
		options.secretVersion = parseRevisionNumber(secretVersion)
		if (configVersion != "" && options.configVersion == 0) || (secretVersion != "" && options.secretVersion == 0) {
			return *cmd, flags.argumentError("use positive exact versions for --config-version and --secret-version")
		}
	default:
		return *cmd, flags.argumentError("use --stage order, --stage migration or --stage application")
	}
	return *cmd, flags.validateOutput(cmd.output, "yaml", "json")
}

func runNotesSpecRender(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	options := cmd.notesSpec
	digest := options.image.Digest
	if digest == "" {
		example, _ := ctx.Value(adminNotesImageKey{}).(string)
		var err error
		digest, err = imageImportSourceDigest(example, imageImportNotesRepository)
		if err != nil {
			fmt.Fprintln(stderr, "Notes rendering requires the installed admin console with a configured Notes image.")
			return 2
		}
	}
	selected, err := readSelectedContext(cmd.profile)
	if err != nil || selected.Scope.ProjectID == "" {
		return reportContextNameError(stderr, ioriclient.ResponseMeta{}, errNamedProject)
	}
	if selected.Scope.ApplicationID == "" {
		return reportContextNameError(stderr, ioriclient.ResponseMeta{}, errNamedApp)
	}
	scope := selected.Scope
	if options.image.Digest != "" {
		repository, valid := registry.WorkloadApplicationRepository(scope.AccountID, scope.ApplicationID)
		if !valid || options.image.Repository != repository {
			fmt.Fprintln(stderr, "--image must refer to the selected application's Zot repository.")
			return 2
		}
	}
	ctx = context.WithValue(ctx, registrationAccountKey{}, selected.Scope.AccountID)
	mode := boundReads
	if options.stage != "order" {
		mode = boundWithRegistration
	}
	ctx, session, code, err := openSelectedResourceSession(ctx, selected, mode)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	if err := checkCredentialAccount(ctx, session.activeAccount, "Iori"); err != nil {
		return notesRenderError(ctx, stderr, "checking the selected login", ioriclient.ResponseMeta{}, err, "")
	}
	name := cmd.envID
	id, meta, err := resolveContextEnvironment(ctx, session.client, selected.Scope, name)
	if err != nil {
		return reportContextNameError(stderr, meta, err)
	}
	view, meta, err := session.client.GetEnvironment(ctx, id)
	if err != nil {
		return notesRenderError(ctx, stderr, "reading the selected environment", meta, err, "")
	}
	target := cliintent.Target{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: id}
	if !notesEnvironmentMatches(view, target) || (!jwsv1.ValidEnvironmentID(name) && view.GetEnvironment().GetName() != name) {
		return reportContextNameError(stderr, meta, errNamedScope)
	}
	image := fmt.Sprintf("%s/iori/apps/%s--%s@%s", imageImportRegistry, target.AccountID, target.ApplicationID, digest)
	if options.stage == "migration" {
		return runNotesMigrationRender(ctx, cmd, selected, session, target, view, image, stdout, stderr)
	}
	rendered := notesOrderSpec(image)
	var source string
	var bindings notesApplicationBindings
	var catalog *projectCatalog
	if options.stage == "order" {
		if view.GetSpecState() != "absent" || view.GetCurrent() != nil {
			return notesRenderError(ctx, stderr, "checking that the environment is empty", meta, errFirstApplyConflict,
				fmt.Sprintf("Use get databases --env env/%s to see any existing order.", id))
		}
	} else {
		source, err = notesOrderSource(view, image)
		if err != nil {
			hint := "Render and apply the order declaration first. Keep the suspended order revision until the database and its bindings are ready."
			if options.image.Digest != "" {
				hint += " Use the same --image as the saved order."
			}
			return notesRenderError(ctx, stderr, "checking the saved Notes order", meta, err, hint)
		}
		if err := checkNotesDatabaseReady(ctx, session.client, target, source, view.GetCurrent().GetRevision()); err != nil {
			return notesRenderError(ctx, stderr, "checking PostgreSQL readiness", ioriclient.ResponseMeta{}, err,
				fmt.Sprintf("Run wait --for=condition=Ready database/%s --env env/%s.", source, id))
		}
		catalog, err = openKanameCatalog(ctx, cmd.profile)
		if err != nil {
			return notesRenderError(ctx, stderr, "checking the registration login", ioriclient.ResponseMeta{}, catalogLoginHint(cmd.profile, err),
				"Run auth login --acr 2 and auth login --registration --acr 2 with the original user.")
		}
		defer catalog.kaname.CloseIdleConnections()
		if catalog.actor != session.actor || !selected.matchesProfile(cmd.profile, catalog.primary) {
			return notesRenderError(ctx, stderr, "checking the registration login", ioriclient.ResponseMeta{}, cliintent.ErrIdentityMismatch, "")
		}
		bindings, err = prepareNotesBindings(ctx, session, catalog, target, source, options, stderr)
		if err != nil {
			return notesRenderError(ctx, stderr, "checking the exact workload bindings", ioriclient.ResponseMeta{}, err, "")
		}
		rendered.Components[0] = &ioriv1.ComponentSpec{
			ComponentId: "app", Kind: "web", Image: image, Replicas: proto.Int32(1), ContainerPort: proto.Int32(8080),
			ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/readyz"}, Bindings: bindings.entries,
		}
	}
	validated, meta, err := validateNotesDeclaration(ctx, session.client, id, rendered)
	if err != nil {
		hint := fmt.Sprintf("Check %s and the postgres-small offer for this environment.", options.imageImportCommand(target.ApplicationID))
		var remote *ioriclient.APIError
		if source != "" && errors.As(err, &remote) && remote.Reason == "REFERENCE_UNAVAILABLE_TO_TARGET" {
			hint = fmt.Sprintf("Check get config/%s and get secret/%s, their requested versions and the exact PostgreSQL binding.",
				options.configID, options.secretID)
		}
		return notesRenderError(ctx, stderr, "validating the declaration and its image and references", meta, err,
			hint)
	}
	current, meta, err := session.client.GetEnvironment(ctx, id)
	if err == nil && (!notesEnvironmentMatches(current, target) || current.GetSpecState() != view.GetSpecState() ||
		!proto.Equal(current.GetCurrent(), view.GetCurrent()) ||
		!notesOrderMatches(current, source)) {
		err = fmt.Errorf("%w. The environment or its declaration changed during rendering", errFirstApplyConflict)
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "rechecking the selected environment", meta, err, "")
	}
	if source != "" {
		if err := bindings.confirm(ctx, session.client, catalog, target); err != nil {
			return notesRenderError(ctx, stderr, "rechecking the exact workload bindings", ioriclient.ResponseMeta{}, err, "")
		}
		if err := checkNotesDatabaseReady(ctx, session.client, target, source, view.GetCurrent().GetRevision()); err != nil {
			return notesRenderError(ctx, stderr, "rechecking PostgreSQL readiness", ioriclient.ResponseMeta{}, err, "")
		}
	}
	if err := ctx.Err(); err != nil {
		return notesRenderError(ctx, stderr, "writing the declaration", ioriclient.ResponseMeta{}, err, "")
	}
	file, code := writeNotesDeclaration(cmd, validated, stdout, stderr)
	if code != 0 {
		return code
	}
	if source == "" {
		fmt.Fprintf(stderr, "Apply the PostgreSQL order.\napply env/%s -f %s --if-empty\n", id, file)
		fmt.Fprintf(stderr, "Find the source and wait for the owner to confirm PostgreSQL readiness.\nget databases --env env/%s -o wide\n", id)
		if options.image.Digest != "" {
			fmt.Fprintln(stderr, "Use the same --image when rendering the migration and application declarations.")
		}
	} else {
		fmt.Fprintf(stderr, "Notes expects its schema migration for database/%s in env/%s. Confirm that migration before applying.\n", source, id)
		fmt.Fprintf(stderr, "Apply the Notes workload.\napply env/%s -f %s --if-revision %d --wait\n", id, file, view.GetCurrent().GetRevision())
	}
	return 0
}

func (o notesSpecOptions) imageImportCommand(applicationID string) string {
	command := "image import --app app/" + applicationID
	if o.image.Digest != "" {
		return command + " --source SOURCE_IMAGE"
	}
	return command + " --example notes"
}

func notesEnvironmentMatches(view *ioriv1.EnvironmentView, target cliintent.Target) bool {
	env := view.GetEnvironment()
	return env.GetRegistration() == "confirmed" && env.GetId() == target.EnvironmentID && env.GetAccountId() == target.AccountID &&
		env.GetProjectId() == target.ProjectID && env.GetApplicationId() == target.ApplicationID
}

func notesOrderSpec(image string) *ioriv1.ApplicationSpec {
	return &ioriv1.ApplicationSpec{
		SchemaVersion: "2", DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: notesDatabaseRequest, Class: spec.DatabaseClassPostgresSmall}},
		Components: []*ioriv1.ComponentSpec{{ComponentId: "app", Kind: "worker", Image: image, Replicas: proto.Int32(1), Suspended: true}},
	}
}

// Validate the entire target list on the second read. Matching the first
// request alone would accept a duplicate or an unexpected extra database.
func notesOrderMatches(view *ioriv1.EnvironmentView, source string) bool {
	orders, err := ioriclient.DatabaseOrderCatalog(view)
	if err != nil {
		return false
	}
	if source == "" {
		return len(orders) == 0
	}
	return len(orders) == 1 && orders[0].RequestID == notesDatabaseRequest && orders[0].SourceID == source
}

func notesOrderSource(view *ioriv1.EnvironmentView, image string) (string, error) {
	current := view.GetCurrent()
	expected, err := spec.NormalizeV1(notesOrderSpec(image), current.GetNormalizationVersion())
	if err != nil || current.GetSpecDigest() != expected.Digest || !proto.Equal(current.GetSpec(), expected.Spec) {
		return "", errFirstApplyConflict
	}
	orders, err := ioriclient.DatabaseOrderCatalog(view)
	if err != nil {
		return "", err
	}
	if len(orders) != 1 || orders[0].RequestID != notesDatabaseRequest {
		return "", errDatabaseOrderTargets
	}
	return orders[0].SourceID, nil
}

func validateNotesDeclaration(ctx context.Context, client *ioriclient.Client, id string, declaration *ioriv1.ApplicationSpec,
) (*ioriv1.ApplicationSpec, ioriclient.ResponseMeta, error) {
	result, meta, err := client.ValidateSpec(ctx, id, declaration)
	if err != nil {
		return nil, meta, err
	}
	normalized, err := spec.NormalizeV1(declaration, result.GetNormalizationVersion())
	if err != nil || !result.GetValid() || !proto.Equal(normalized.Spec, result.GetSpec()) {
		return nil, meta, errors.New("Iori validation did not confirm the requested Notes declaration")
	}
	return normalized.Spec, meta, nil
}

func writeNotesDeclaration(cmd command, declaration *ioriv1.ApplicationSpec, stdout, stderr io.Writer) (string, int) {
	raw, err := ioriclient.EncodeSpec(declaration)
	if err == nil && cmd.output == "yaml" {
		var object map[string]any
		if err = json.Unmarshal(raw, &object); err == nil {
			raw, err = yaml.Marshal(object)
		}
	} else if err == nil {
		var formatted bytes.Buffer
		if err = json.Indent(&formatted, raw, "", "  "); err == nil {
			raw = append(formatted.Bytes(), '\n')
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "Cannot encode the verified Notes declaration.")
		return "", 1
	}
	file := "FILE"
	if cmd.outFile != "" {
		if err := savePrivateSpec(cmd.outFile, raw); err != nil {
			fmt.Fprintln(stderr, err)
			return "", 2
		}
		file = filepath.Base(cmd.outFile)
	} else if n, err := stdout.Write(raw); err != nil || n != len(raw) {
		fmt.Fprintln(stderr, "Cannot write the verified Notes declaration.")
		return "", 1
	}
	return file, 0
}

func notesRenderError(ctx context.Context, stderr io.Writer, stage string, meta ioriclient.ResponseMeta, err error, hint string) int {
	return deploymentFlowError(ctx, stderr, "Notes declaration", stage, meta, err, hint)
}
