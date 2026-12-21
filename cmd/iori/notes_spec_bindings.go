// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type notesSpecGrant struct {
	grant     ioriclient.KanameProjectGrant
	bindingID string
	kind      string
	item      string
}

type notesApplicationBindings struct {
	entries    []*ioriv1.EnvBinding
	grants     []notesSpecGrant
	enrollment *ioriv1.WorkloadEnrollment
}

func prepareNotesBindings(ctx context.Context, session profileSession, catalog *projectCatalog, target cliintent.Target,
	source string, options notesSpecOptions, diagnostics io.Writer,
) (notesApplicationBindings, error) {
	var result notesApplicationBindings
	config, err := readNotesVaultRef(ctx, session.client, target, "config", options.configID, "marker", options.configVersion)
	if err != nil {
		return result, err
	}
	secret, err := readNotesVaultRef(ctx, session.client, target, "secret", options.secretID, "write_token", options.secretVersion)
	if err != nil {
		return result, err
	}
	enrollment, err := readVerifiedWorkloadEnrollment(ctx, session, target.Address())
	if err != nil {
		return result, err
	}
	result.enrollment = enrollment
	ctx, cancel := context.WithDeadline(ctx, enrollment.GetExpiresAt().AsTime())
	defer cancel()
	for _, item := range []struct{ kind, id, selector string }{
		{"config", config.GetId(), "config/" + config.GetId()},
		{"secret", secret.GetId(), "secret/" + secret.GetId()},
		{"database", source, notesDatabaseRequest},
	} {
		grant, err := readNotesSpecGrant(ctx, catalog, target, enrollment.GetServiceAccountId(), item.kind, item.id, item.selector)
		if err != nil {
			return result, err
		}
		result.grants = append(result.grants, grant)
	}
	database := result.grants[len(result.grants)-1]
	dbTarget := adminWorkloadTarget{grant: database.grant, address: target.Address(), enrollment: enrollment}
	version, err := dbTarget.recoverDatabaseVersion(ctx, session.client, catalog.kaname, catalog.actor.SubjectID,
		notesDatabaseRequest, database.bindingID, "", diagnostics)
	if err != nil {
		return result, err
	}
	if version == "" {
		return result, database.diagnostic(target, errors.New("the exact PostgreSQL registration version is unavailable"))
	}
	dbRef := &ioriv1.ExternalRef{Id: source, Version: version}
	result.entries = []*ioriv1.EnvBinding{
		{Kind: "config", EnvName: "APP_MARKER", Ref: config, Key: "marker"},
		{Kind: "secret", EnvName: "APP_WRITE_TOKEN", Ref: secret, Key: "write_token"},
		{Kind: "database", EnvName: "DATABASE_URL", Ref: dbRef, Key: "dsn"},
		{Kind: "database", EnvName: "DATABASE_CA", Ref: proto.CloneOf(dbRef), Key: "ca"},
	}
	return result, nil
}

func readNotesVaultRef(ctx context.Context, client *ioriclient.Client, target cliintent.Target,
	kind, id, key string, version int64,
) (*ioriv1.ExternalRef, error) {
	item, _, _, err := client.GetVaultItem(ctx, kind, id, false)
	if err != nil {
		return nil, fmt.Errorf("check %s/%s: %w", kind, id, err)
	}
	if item.GetRegistration() != "registered" || !proto.Equal(item.GetAddress(), target.Address()) {
		return nil, fmt.Errorf("%w. Use a registered %s from env/%s", errFirstApplyConflict, kind, target.EnvironmentID)
	}
	if version == 0 {
		version = item.GetVersion()
	}
	if version > item.GetVersion() || (version == item.GetVersion() && !slices.Contains(item.GetKeys(), key)) {
		return nil, fmt.Errorf("%w. Check version %d and key %s with get %s/%s", errFirstApplyConflict, version, key, kind, id)
	}
	// ValidateSpec checks the key in the exact immutable version, including
	// earlier versions whose keys differ from the current metadata.
	return &ioriv1.ExternalRef{Id: id, Version: strconv.FormatInt(version, 10)}, nil
}

func readNotesSpecGrant(ctx context.Context, catalog *projectCatalog, target cliintent.Target,
	serviceAccountID, kind, id, selector string,
) (notesSpecGrant, error) {
	grant := notesSpecGrant{
		grant: ioriclient.WorkloadProjectGrant(target.ProjectID, serviceAccountID, kind, id),
		kind:  kind, item: selector,
	}
	var err error
	grant.bindingID, err = catalog.kaname.FindWorkloadGrant(ctx, catalog.actor.SubjectID, grant.grant)
	if err != nil {
		return notesSpecGrant{}, grant.diagnostic(target, err)
	}
	return grant, grant.confirm(ctx, catalog, target)
}

func (g notesSpecGrant) diagnostic(target cliintent.Target, err error) error {
	return fmt.Errorf("%w\nCheck with workload get --app app/%s --env env/%s --%s %s",
		err, target.ApplicationID, target.EnvironmentID, g.kind, g.item)
}

func (g notesSpecGrant) confirm(ctx context.Context, catalog *projectCatalog, target cliintent.Target) error {
	binding, err := catalog.kaname.ReadWorkloadGrant(ctx, catalog.actor.SubjectID, g.grant, g.bindingID)
	if err != nil {
		return g.diagnostic(target, err)
	}
	if binding.GetStatus() != iamv1.AccessBinding_ACTIVE {
		return g.diagnostic(target, fmt.Errorf("%w. The exact %s workload binding is %s",
			ioriclient.ErrProjectGrantConflict, g.kind, binding.GetStatus()))
	}
	return nil
}

func (p notesApplicationBindings) confirm(ctx context.Context, client *ioriclient.Client, catalog *projectCatalog, target cliintent.Target) error {
	ctx, cancel := context.WithDeadline(ctx, p.enrollment.GetExpiresAt().AsTime())
	defer cancel()
	app := &ioriv1.ApplicationAddress{AccountId: target.AccountID, ProjectId: target.ProjectID, ApplicationId: target.ApplicationID}
	current, err := client.ReadWorkloadEnrollment(ctx, app, p.enrollment.GetOperationId(), catalog.actor.SubjectID)
	if err != nil {
		return err
	}
	if !proto.Equal(current, p.enrollment) {
		return errors.New("the Iori workload enrollment changed during Notes rendering")
	}
	for _, grant := range p.grants {
		if err := grant.confirm(ctx, catalog, target); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func checkNotesDatabaseReady(ctx context.Context, client *ioriclient.Client, target cliintent.Target, source string, revision int64) error {
	started := time.Now()
	status, _, err := client.GetDatabaseOrderStatus(ctx, target.EnvironmentID, notesDatabaseRequest, source)
	if err != nil {
		return err
	}
	if status.Revision != revision {
		return fmt.Errorf("%w. The PostgreSQL status refers to another revision", errFirstApplyConflict)
	}
	if status.Phase != dborderstatus.Ready {
		return fmt.Errorf("%w. PostgreSQL reports %s (%s)", errFirstApplyConflict, status.Phase, status.Reason)
	}
	if status.FreshUntil == nil || status.FreshUntil.Sub(status.EvaluatedAt) <= time.Since(started) {
		return fmt.Errorf("%w. PostgreSQL owner evidence expired", errFirstApplyConflict)
	}
	return nil
}
