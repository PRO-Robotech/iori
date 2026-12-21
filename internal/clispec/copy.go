// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package clispec

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type CopyOptions struct {
	AccountID     string
	ApplicationID string
	EnvironmentID string
	ReuseImage    bool
	CopyCommand   bool
}

// Copy takes portable definitions from a saved revision and dependent fields
// from an explicit destination declaration. No source binding is transferred.
func Copy(source, connections *ioriv1.ApplicationSpec, options CopyOptions) (*ioriv1.ApplicationSpec, error) {
	if err := validateComponents(source); err != nil {
		return nil, err
	}
	byComponent, err := copyConnections(source, connections)
	if err != nil {
		return nil, err
	}
	result := &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	if len(connections.GetDatabaseRequests()) != 0 {
		result.SchemaVersion = "2"
		for _, order := range connections.GetDatabaseRequests() {
			result.DatabaseRequests = append(result.DatabaseRequests, proto.CloneOf(order))
		}
	}
	var issues []error
	if len(source.GetDatabaseRequests()) > len(result.DatabaseRequests) {
		issues = append(issues, errors.New("provide new destination database requests in --connections"))
	}
	for _, original := range source.GetComponents() {
		connection := byComponent[original.GetComponentId()]
		component := &ioriv1.ComponentSpec{
			ComponentId: original.GetComponentId(), Kind: original.GetKind(), Suspended: original.GetSuspended(),
			ReadinessProbe: proto.CloneOf(original.GetReadinessProbe()),
		}
		if original.Replicas != nil {
			component.Replicas = proto.Int32(original.GetReplicas())
		}
		if original.ContainerPort != nil {
			component.ContainerPort = proto.Int32(original.GetContainerPort())
		}
		if err := copyImage(component, original, connection, options); err != nil {
			issues = append(issues, err)
		}
		if err := copyCommand(component, original, connection, options.CopyCommand); err != nil {
			issues = append(issues, err)
		}
		if err := reconnectComponent(component, original, connection, source); err != nil {
			issues = append(issues, err)
		}
		if err := reconnectDatabaseMigration(component, original, connection, options.EnvironmentID); err != nil {
			issues = append(issues, err)
		}
		if component.GetDatabaseMigration() != nil && connections.GetSchemaVersion() == "2" {
			issues = append(issues, errors.New("databaseMigration in --connections requires schema version 1"))
		}
		result.Components = append(result.Components, component)
	}
	if err := errors.Join(issues...); err != nil {
		return nil, err
	}
	normalized, err := spec.NormalizeV1(result, spec.WriteVersion(result))
	if err != nil {
		return nil, err
	}
	return normalized.Spec, nil
}

func copyConnections(source, connections *ioriv1.ApplicationSpec) (map[string]*ioriv1.ComponentSpec, error) {
	if connections == nil {
		return nil, nil
	}
	if connections.GetSchemaVersion() != "" && connections.GetSchemaVersion() != "1" && connections.GetSchemaVersion() != "2" {
		return nil, errors.New("invalid --connections schema version")
	}
	sourceIDs := make(map[string]bool, len(source.GetComponents()))
	for _, component := range source.GetComponents() {
		sourceIDs[component.GetComponentId()] = true
	}
	result := make(map[string]*ioriv1.ComponentSpec, len(connections.GetComponents()))
	for _, component := range connections.GetComponents() {
		id := component.GetComponentId()
		if !sourceIDs[id] {
			return nil, errors.New("--connections includes a component absent from the source revision")
		}
		if result[id] != nil {
			return nil, fmt.Errorf("component %s appears more than once in --connections", id)
		}
		if component.GetKind() != "" || component.Replicas != nil || component.ContainerPort != nil ||
			component.ReadinessProbe != nil || component.GetSuspended() {
			return nil, fmt.Errorf("component %s in --connections may specify only image, command, args, bindings, route, runKey and databaseMigration", id)
		}
		result[id] = component
	}
	return result, nil
}

func copyImage(component, original, connection *ioriv1.ComponentSpec, options CopyOptions) error {
	image := connection.GetImage()
	if image == "" && options.ReuseImage {
		image = original.GetImage()
	}
	ref, err := spec.ParseImage(image)
	if err != nil {
		return fmt.Errorf("component %s needs a digest-pinned destination image in --connections or --reuse-image", component.GetComponentId())
	}
	if registry.IsApplicationRepository(ref.Repository) {
		repo, valid := registry.WorkloadApplicationRepository(options.AccountID, options.ApplicationID)
		if !valid || ref.Repository != repo {
			return fmt.Errorf("component %s image belongs to another application. Import a pin into the destination application and set image in --connections", component.GetComponentId())
		}
	}
	component.Image = image
	return nil
}

func copyCommand(component, original, connection *ioriv1.ComponentSpec, allowSource bool) error {
	command, args := connection.GetCommand(), connection.GetArgs()
	if allowSource {
		if command == nil {
			command = original.GetCommand()
		}
		if args == nil {
			args = original.GetArgs()
		}
	}
	if command == nil && original.GetCommand() != nil || args == nil && original.GetArgs() != nil {
		return fmt.Errorf("component %s needs an explicit command and args choice. Use --copy-command or supply replacements in --connections", component.GetComponentId())
	}
	component.Command, component.Args = proto.CloneOf(command), proto.CloneOf(args)
	return nil
}

func reconnectComponent(component, original, connection *ioriv1.ComponentSpec, source *ioriv1.ApplicationSpec) error {
	id := component.GetComponentId()
	var issues []error
	route := connection.GetRoute()
	if original.GetRoute() != nil && route == nil {
		issues = append(issues, fmt.Errorf("component %s needs a destination route in --connections", id))
	}
	for _, from := range source.GetComponents() {
		if route != nil && route.GetId() != "" && route.GetId() == from.GetRoute().GetId() {
			issues = append(issues, fmt.Errorf("component %s route must use a different ID from the source routes", id))
			break
		}
	}
	component.Route = proto.CloneOf(route)
	bindings := connection.GetBindings()
	for _, from := range original.GetBindings() {
		found := false
		for _, binding := range bindings {
			if binding.GetEnvName() == from.GetEnvName() {
				found = true
				break
			}
		}
		if !found {
			issues = append(issues, fmt.Errorf("component %s needs a destination %s binding for %s in --connections", id, from.GetKind(), from.GetEnvName()))
		}
	}
	for _, binding := range bindings {
		if usesSourceBinding(source, binding) {
			issues = append(issues, fmt.Errorf("component %s destination bindings must use different objects from the source bindings", id))
		}
		component.Bindings = append(component.Bindings, proto.CloneOf(binding))
	}
	if connection.GetRunKey() != "" {
		component.RunKey = proto.String(connection.GetRunKey())
	}
	if original.GetKind() == "job" && (component.GetRunKey() == "" || component.GetRunKey() == original.GetRunKey()) {
		issues = append(issues, fmt.Errorf("component %s needs a new runKey in --connections", id))
	}
	return errors.Join(issues...)
}

func reconnectDatabaseMigration(component, original, connection *ioriv1.ComponentSpec, environmentID string) error {
	source, destination := original.GetDatabaseMigration(), connection.GetDatabaseMigration()
	id := component.GetComponentId()
	switch {
	case source == nil && destination == nil:
		return nil
	case source == nil:
		return fmt.Errorf("component %s may specify databaseMigration in --connections only when copying a migration Job", id)
	case destination == nil:
		return fmt.Errorf("component %s needs an explicit destination databaseMigration in --connections", id)
	case environmentID == "":
		return fmt.Errorf("component %s needs the new Job environment ID to check the destination databaseMigration", id)
	case destination.GetEnvironmentId() == environmentID:
		return fmt.Errorf("component %s destination databaseMigration must use a separate database environment from the new Job", id)
	case destination.GetEnvironmentId() == source.GetEnvironmentId() && destination.GetRequestId() == source.GetRequestId():
		return fmt.Errorf("component %s destination databaseMigration must use a different database order from the source Job", id)
	}
	component.DatabaseMigration = proto.CloneOf(destination)
	return nil
}

func usesSourceBinding(source *ioriv1.ApplicationSpec, binding *ioriv1.EnvBinding) bool {
	refID := binding.GetRef().GetId()
	if refID == "" {
		return false
	}
	for _, component := range source.GetComponents() {
		for _, original := range component.GetBindings() {
			if original.GetKind() == binding.GetKind() && original.GetRef().GetId() == refID {
				return true
			}
		}
	}
	return false
}
