// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	projectGrantNotVisible = "NOT_VISIBLE"
	projectGrantJournaled  = "SESSION_RECORD"
	projectGrantMultiple   = "MULTIPLE_MATCHES"
)

func validAdminProjectGrantStep(value string) bool {
	role, subjectID, ok := strings.Cut(value, "/")
	if !ok {
		return false
	}
	switch role {
	case grantRoleName(adminProjectViewerRole), grantRoleName(adminProjectControllerRole):
		return ids.IsValid(subjectID, "sva")
	case grantRoleName(adminProjectOperatorRole), grantRoleName(adminProjectImageUserRole), grantRoleName(adminProjectImagePublisherRole):
		return ids.IsValid(subjectID, "usr")
	default:
		return false
	}
}

func adminProjectGrantStep(grant ioriclient.KanameProjectGrant) string {
	return grantRoleName(grant.RoleID) + "/" + grant.Subject.GetId()
}

func adminProjectGrantSubjectType(grant ioriclient.KanameProjectGrant) string {
	switch grant.Subject.GetType() {
	case iamv1.SubjectType_SUBJECT_TYPE_USER:
		return "user"
	case iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT:
		return "service_account"
	default:
		return ""
	}
}

func matchesAdminProjectGrant(grant ioriclient.KanameProjectGrant, visible ioriclient.KanameProjectGrantDetails) bool {
	if visible.ProjectID != grant.ProjectID || visible.RoleID != grant.RoleID || visible.SubjectID != grant.Subject.GetId() ||
		visible.SubjectType != adminProjectGrantSubjectType(grant) || visible.TargetType != "resources" ||
		len(visible.Targets) != len(grant.Targets) {
		return false
	}
	for _, want := range grant.Targets {
		if !slices.Contains(visible.Targets, ioriclient.KanameProjectGrantTarget{Type: want.GetType(), ID: want.GetId()}) {
			return false
		}
	}
	return true
}

func observeAdminProjectGrant(grant ioriclient.KanameProjectGrant, visible []ioriclient.KanameProjectGrantDetails,
	file string,
) (status, bindingID string, err error) {
	status = projectGrantNotVisible
	for _, current := range visible {
		if !matchesAdminProjectGrant(grant, current) {
			continue
		}
		if bindingID != "" {
			return projectGrantMultiple, "", nil
		}
		status, bindingID = current.Status, current.BindingID
	}
	if status != projectGrantNotVisible {
		return status, bindingID, nil
	}
	// A marker lacking a ticket can mean Kaname accepted the POST but its
	// response was lost. The session journal takes precedence over absence
	// from the visible list.
	if _, err := os.Lstat(file); err == nil {
		return projectGrantJournaled, "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", errors.New("cannot check the protected Kaname grant record")
	}
	return status, "", nil
}

func recoverAdminProjectGrants(ctx context.Context, client *ioriclient.ChildRegistrationClient, origin, dir, subject string,
	options adminProjectOptions, grants []ioriclient.KanameProjectGrant, stdout, stderr io.Writer,
) error {
	if options.resume != "" {
		index := slices.IndexFunc(grants, func(grant ioriclient.KanameProjectGrant) bool {
			return adminProjectGrantStep(grant) == options.resume
		})
		if index == -1 {
			return errors.New("the selected step is outside this user's exact project grant package. Check it with --plan")
		}
		grants = grants[index : index+1]
	}

	visible, err := client.ListKanameProjectGrants(ctx, subject, options.project)
	if err != nil {
		return err
	}
	table := resourceTable{header: []string{"STEP", "STATE", "BINDING ID", "ROLE ID", "SUBJECT", "TARGETS"}}
	var commands []string
	for _, grant := range grants {
		file, err := adminProjectGrantFile(dir, origin, subject, grant)
		if err != nil {
			return err
		}
		status, bindingID, err := observeAdminProjectGrant(grant, visible, file)
		if err != nil {
			return err
		}
		if options.resume != "" {
			switch status {
			case "ACTIVE":
				current, err := client.GetKanameProjectGrant(ctx, subject, grant.ProjectID, bindingID)
				if err != nil {
					return err
				}
				if current.Status != "ACTIVE" || !matchesAdminProjectGrant(grant, current) {
					return errors.New("the exact grant changed during verification. Check the package again with --plan")
				}
				return writeProjectGrant(stdout, "wide", current)
			case projectGrantNotVisible:
				// The user explicitly attested that this exact step was
				// never submitted. A fresh list alone cannot attest that.
				return applyAdminProjectGrants(ctx, client, origin, dir, subject, grants, stdout, stderr)
			case "PENDING", "REVOKED":
				return fmt.Errorf("the exact grant is %s. Check it with get grant/%s --project %s", status, bindingID, grant.ProjectID)
			default:
				return fmt.Errorf("the selected grant step is %s. Check its outcome with get grants --project %s -o wide or the current session receipt",
					status, grant.ProjectID)
			}
		}
		targets := make([]string, 0, len(grant.Targets))
		for _, target := range grant.Targets {
			targets = append(targets, target.GetType()+"/"+target.GetId())
		}
		step := adminProjectGrantStep(grant)
		table.add(step, status, bindingID, grant.RoleID, adminProjectGrantSubjectType(grant)+"/"+grant.Subject.GetId(),
			strings.Join(targets, ", "))
		if status == projectGrantNotVisible {
			commands = append(commands, options.resumeCommand(step))
		}
	}
	if err := table.write(stdout, "wide"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "Check visible bindings with get grants --project %s -o wide.\n", options.project); err != nil {
		return err
	}
	if len(commands) == 0 {
		return nil
	}
	_, err = fmt.Fprintf(stdout, "NOT_VISIBLE leaves the previous outcome unknown. Run a command below only if you know that the exact step was never submitted.\n%s\n",
		strings.Join(commands, "\n"))
	return err
}

func (options adminProjectOptions) resumeCommand(step string) string {
	command := fmt.Sprintf("project grant --project %s --confirm %s", options.project, options.project)
	if options.reservation != "" {
		command = reservationGrantCommand(options.project, options.reservation, options.application)
	}
	return command + " --resume " + step
}
