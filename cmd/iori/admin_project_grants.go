// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const adminProjectPollTimeout = 25 * time.Second

var errAdminProjectPollDeadline = errors.New("Kaname operation polling deadline")

type adminProjectPollTimeoutError struct{ error }

func (e *adminProjectPollTimeoutError) Unwrap() error { return e.error }

type adminProjectGrantState struct {
	Ticket               ioriclient.KanameProjectGrantTicket `json:"ticket"`
	Done                 bool                                `json:"done"`
	DatabaseRegistration *adminDatabaseGrantRegistration     `json:"databaseRegistration,omitempty"`
}

type adminDatabaseGrantRegistration struct {
	SourceID string `json:"sourceId"`
	Version  string `json:"version"`
}

var errAdminDatabaseGrantRegistration = errors.New("the exact PostgreSQL workload grant requires its saved registration receipt")

func (r *adminDatabaseGrantRegistration) matches(grant ioriclient.KanameProjectGrant) bool {
	if r == nil || len(grant.Targets) != 1 || grant.Targets[0].GetType() != "iori.database" ||
		grant.Targets[0].GetId() != r.SourceID || !databaseidentity.ValidSourceID(r.SourceID) {
		return false
	}
	_, valid := databaseidentity.RegistrationTime(r.Version)
	return valid
}

type adminProjectGrantResult struct {
	ioriclient.KanameProjectGrantTicket
	ProjectID string               `json:"projectId"`
	RoleID    string               `json:"roleId"`
	SubjectID string               `json:"subjectId"`
	Targets   []*iamv1.ResourceRef `json:"targets"`
}

func applyAdminProjectGrants(ctx context.Context, client *ioriclient.ChildRegistrationClient, origin, dir, subject string,
	grants []ioriclient.KanameProjectGrant, stdout, stderr io.Writer,
) error {
	results := make([]adminProjectGrantResult, 0, len(grants))
	for _, grant := range grants {
		file, err := adminProjectGrantFile(dir, origin, subject, grant)
		if err != nil {
			return err
		}
		ticket, err := applyAdminProjectGrant(ctx, client, subject, grant, file, stderr)
		if err != nil {
			return err
		}
		results = append(results, adminProjectGrantResult{
			KanameProjectGrantTicket: ticket, ProjectID: grant.ProjectID, RoleID: grant.RoleID, SubjectID: grant.Subject.GetId(), Targets: grant.Targets,
		})
	}
	return json.NewEncoder(stdout).Encode(struct {
		Grants []adminProjectGrantResult `json:"grants"`
	}{Grants: results})
}

func adminProjectGrantFile(dir, origin, subject string, grant ioriclient.KanameProjectGrant) (string, error) {
	key, err := json.Marshal(struct {
		Origin  string
		Subject string
		Grant   ioriclient.KanameProjectGrant
	}{Origin: origin, Subject: subject, Grant: grant})
	if err != nil {
		return "", errors.New("cannot identify the exact Kaname project grant")
	}
	digest := sha256.Sum256(key)
	return filepath.Join(dir, "project-grant-"+hex.EncodeToString(digest[:])+".json"), nil
}

func applyAdminProjectGrant(ctx context.Context, client *ioriclient.ChildRegistrationClient, subject string,
	grant ioriclient.KanameProjectGrant, file string, stderr io.Writer,
) (ioriclient.KanameProjectGrantTicket, error) {
	ticket, alreadyDone, err := completeAdminProjectGrant(ctx, client, subject, grant, file, stderr, nil, nil)
	if err == nil && alreadyDone {
		err = client.VerifyProjectGrant(ctx, subject, grant, ticket.BindingID)
	}
	return ticket, err
}

// completeAdminProjectGrant saves the verified operation outcome. Callers must
// read the exact binding when they need to confirm its current state.
func completeAdminProjectGrant(ctx context.Context, client *ioriclient.ChildRegistrationClient, subject string,
	grant ioriclient.KanameProjectGrant, file string, stderr io.Writer,
	registerDatabase func(context.Context) (*adminDatabaseGrantRegistration, error),
	reportRecovery func(bindingID string),
) (ticket ioriclient.KanameProjectGrantTicket, alreadyDone bool, err error) {
	if reportRecovery == nil {
		reportRecovery = func(bindingID string) {
			reportProjectGrantRecovery(ctx, stderr, grant, bindingID)
		}
	}
	var state adminProjectGrantState
	marker, err := json.Marshal(state)
	if err != nil {
		return state.Ticket, false, errors.New("cannot prepare the protected Kaname grant record")
	}
	switch claim := trustedfile.CreatePrivate(file, marker); {
	case claim == nil:
		if registerDatabase != nil {
			state.DatabaseRegistration, err = registerDatabase(ctx)
			if err == nil && !state.DatabaseRegistration.matches(grant) {
				err = errAdminDatabaseGrantRegistration
			}
			if err != nil {
				// The binding is still unsubmitted. Kaname handles an explicit replay of the same child registration.
				return state.Ticket, false, releaseUnsubmittedAdminProjectGrant(file, err)
			}
		}
		step := adminProjectGrantStep(grant)
		if projectGrantGuidanceEnabled(ctx) && validAdminProjectGrantStep(step) && ids.IsValid(grant.ProjectID, "prj") {
			fmt.Fprintln(stderr, "Submitting grant step", step, "for Project", grant.ProjectID)
		}
		state.Ticket, err = client.StartProjectGrant(ctx, subject, grant)
		if err != nil {
			if code := ioriclient.ExitCode(err); code >= 2 && code <= 6 && ctx.Err() == nil {
				return state.Ticket, false, releaseUnsubmittedAdminProjectGrant(file, err)
			}
			reportRecovery("")
			return state.Ticket, false, errors.Join(err, errors.New("verify the exact grant in Kaname before attempting it again"))
		}
		fmt.Fprintln(stderr, "Kaname project grant operation", state.Ticket.OperationID)
		reportRecovery(state.Ticket.BindingID)
		if err := saveAdminProjectGrant(file, state); err != nil {
			return state.Ticket, false, err
		}
	case errors.Is(claim, trustedfile.ErrExists):
		state, err = readAdminProjectGrant(file)
		if err != nil {
			return state.Ticket, false, err
		}
		if !ids.IsValid(state.Ticket.OperationID, "iop") || !ids.IsValid(state.Ticket.BindingID, "acb") {
			reportRecovery("")
			return state.Ticket, false, errors.New("the earlier grant outcome is unknown, verify the exact grant in Kaname before creating another")
		}
		if !state.Done {
			reportRecovery(state.Ticket.BindingID)
		}
		if registerDatabase != nil && !state.DatabaseRegistration.matches(grant) {
			return state.Ticket, false, errAdminDatabaseGrantRegistration
		}
	default:
		return state.Ticket, false, errors.New("cannot create the protected Kaname grant record")
	}
	if state.Done {
		return state.Ticket, true, nil
	}
	if err := waitKanameOperation(ctx, func(ctx context.Context) (bool, error) {
		return client.PollProjectGrant(ctx, subject, grant, state.Ticket)
	}); err != nil {
		return state.Ticket, false, err
	}
	state.Done = true
	return state.Ticket, false, saveAdminProjectGrant(file, state)
}

func projectGrantGuidanceEnabled(ctx context.Context) bool {
	interactive, _ := ctx.Value(reservationGuidanceKey{}).(bool)
	return interactive || adminTunnelWorkspace(ctx) != ""
}

// The grants in a single command are submitted one by one. An interrupted
// console can lose its journal before displaying the aggregate receipt.
func reportProjectGrantRecovery(ctx context.Context, out io.Writer, grant ioriclient.KanameProjectGrant, bindingID string) {
	if !projectGrantGuidanceEnabled(ctx) || !ids.IsValid(grant.ProjectID, "prj") || grantRoleName(grant.RoleID) == grant.RoleID {
		return
	}
	if bindingID == "" {
		fmt.Fprintf(out, "Check the role, recipient and targets with get grants --project %s -o wide\n", grant.ProjectID)
		fmt.Fprintln(out, "An empty list does not resolve the outcome. Wait for positive evidence before submitting the grant again.")
	} else if ids.IsValid(bindingID, "acb") {
		fmt.Fprintf(out, "Check %s with get grant/%s --project %s\n", grantRoleName(grant.RoleID), bindingID, grant.ProjectID)
	}
}

func releaseUnsubmittedAdminProjectGrant(file string, cause error) error {
	if err := os.Remove(file); err != nil {
		return errors.Join(cause, errors.New("cannot release the unsubmitted Kaname grant record"))
	}
	return cause
}

func waitKanameOperation(ctx context.Context, poll func(context.Context) (bool, error)) (err error) {
	ctx, cancel := context.WithTimeoutCause(ctx, adminProjectPollTimeout, errAdminProjectPollDeadline)
	defer cancel()
	defer func() {
		// The transport returns exit 10 when its exchange is interrupted by
		// the polling deadline. Preserve its original error for other callers.
		if err != nil && context.Cause(ctx) == errAdminProjectPollDeadline &&
			(errors.Is(err, context.DeadlineExceeded) || ioriclient.ExitCode(err) == 10) {
			err = &adminProjectPollTimeoutError{err}
		}
	}()
	ticks := time.NewTicker(300 * time.Millisecond)
	defer ticks.Stop()
	for {
		done, err := poll(ctx)
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks.C:
		}
	}
}

func saveAdminProjectGrant(path string, state adminProjectGrantState) error {
	raw, err := json.Marshal(state)
	if err != nil || trustedfile.WritePrivate(path, raw) != nil {
		return errors.New("cannot save the protected Kaname grant record")
	}
	return nil
}

func readAdminProjectGrant(file string) (adminProjectGrantState, error) {
	var state adminProjectGrantState
	raw, err := trustedfile.Read(file, 1024, true)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return adminProjectGrantState{}, errors.New("cannot read the protected Kaname grant record")
	}
	return state, nil
}
