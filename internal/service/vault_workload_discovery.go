// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/corelib/ids"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// VaultWorkloadInstallation is supplied by the installed private runtime
// profile. The controller subject is the canonical Kaname service account ID.
type VaultWorkloadInstallation struct {
	ControllerHomeAccountID string
	ControllerSubjectID     string
	TargetID                string
	JobTargetID             string
}

type VaultWorkloadCandidate struct {
	Address              store.Address
	Generation, Revision int64
	TargetsDigest        string
	JobComponentID       string
}

// VaultWorkloadCandidatePage describes a scan of at most one assigned Project.
// NextProjectID is an exclusive scan position and can accompany an empty page.
// Candidate pages do not prove that any previously projected workload is absent.
type VaultWorkloadCandidatePage struct {
	Candidates    []VaultWorkloadCandidate
	NextProjectID string
}

type applicationControllerTargetRepository interface {
	ListApplicationControllerTargets(context.Context, store.Address, string) ([]store.AssignmentState, error)
}

var _ applicationControllerTargetRepository = (*store.Store)(nil)

func (pin VaultWorkloadInstallation) valid() bool {
	return ids.IsValid(pin.ControllerHomeAccountID, "acc") && ids.IsValid(pin.ControllerSubjectID, "sva") && jwsv1.ValidID(pin.TargetID) &&
		(pin.JobTargetID == "" || pin.JobTargetID == "native-jobs" && pin.JobTargetID != pin.TargetID)
}

func (pin VaultWorkloadInstallation) selects(state store.AssignmentState) (bool, error) {
	return pin.selectsTarget(state, "workloads")
}

func (pin VaultWorkloadInstallation) selectsTarget(state store.AssignmentState, kind string) (bool, error) {
	record := state.Latest
	if record == nil {
		return false, nil
	}
	targets, digest, ok := store.CanonicalFenceTargets(record.Targets)
	if !ok || record.Generation < 1 || !ids.IsValid(record.ControllerSubjectID, "sva") ||
		(record.ControllerHomeAccountID != "" && !ids.IsValid(record.ControllerHomeAccountID, "acc")) ||
		digest != record.TargetsDigest || !slices.Equal(targets, record.Targets) {
		return false, apierror.Dependency()
	}
	home := pin.ControllerHomeAccountID
	if state.Address.AccountID == home {
		home = ""
	}
	target := store.FenceTarget{Kind: kind, TargetID: pin.TargetID}
	return record.ControllerSubjectID == pin.ControllerSubjectID && record.ControllerHomeAccountID == home && slices.Contains(targets, target), nil
}

func validInstallationWorkloadProject(address store.Address) bool {
	return ids.IsValid(address.AccountID, "acc") && ids.IsValid(address.ProjectID, "prj")
}

// ListVaultWorkloadCandidates discovers current registered workload candidates
// for the pinned controller. Exact target admission must reread the candidate
// before using its declaration or applying an effect.
func (s *Service) ListVaultWorkloadCandidates(ctx context.Context, pin VaultWorkloadInstallation, afterProjectID string,
) (VaultWorkloadCandidatePage, error) {
	if !s.AssignmentsEnabled() || !pin.valid() || (afterProjectID != "" && !ids.IsValid(afterProjectID, "prj")) {
		return VaultWorkloadCandidatePage{}, apierror.NotFound()
	}
	if ctx == nil || ctx.Err() != nil {
		return VaultWorkloadCandidatePage{}, apierror.Dependency()
	}
	projects, err := s.vaultWorkloadProjects(ctx, pin, afterProjectID)
	if err != nil || len(projects) == 0 {
		return VaultWorkloadCandidatePage{}, err
	}
	project := projects[0]
	candidates, err := s.vaultWorkloadCandidates(ctx, pin, project, s.assignments.repo.ListControllerTargets)
	if err != nil {
		return VaultWorkloadCandidatePage{}, err
	}
	currentProjects, err := s.vaultWorkloadProjects(ctx, pin, afterProjectID)
	if err != nil {
		return VaultWorkloadCandidatePage{}, err
	}
	if !slices.Equal(projects, currentProjects) {
		return VaultWorkloadCandidatePage{}, apierror.Dependency()
	}
	page := VaultWorkloadCandidatePage{Candidates: candidates}
	if len(projects) > 1 {
		page.NextProjectID = project.ProjectID
	}
	return page, nil
}

// ListApplicationVaultWorkloadCandidates reads the complete candidate set for
// one application. Its address locates the application, and each candidate must
// prove current assignment to the installed controller, home Account and target.
func (s *Service) ListApplicationVaultWorkloadCandidates(ctx context.Context, pin VaultWorkloadInstallation, application store.Address,
) (VaultWorkloadCandidatePage, error) {
	if !s.AssignmentsEnabled() || !pin.valid() || !validInstallationWorkloadProject(application) ||
		!validApplicationAddress(application, application.ApplicationID) {
		return VaultWorkloadCandidatePage{}, apierror.NotFound()
	}
	if ctx == nil || ctx.Err() != nil {
		return VaultWorkloadCandidatePage{}, apierror.Dependency()
	}
	repository, ok := s.assignments.repo.(applicationControllerTargetRepository)
	if !ok {
		return VaultWorkloadCandidatePage{}, apierror.Dependency()
	}
	candidates, err := s.vaultWorkloadCandidates(ctx, pin, application, repository.ListApplicationControllerTargets)
	if err != nil {
		return VaultWorkloadCandidatePage{}, err
	}
	return VaultWorkloadCandidatePage{Candidates: candidates}, nil
}

func (s *Service) vaultWorkloadCandidates(ctx context.Context, pin VaultWorkloadInstallation, scope store.Address,
	read func(context.Context, store.Address, string) ([]store.AssignmentState, error),
) ([]VaultWorkloadCandidate, error) {
	first, err := readControllerCandidates(ctx, scope, pin.ControllerSubjectID, read)
	if err != nil {
		return nil, err
	}
	candidates, err := s.registeredVaultWorkloads(ctx, pin, first)
	if err != nil {
		return nil, err
	}
	latest, err := readControllerCandidates(ctx, scope, pin.ControllerSubjectID, read)
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(first, latest, sameAssignmentPlanBasis) {
		return nil, apierror.Dependency()
	}
	return candidates, nil
}

func (s *Service) vaultWorkloadProjects(ctx context.Context, pin VaultWorkloadInstallation, afterProjectID string) ([]store.Address, error) {
	const projectWindow = 2 // One Project to scan and one lookahead for the cursor.
	projects, err := s.assignments.repo.ListInstallationControllerProjects(ctx, pin.ControllerHomeAccountID, pin.ControllerSubjectID, afterProjectID, projectWindow)
	if err != nil {
		return nil, storageError(err)
	}
	if ctx.Err() != nil || len(projects) > projectWindow {
		return nil, apierror.Dependency()
	}
	for _, project := range projects {
		if !validInstallationWorkloadProject(project) || project.ProjectID <= afterProjectID || project.ApplicationID != "" || project.EnvironmentID != "" {
			return nil, apierror.Dependency()
		}
		afterProjectID = project.ProjectID
	}
	return projects, nil
}

func (s *Service) registeredVaultWorkloads(ctx context.Context, pin VaultWorkloadInstallation, states []store.AssignmentState) ([]VaultWorkloadCandidate, error) {
	checks, checkCtx := errgroup.WithContext(ctx)
	checks.SetLimit(controllerListParallelism)
	registered := make([]bool, len(states))
	jobs := make([]string, len(states))
	for i, state := range states {
		record, mode := currentControllerAssignment(state, pin.ControllerSubjectID)
		if mode != "active" || assignmentRevision(state) < 1 {
			continue
		}
		checks.Go(func() error {
			selected, err := pin.selects(state)
			if err == nil && !selected && pin.JobTargetID != "" {
				job := pin
				job.TargetID = pin.JobTargetID
				selected, err = job.selectsTarget(state, "jobs")
				if selected {
					if state.Latest.Generation != 1 || len(state.Latest.Targets) != 1 ||
						state.Latest.InitialJobComponent == "" || state.Latest.InitialJobComponent != store.InitialJobComponent(state.Current) ||
						len(state.RouteRetirements) != 0 || len(state.WorkloadRetirements) != 0 || state.MoreWorkloadRetirements {
						return nil
					}
					jobs[i] = state.Latest.InitialJobComponent
				}
			}
			if err != nil || !selected {
				return err
			}
			if !sameStatusAssignment(record, state.Active) {
				return apierror.Dependency()
			}
			current, err := s.registration.Confirmed(checkCtx, state.Address)
			registered[i] = current
			if err != nil {
				return authorityError(err)
			}
			return nil
		})
	}
	if err := checks.Wait(); err != nil {
		return nil, err
	}
	var candidates []VaultWorkloadCandidate
	for i, state := range states {
		if registered[i] {
			candidates = append(candidates, VaultWorkloadCandidate{Address: state.Address,
				Generation: state.Latest.Generation, Revision: state.Current.Revision, TargetsDigest: state.Latest.TargetsDigest,
				JobComponentID: jobs[i]})
		}
	}
	return candidates, nil
}
