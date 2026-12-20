// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package assignmentcontroller reconciles the protected assignment boundary of
// enrolled Iori environments. Owners remain authoritative for every effect.
package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	pendingMode = "pending_barrier"
	activeMode  = "active"
)

var (
	errTargetChanged    = errors.New("current Iori assignment, revision, inventory or policy changed")
	errRecoveryRequired = errors.New("protected assignment recovery requires its exact durable barrier and owner cursors")
	errExpired          = errors.New("protected assignment barrier expired before opening completed")
)

// Enrollment pins one complete inventory to a single installed environment.
// Binding identifies the Iori and owner endpoints and installed Job capabilities.
type Enrollment struct {
	Address         fenceproof.Address
	Binding         string
	Owners          []Owner
	ActiveRevision  ActiveRevisionReconciler
	RoutedBootstrap *RoutedBootstrap
	RoutedStatus    *RoutedStatusProfile
	OrdinaryStatus  []OrdinaryStatusProfile
	// InitialWorkloadSlot enables a dormant Deployment for one exact Environment.
	InitialWorkloadSlot *InitialWorkloadSlot
	// StatusReporter submits observations over the private Iori connection.
	StatusReporter StatusReporter
	// RecoverWorkloads can settle a previously submitted ordinary command by
	// reading the native outcome. It must never initiate a native mutation.
	RecoverWorkloads func(context.Context, *ioriv1.ControllerTarget, Enrollment) (bool, error)

	// installationPair binds a foreign enrollment to the snapshot confirmed in
	// this discovery pass. The journal binding separately pins the native slot.
	installationPair            pair
	installationInitialWorkload bool
	installationJobCluster      string
	installationStatus          *InstallationWorkloadStatus
	installationManagedHTTPS    *InstallationManagedHTTPS
	reconcileWorkloadLogs       func(context.Context, workloadfence.Pair, func(context.Context) error) error
	installationHTTPSResult     *installationHTTPSResult
	installationTiming          *installationAttemptTiming
	releaseInstallationOwner    func()
	observeReady                func(pair, time.Time)
	observeSuspended            func(pair, time.Time)
}

type Reader interface {
	ListTargets(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error)
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
}

// AccountReader discovers the actor's assigned Projects before listing their targets.
type AccountReader interface {
	Reader
	ListAssignedProjects(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error)
}

type Reporter interface {
	ReportAssignmentBarrier(context.Context, *ioriv1.ReportAssignmentBarrierRequest, string) (*operation.Operation, error)
}

// Event is emitted after a durable completion or a failed reconciliation.
type Event struct {
	Address    fenceproof.Address
	Generation int64
	Revision   int64
	Err        error
}

// ActiveRevisionReconciler drives the owners for a fresh revision whose
// assignment and complete owner gate vector have already been confirmed.
// Each owner independently fences its effects again when it applies them.
type ActiveRevisionReconciler func(context.Context, *ioriv1.ControllerTarget, Enrollment) error

type Controller struct {
	reader      Reader
	reporter    Reporter
	journal     *Journal
	verifier    *fenceproof.Verifier
	enrollments []Enrollment
	projects    []Enrollment
	account     *accountDiscovery
	now         func() time.Time
	nativeRun   atomic.Bool
}

// New installs exact Environment enrollments and optional Project templates.
// Templates supply the owner capabilities; assigned targets supply only addresses.
func New(reader Reader, reporter Reporter, journal *Journal, verifier *fenceproof.Verifier, enrollments []Enrollment, projects ...Enrollment) (*Controller, error) {
	return newController(reader, reporter, journal, verifier, enrollments, projects, nil)
}

// NewForAccount discovers assigned Projects for the enrolled controller's
// Account. The installed template still supplies every owner capability.
func NewForAccount(reader AccountReader, reporter Reporter, journal *Journal, verifier *fenceproof.Verifier, template Enrollment) (*Controller, error) {
	return newController(reader, reporter, journal, verifier, nil, []Enrollment{template}, reader)
}

func newController(reader Reader, reporter Reporter, journal *Journal, verifier *fenceproof.Verifier,
	enrollments, projects []Enrollment, accountReader AccountReader,
) (*Controller, error) {
	if reader == nil || reporter == nil || journal == nil || verifier == nil || len(enrollments)+len(projects) == 0 {
		return nil, errors.New("assignment controller requires enrolled owners, protected state and distinct Iori clients")
	}
	config := make([]Enrollment, 0, len(enrollments)+len(projects))
	seen := make(map[string]bool, len(enrollments))
	seenProjects := make(map[fenceproof.Address]bool, len(projects))
	for i, enrollment := range slices.Concat(enrollments, projects) {
		address := enrollment.Address
		projectValid := jwsv1.ValidID(address.ProjectID)
		if accountReader != nil {
			projectValid = address.ProjectID == ""
		}
		if !jwsv1.ValidID(address.AccountID) || !projectValid || !digestPattern.MatchString(enrollment.Binding) {
			return nil, errors.New("invalid or duplicate assignment controller environment enrollment")
		}
		template := i >= len(enrollments)
		if template {
			if address.ApplicationID != "" || address.EnvironmentID != "" || seenProjects[address] ||
				enrollment.RoutedBootstrap != nil || enrollment.RoutedStatus != nil || len(enrollment.OrdinaryStatus) != 0 {
				return nil, errors.New("invalid or duplicate assignment controller target template")
			}
			seenProjects[address] = true
		} else {
			if !jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
				seen[address.EnvironmentID] {
				return nil, errors.New("invalid or duplicate assignment controller environment enrollment")
			}
			seen[address.EnvironmentID] = true
		}
		if _, _, ok := store.CanonicalFenceTargets(targets(enrollment)); !ok {
			return nil, errors.New("invalid or duplicate assignment controller owner enrollment")
		}
		enrollment.Owners = slices.Clone(enrollment.Owners)
		slices.SortFunc(enrollment.Owners, func(a, b Owner) int { return store.CompareFenceTargets(a.Target, b.Target) })
		components := make(map[string]bool)
		for _, owner := range enrollment.Owners {
			if owner.Transport == nil || owner.Address != address ||
				!jwsv1.ValidID(owner.InstallationID) || !jwsv1.ValidID(owner.ControllerID) {
				return nil, errors.New("assignment controller owner requires a protected transport with an exact scope")
			}
			if template && owner.JobComponentID != "" {
				return nil, errors.New("assignment controller target template cannot enroll Jobs")
			}
			component := owner.OrdinaryWorkloadComponentID
			if component != "" {
				if owner.Target.Kind != "workloads" || !componentPattern.MatchString(component) || components[component] {
					return nil, errors.New("ordinary workload reconciliation requires a unique enrolled workloads owner for the component")
				}
				components[component] = true
			}
		}
		if enrollment.RoutedBootstrap != nil {
			bootstrap := *enrollment.RoutedBootstrap
			bootstrap.Slots = slices.Clone(bootstrap.Slots)
			if bootstrap.Successor != nil {
				successor := *bootstrap.Successor
				bootstrap.Successor = &successor
			}
			if _, err := bootstrap.installed(enrollment); err != nil {
				return nil, err
			}
			enrollment.RoutedBootstrap = &bootstrap
		}
		if routed := enrollment.RoutedStatus; routed != nil {
			if enrollment.RoutedBootstrap == nil || enrollment.StatusReporter == nil ||
				!jwsv1.ValidID(routed.EvidenceTargetID) || routed.Endpoint == "" || routed.Capture == nil || routed.Readback == nil {
				return nil, errors.New("routed status requires a protected bootstrap, evidence readers and a status reporter")
			}
			profile := *routed
			enrollment.RoutedStatus = &profile
		}
		if err := validateOrdinaryStatusEnrollment(enrollment); err != nil {
			return nil, err
		}
		enrollment.OrdinaryStatus = slices.Clone(enrollment.OrdinaryStatus)
		if _, err := installedJobOwners(enrollment); err != nil {
			return nil, err
		}
		if enrollment.InitialWorkloadSlot != nil {
			if template {
				return nil, errInitialSlotEnrollment
			}
			slot := *enrollment.InitialWorkloadSlot
			enrollment.InitialWorkloadSlot = &slot
			binding, err := enrollment.initialSlotBinding()
			if err != nil {
				return nil, err
			}
			enrollment.Binding = binding
		}
		if template && len(components) == 0 {
			return nil, errors.New("assignment controller target template requires an enrolled ordinary workload")
		}
		config = append(config, enrollment)
	}
	c := &Controller{reader: reader, reporter: reporter, journal: journal, verifier: verifier, now: time.Now}
	if accountReader != nil {
		c.account = &accountDiscovery{reader: accountReader, template: config[0]}
	} else {
		c.enrollments, c.projects = config[:len(enrollments)], config[len(enrollments):]
	}
	return c, nil
}

func targets(enrollment Enrollment) []store.FenceTarget {
	result := make([]store.FenceTarget, len(enrollment.Owners))
	for i, owner := range enrollment.Owners {
		result[i] = owner.Target
	}
	return result
}

// Poll lists enrolled or assigned Projects according to the installed profile.
// Listings are discovery hints. Effects require an exact GetTarget and owner checks.
func (c *Controller) Poll(ctx context.Context, emit func(Event)) {
	c.visitTargets(ctx, func(enrollment Enrollment) {
		c.reconcileTarget(ctx, enrollment, emit)
	}, emit)
}

// PollWithDiscovery observes listing errors or discovery readiness. An
// account-wide walk can take multiple polls. Reconciliation is independent.
func (c *Controller) PollWithDiscovery(ctx context.Context, emit func(Event), observe func(error)) {
	for _, target := range c.discoverTargets(ctx, emit, observe) {
		c.reconcileTarget(ctx, target.enrollment, emit)
	}
}

type enrolledTarget struct {
	candidate  targetCandidate
	enrollment Enrollment
}

func (c *Controller) discoverTargets(ctx context.Context, emit func(Event), observe func(error)) []enrolledTarget {
	var discovered []enrolledTarget
	failed := false
	discoveryErr := c.walkTargets(ctx, c.account, func(candidate targetCandidate) error {
		enrollment, ready, err := c.enrollCandidate(ctx, candidate)
		if ready {
			discovered = append(discovered, enrolledTarget{candidate, enrollment})
		}
		return err
	}, func(event Event) {
		if !failed {
			failed = true
			observe(event.Err)
		}
		emit(event)
	})
	if !failed {
		observe(discoveryErr)
	}
	return discovered
}

func (c *Controller) reconcileTarget(ctx context.Context, enrollment Enrollment, emit func(Event)) error {
	if enrollment.releaseInstallationOwner != nil {
		defer enrollment.releaseInstallationOwner()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p, completed, err := c.reconcile(ctx, enrollment)
	if completed || err != nil {
		emit(Event{Address: enrollment.Address, Generation: p.Generation, Revision: p.Revision, Err: err})
	}
	return err
}

type projectTargets struct {
	explicit      map[string]Enrollment
	template      *Enrollment
	strictListing bool
}

type targetCandidate struct {
	listedAt   time.Time
	enrollment Enrollment
	summary    *ioriv1.ControllerTargetSummary
	foreign    bool
}

func (candidate targetCandidate) address() fenceproof.Address {
	return environmentAddress(candidate.summary.GetAddress())
}

func (candidate targetCandidate) failure(err error) Event {
	return Event{Address: candidate.address(), Generation: candidate.summary.GetGeneration(),
		Revision: candidate.summary.GetRevision(), Err: err}
}

func (c *Controller) enrollCandidate(ctx context.Context, candidate targetCandidate) (Enrollment, bool, error) {
	if candidate.foreign {
		return c.discoverInstallationTarget(ctx, candidate.address(), candidate.summary)
	}
	return candidate.enrollment, true, nil
}

func (c *Controller) visitTargets(ctx context.Context, visit func(Enrollment), onError func(Event)) error {
	return c.walkTargets(ctx, c.account, func(candidate targetCandidate) error {
		enrollment, ready, err := c.enrollCandidate(ctx, candidate)
		if ready {
			visit(enrollment)
		}
		return err
	}, onError)
}

func (c *Controller) walkTargets(ctx context.Context, account *accountDiscovery,
	visit func(targetCandidate) error, onError func(Event),
) error {
	if account != nil {
		return c.visitAssignedProjects(ctx, account, visit, onError)
	}
	type project struct{ accountID, projectID string }
	groups := make(map[project]*projectTargets)
	for index := range c.projects {
		template := &c.projects[index]
		a := template.Address
		groups[project{a.AccountID, a.ProjectID}] = &projectTargets{
			explicit: make(map[string]Enrollment), template: template,
		}
	}
	for _, enrollment := range c.enrollments {
		a := enrollment.Address
		key := project{a.AccountID, a.ProjectID}
		if groups[key] == nil {
			groups[key] = &projectTargets{explicit: make(map[string]Enrollment)}
		}
		groups[key].explicit[a.EnvironmentID] = enrollment
	}
	for key, enrolled := range groups {
		c.visitProjectTargets(ctx, fenceproof.Address{AccountID: key.accountID, ProjectID: key.projectID}, *enrolled, nil, visit, onError)
	}
	return ctx.Err()
}

type projectTargetPage struct {
	response *ioriv1.ListTargetsResponse
	listedAt time.Time
	err      error
}

func (c *Controller) listProjectTargetPage(ctx context.Context, projectID string, token *string) projectTargetPage {
	page, err := c.reader.ListTargets(ctx, &ioriv1.ListTargetsRequest{ProjectId: projectID, PageToken: token})
	return projectTargetPage{response: page, listedAt: time.Now(), err: err}
}

func (c *Controller) visitProjectTargets(ctx context.Context, scope fenceproof.Address, enrolled projectTargets, first *projectTargetPage,
	visit func(targetCandidate) error, onError func(Event),
) {
	var token *string
	seen := make(map[string]*ioriv1.ControllerTargetSummary)
	seenTokens := make(map[string]bool)
	for ctx.Err() == nil {
		var result projectTargetPage
		if first != nil {
			result, first = *first, nil
		} else {
			result = c.listProjectTargetPage(ctx, scope.ProjectID, token)
		}
		page, err := result.response, result.err
		if err == nil {
			err = ctx.Err()
		}
		if err != nil || page == nil {
			if err == nil {
				err = errTargetChanged
			}
			onError(Event{Address: scope, Err: err})
			break
		}
		listedAt := result.listedAt
		var outsideAccount string
		matchedAccount := false
		for _, candidate := range page.GetTargets() {
			address := environmentAddress(candidate.GetAddress())
			if ctx.Err() != nil {
				return
			}
			previous := seen[address.EnvironmentID]
			if enrolled.strictListing && (address.ProjectID != scope.ProjectID || (previous != nil && !proto.Equal(previous, candidate))) {
				onError(Event{Address: scope, Err: errAssignedProjects})
				return
			}
			if address.ProjectID != scope.ProjectID || previous != nil {
				continue
			}
			if address.AccountID != scope.AccountID {
				if c.account == nil || c.account.installation == nil {
					outsideAccount = address.AccountID
					continue
				}
				discovered := targetCandidate{listedAt: listedAt, summary: candidate, foreign: true}
				if err := visit(discovered); err != nil {
					onError(discovered.failure(err))
					continue
				}
				seen[address.EnvironmentID] = candidate
				continue
			}
			matchedAccount = true
			enrollment, exact := enrolled.explicit[address.EnvironmentID]
			if exact {
				if address != enrollment.Address {
					continue
				}
			} else if enrolled.template != nil && jwsv1.ValidApplicationID(address.ApplicationID) &&
				jwsv1.ValidEnvironmentID(address.EnvironmentID) {
				if c.account != nil && c.account.workloadFactory != nil {
					if _, unbound := enrolled.template.Owners[0].Transport.(unboundInstallationWorkload); unbound {
						onError(Event{Address: address, Generation: candidate.GetGeneration(), Revision: candidate.GetRevision(), Err: errInstallationEnrollment})
						continue
					}
				}
				enrollment = bindProjectTemplate(*enrolled.template, address)
			} else {
				continue
			}
			seen[address.EnvironmentID] = candidate
			discovered := targetCandidate{listedAt: listedAt, enrollment: enrollment, summary: candidate}
			if err := visit(discovered); err != nil {
				onError(discovered.failure(err))
			}
		}
		// The private client checks that a page belongs to one canonical Account.
		// An Account template cannot bind owners for an assigned neighboring Account.
		if c.account != nil && !matchedAccount && jwsv1.ValidID(outsideAccount) {
			onError(Event{Address: fenceproof.Address{AccountID: outsideAccount, ProjectID: scope.ProjectID}, Err: errDiscoveryOwnerEnrollment})
			break
		}
		next := page.GetNextPageToken()
		if next == "" {
			break
		}
		if seenTokens[next] || len(seenTokens) >= store.MaxControllerTargets {
			onError(Event{Address: scope, Err: errTargetChanged})
			break
		}
		seenTokens[next] = true
		token = &next
	}
}

func bindProjectTemplate(template Enrollment, address fenceproof.Address) Enrollment {
	template.Address = address
	template.Owners = slices.Clone(template.Owners)
	for i := range template.Owners {
		template.Owners[i].Address = address
	}
	material := "iori/controller-project-enrollment/v1\x00" + template.Binding + "\x00" +
		address.AccountID + "\x00" + address.ProjectID + "\x00" + address.ApplicationID + "\x00" + address.EnvironmentID
	template.Binding = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
	return template
}

func environmentAddress(a *ioriv1.EnvironmentAddress) fenceproof.Address {
	return fenceproof.Address{AccountID: a.GetAccountId(), ProjectID: a.GetProjectId(), ApplicationID: a.GetApplicationId(), EnvironmentID: a.GetEnvironmentId()}
}

type snapshot struct {
	pair   pair
	mode   string
	policy *ioriv1.TrustedBuildState
	target *ioriv1.ControllerTarget
}

func (s snapshot) policyDigest() (string, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s.policy)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

func (c *Controller) readTarget(ctx context.Context, enrollment Enrollment) (snapshot, error) {
	result, err := c.reader.GetTarget(ctx, enrollment.Address.EnvironmentID)
	if err != nil {
		return snapshot{}, classifyControllerTargetRead(err)
	}
	return c.checkTarget(enrollment, result)
}

func (c *Controller) checkTarget(enrollment Enrollment, result *ioriv1.ControllerTarget) (snapshot, error) {
	target := result.GetTarget()
	if environmentAddress(target.GetAddress()) != enrollment.Address || target.GetGeneration() <= 0 ||
		result.GetPlanState() != "usable" || (target.GetMode() != activeMode && target.GetMode() != pendingMode) {
		return snapshot{}, errTargetChanged
	}
	if enrollment.installationInitialWorkload && !c.acceptsInstallationWorkloadTarget(enrollment, result) {
		return snapshot{}, errTargetChanged
	}
	if enrollment.installationJobCluster != "" && !c.acceptsInstallationJobTarget(enrollment, result) {
		return snapshot{}, errTargetChanged
	}
	revision := target.GetRevision()
	if revision < 0 || (target.Revision == nil && result.GetCurrent() != nil) ||
		(target.Revision != nil && (revision <= 0 || result.GetCurrent().GetRevision() != revision)) {
		return snapshot{}, errTargetChanged
	}
	rawInventory := result.GetProtectedTargets()
	if len(rawInventory) != len(enrollment.Owners) {
		return snapshot{}, errTargetChanged
	}
	inventory := make([]store.FenceTarget, len(rawInventory))
	for i, target := range rawInventory {
		inventory[i] = store.FenceTarget{Kind: target.GetKind(), TargetID: target.GetTargetId()}
	}
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok || digest != result.GetProtectedTargetsDigest() || !slices.Equal(canonical, targets(enrollment)) {
		return snapshot{}, errTargetChanged
	}
	policy := result.GetTrustedBuildState()
	if policy.GetMode() != "base" || len(policy.ProtoReflect().GetUnknown()) != 0 ||
		policy.GetAssignmentGeneration() != target.GetGeneration() ||
		policy.GetTransitionOpen() || policy.GetTransition() != nil || result.GetActiveTrustedBuildBarrier() != nil ||
		policy.GetGeneration() < 0 || policy.GetPolicyId() != "" || policy.GetPolicyRevision() != "" ||
		policy.GetPolicyDigest() != "" || len(policy.GetRequiredPlatforms()) == 0 {
		return snapshot{}, errors.New("assignment controller requires an ordinary base admission policy")
	}
	basis := pair{Generation: target.GetGeneration(), Revision: revision, Digest: digest}
	if enrollment.installationPair.Generation != 0 && enrollment.installationPair != basis {
		return snapshot{}, errTargetChanged
	}
	return snapshot{pair: basis, mode: target.GetMode(), policy: policy, target: result}, nil
}

func (c *Controller) recheck(ctx context.Context, enrollment Enrollment, expected snapshot) error {
	fresh, err := c.readTarget(ctx, enrollment)
	if err != nil {
		return err
	}
	if !expected.matchesRecheck(enrollment, fresh) {
		return errTargetChanged
	}
	return nil
}

func (expected snapshot) matchesRecheck(enrollment Enrollment, fresh snapshot) bool {
	return fresh.pair == expected.pair && fresh.mode == expected.mode && proto.Equal(fresh.policy, expected.policy) &&
		((enrollment.InitialWorkloadSlot == nil && enrollment.installationPair.Generation == 0) ||
			proto.Equal(fresh.target.GetCurrent(), expected.target.GetCurrent()))
}

func (c *Controller) reconcile(ctx context.Context, enrollment Enrollment) (pair, bool, error) {
	if enrollment.InitialWorkloadSlot != nil {
		release, err := c.journal.initialSlots.acquire(ctx, enrollment.Address.EnvironmentID)
		if err != nil {
			return pair{}, false, err
		}
		defer release()
	}
	current, err := c.readTarget(ctx, enrollment)
	if err != nil {
		return pair{}, false, err
	}
	p := current.pair
	policyDigest, err := current.policyDigest()
	if err != nil {
		return p, false, err
	}
	saved, err := c.journal.load(enrollment)
	if err != nil {
		return p, false, err
	}
	if saved == nil || saved.Pair != p {
		if !mayBeginCycle(current, saved) {
			return p, false, errRecoveryRequired
		}
		saved = &journalEntry{Version: journalVersion, Binding: enrollment.Binding, Pair: p, PolicyDigest: policyDigest, NeedsReport: current.mode == pendingMode}
		if err := c.journal.save(enrollment, saved); err != nil {
			return p, false, err
		}
	}
	if saved.PolicyDigest != policyDigest {
		return p, false, errTargetChanged
	}
	if enrollment.InitialWorkloadSlot != nil {
		ready, err := c.reconcileInitialWorkloadSlot(ctx, enrollment, current, policyDigest)
		if !ready || err != nil {
			return p, false, err
		}
	}
	active := current
	active.mode = activeMode
	if saved.Done {
		if current.mode != activeMode {
			return p, false, errRecoveryRequired
		}
		if !enrollment.hasActiveEffects() || p.Revision == 0 {
			return p, false, nil
		}
		if err := c.journal.syncDirectory(); err != nil {
			return p, false, err
		}
		fresh, err := c.readOpenTarget(ctx, enrollment, active, true)
		if err != nil {
			return p, false, err
		}
		return p, false, c.applyActiveRevision(ctx, enrollment, fresh)
	}
	if saved.Next == len(enrollment.Owners) {
		completed, err := c.confirmOpen(ctx, enrollment, active, saved)
		return p, completed, err
	}
	if len(saved.ReportBody) != 0 && !c.now().Before(saved.ExpiresAt) {
		if saved.ReportStarted || saved.Next != 0 || saved.Attempted {
			return p, false, errExpired
		}
		// No report or owner opening has crossed a transport boundary. Replace
		// an expired bundle only against a fresh snapshot of the same mode.
		if (current.mode == pendingMode) != saved.NeedsReport {
			return p, false, errRecoveryRequired
		}
		if err := c.recheck(ctx, enrollment, current); err != nil {
			return p, false, err
		}
		saved = &journalEntry{Version: journalVersion, Binding: enrollment.Binding, Pair: p, PolicyDigest: policyDigest, NeedsReport: saved.NeedsReport}
		if err := c.journal.save(enrollment, saved); err != nil {
			return p, false, err
		}
	}
	if len(saved.ReportBody) == 0 {
		if (current.mode == pendingMode) != saved.NeedsReport {
			return p, false, errRecoveryRequired
		}
		if err := c.collect(ctx, enrollment, current, saved); err != nil {
			return p, false, err
		}
	}
	bundle, err := c.verifyBundle(enrollment, saved)
	if err != nil {
		return p, false, err
	}
	openCtx, cancel := context.WithDeadline(ctx, bundle.expiresAt)
	defer cancel()
	if saved.NeedsReport && !saved.Activated {
		if err := c.recheck(openCtx, enrollment, current); err != nil {
			return p, false, err
		}
		if current.mode == pendingMode && enrollment.StatusReporter != nil {
			if err := c.journal.prepareStatusGeneration(openCtx, enrollment, current); err != nil {
				return p, false, err
			}
		}
		if !saved.ReportStarted {
			saved.ReportStarted = true
			if err := c.journal.save(enrollment, saved); err != nil {
				return p, false, err
			}
		}
		if err := openCtx.Err(); err != nil {
			return p, false, err
		}
		op, err := c.reporter.ReportAssignmentBarrier(openCtx, bundle.request, saved.ReportKey)
		if err != nil {
			return p, false, err
		}
		receipt := new(ioriv1.BarrierReceipt)
		if op.GetResponse() == nil || op.GetResponse().UnmarshalTo(receipt) != nil || environmentAddress(receipt.GetAddress()) != enrollment.Address ||
			receipt.GetAssignmentGeneration() != p.Generation || receipt.GetResult() != "activated" {
			return p, false, errors.New("assignment receipt differs from the enrolled environment")
		}
		if err := c.recheck(openCtx, enrollment, active); err != nil {
			return p, false, err
		}
		saved.Activated = true
		if err := c.journal.save(enrollment, saved); err != nil {
			return p, false, err
		}
	}
	if err := c.recheck(openCtx, enrollment, active); err != nil {
		return p, false, err
	}
	for i := saved.Next; i < len(enrollment.Owners); i++ {
		if err := c.recheck(openCtx, enrollment, active); err != nil {
			return p, false, err
		}
		retry := saved.Attempted
		if !retry {
			saved.Attempted = true
			if err := c.journal.save(enrollment, saved); err != nil {
				return p, false, err
			}
		}
		if err := openCtx.Err(); err != nil {
			return p, false, err
		}
		if err := enrollment.Owners[i].open(openCtx, p, saved.Sequences[i], bundle.observedAt,
			targets(enrollment), bundle.proofs, retry); err != nil {
			return p, false, err
		}
		saved.Next, saved.Attempted = i+1, false
		if err := c.journal.save(enrollment, saved); err != nil {
			return p, false, err
		}
	}
	completed, err := c.confirmOpen(ctx, enrollment, active, saved)
	return p, completed, err
}

func mayBeginCycle(current snapshot, saved *journalEntry) bool {
	if saved == nil {
		return current.mode == pendingMode
	}
	if !current.pair.advances(saved.Pair) {
		return false
	}
	if current.mode == activeMode {
		// An active generation needs this journal's completed predecessor.
		return saved.Done && current.pair.Generation == saved.Pair.Generation
	}
	if current.pair.Generation > saved.Pair.Generation {
		// Iori authorized a successor generation. Owners close and drain using
		// that new pair, regardless of the older generation's partial open.
		return true
	}
	// An updated revision can replace a pending cycle before its report or
	// any owner opening was attempted. Keep unresolved submitted reports.
	return saved.NeedsReport && !saved.ReportStarted && !saved.Done && saved.Next == 0 && !saved.Attempted
}

func (c *Controller) confirmOpen(ctx context.Context, enrollment Enrollment, active snapshot, saved *journalEntry) (bool, error) {
	fresh, err := c.readOpenTarget(ctx, enrollment, active, false)
	if err != nil {
		return false, err
	}
	saved.Done = true
	if err := c.journal.save(enrollment, saved); err != nil {
		return false, err
	}
	return true, c.applyActiveRevision(ctx, enrollment, fresh)
}

func (c *Controller) readOpenTarget(ctx context.Context, enrollment Enrollment, active snapshot, resume bool) (snapshot, error) {
	if err := c.recheck(ctx, enrollment, active); err != nil {
		return snapshot{}, err
	}
	if err := readOpenOwners(ctx, enrollment, active.pair); err != nil {
		if !resume || (enrollment.RecoverWorkloads == nil && enrollment.RoutedBootstrap == nil) {
			return snapshot{}, err
		}
		fresh, readErr := c.readSameActiveRevision(ctx, enrollment, active)
		if readErr != nil {
			return snapshot{}, readErr
		}
		enrollment.Owners = slices.Clone(enrollment.Owners)
		found, routedErr := c.journal.recoverRoutedBootstrap(ctx, fresh.target, enrollment)
		if !found && enrollment.RecoverWorkloads != nil {
			var recoveryErr error
			found, recoveryErr = enrollment.RecoverWorkloads(ctx, proto.CloneOf(fresh.target), enrollment)
			if recoveryErr != nil {
				return snapshot{}, errors.Join(routedErr, recoveryErr)
			}
		}
		if !found {
			if routedErr != nil {
				return snapshot{}, routedErr
			}
			return snapshot{}, err
		}
		if err := readOpenOwners(ctx, enrollment, fresh.pair); err != nil {
			return snapshot{}, errors.Join(routedErr, err)
		}
	}
	return c.readSameActiveRevision(ctx, enrollment, active)
}

func readOpenOwners(ctx context.Context, enrollment Enrollment, p pair) error {
	// Readbacks do not spend a proof. A restart can read an already opened
	// vector after the barrier expired, without replaying a gate transition.
	for _, owner := range enrollment.Owners {
		if err := owner.readOpen(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) readSameActiveRevision(ctx context.Context, enrollment Enrollment, active snapshot) (snapshot, error) {
	if err := ctx.Err(); err != nil {
		return snapshot{}, err
	}
	fresh, err := c.readTarget(ctx, enrollment)
	if err != nil {
		return snapshot{}, err
	}
	if fresh.mode != activeMode || fresh.pair != active.pair || !proto.Equal(fresh.policy, active.policy) ||
		!proto.Equal(fresh.target.GetCurrent(), active.target.GetCurrent()) {
		return snapshot{}, errTargetChanged
	}
	if err := ctx.Err(); err != nil {
		return snapshot{}, err
	}
	return fresh, nil
}

func (e Enrollment) hasActiveEffects() bool {
	return e.ActiveRevision != nil || e.RoutedBootstrap != nil || len(e.OrdinaryStatus) > 0 ||
		(e.installationInitialWorkload && e.StatusReporter != nil) || slices.ContainsFunc(e.Owners, func(owner Owner) bool {
		return owner.JobComponentID != ""
	})
}

func (c *Controller) applyActiveRevision(ctx context.Context, enrollment Enrollment, fresh snapshot) error {
	if !enrollment.hasActiveEffects() || fresh.pair.Revision == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fresh.target.GetCurrent().GetSpec() == nil {
		return errTargetChanged
	}
	if cluster := enrollment.installationJobCluster; cluster != "" && !nativeDiscoveryIdentity(fresh, cluster) {
		return errInstallationJobEnrollment
	}
	if timing := enrollment.installationTiming; timing != nil {
		timing.effectsStartedAt = time.Now()
	}
	outcomes, jobErr := reconcileJobs(ctx, fresh.target, enrollment)
	if err := ctx.Err(); err != nil {
		return errors.Join(jobErr, err)
	}
	var workloadErr error
	if enrollment.ActiveRevision != nil {
		enrollment.Owners = slices.Clone(enrollment.Owners)
		workloadErr = enrollment.ActiveRevision(ctx, proto.CloneOf(fresh.target), enrollment)
	}
	if enrollment.ActiveRevision == nil || workloadErr != nil {
		enrollment.installationManagedHTTPS = nil
	}
	routedErr := c.journal.reconcileRoutedBootstrap(ctx, fresh.target, enrollment, c.now)
	if timing := enrollment.installationTiming; timing != nil {
		timing.effects = time.Since(timing.effectsStartedAt)
	}
	reportErr := c.reportObservations(ctx, enrollment, fresh, outcomes)
	c.reconcileInstallationWorkloadLogs(ctx, enrollment, fresh)
	return errors.Join(jobErr, workloadErr, routedErr, reportErr)
}

func (c *Controller) collect(ctx context.Context, enrollment Enrollment, current snapshot, entry *journalEntry) error {
	closed := make([]checkpoint, len(enrollment.Owners))
	var latest time.Time
	for i, owner := range enrollment.Owners {
		if err := c.recheck(ctx, enrollment, current); err != nil {
			return err
		}
		fence, err := owner.close(ctx, current.pair)
		if err != nil {
			return err
		}
		closed[i] = fence
		if fence.readyAt.After(latest) {
			latest = fence.readyAt
		}
	}
	observed := latest.Truncate(time.Millisecond)
	if observed.Before(latest) {
		observed = observed.Add(time.Millisecond)
	}
	if delay := observed.Sub(c.now()); delay > 0 {
		if delay > 5*time.Second {
			return errors.New("protected owner checkpoint is too far ahead of the controller clock")
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	p := current.pair
	report := &ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: enrollment.Address.EnvironmentID,
		Barrier: &ioriv1.BarrierRequest{AssignmentGeneration: p.Generation, DesiredRevision: proto.Int64(p.Revision),
			ProtectedTargetsDigest: p.Digest, ObservedAt: timestamppb.New(observed)}}
	entry.Sequences = make([]int64, len(closed))
	entry.ClosedAt = latest
	for i, owner := range enrollment.Owners {
		evidence, err := owner.attest(ctx, p, observed, closed[i])
		if err != nil {
			return err
		}
		entry.Sequences[i] = closed[i].sequence
		report.Barrier.Proofs = append(report.Barrier.Proofs, &ioriv1.FenceProof{
			Target:    &ioriv1.FenceTarget{Kind: evidence.Target.Kind, TargetId: evidence.Target.TargetID},
			Mechanism: evidence.Mechanism, EvidenceRef: evidence.EvidenceRef, Attestation: evidence.Attestation})
	}
	var err error
	entry.ReportBody, err = proto.MarshalOptions{Deterministic: true}.Marshal(report)
	if err != nil {
		return err
	}
	if entry.NeedsReport {
		var nonce [24]byte
		rand.Read(nonce[:])
		entry.ReportKey = "iori-controller-" + hex.EncodeToString(nonce[:])
	}
	if _, err := c.verifyBundle(enrollment, entry); err != nil {
		return err
	}
	if err := c.recheck(ctx, enrollment, current); err != nil {
		return err
	}
	return c.journal.save(enrollment, entry)
}

type barrierBundle struct {
	request    *ioriv1.ReportAssignmentBarrierRequest
	proofs     []proof
	observedAt time.Time
	expiresAt  time.Time
}

func (c *Controller) verifyBundle(enrollment Enrollment, saved *journalEntry) (barrierBundle, error) {
	request := new(ioriv1.ReportAssignmentBarrierRequest)
	if proto.Unmarshal(saved.ReportBody, request) != nil || request.GetEnvironmentId() != enrollment.Address.EnvironmentID {
		return barrierBundle{}, errRecoveryRequired
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil || !bytes.Equal(encoded, saved.ReportBody) {
		return barrierBundle{}, errRecoveryRequired
	}
	barrier := request.GetBarrier()
	p := saved.Pair
	owners := targets(enrollment)
	if barrier == nil || barrier.DesiredRevision == nil || barrier.GetAssignmentGeneration() != p.Generation ||
		barrier.GetDesiredRevision() != p.Revision || barrier.GetProtectedTargetsDigest() != p.Digest ||
		barrier.GetObservedAt() == nil || barrier.GetObservedAt().CheckValid() != nil || len(barrier.GetProofs()) != len(owners) {
		return barrierBundle{}, errRecoveryRequired
	}
	observed := barrier.GetObservedAt().AsTime()
	bundle := barrierBundle{request: request, observedAt: observed, proofs: make([]proof, len(owners))}
	domain := make([]fenceproof.Proof, len(owners))
	for i, wire := range barrier.GetProofs() {
		target := store.FenceTarget{Kind: wire.GetTarget().GetKind(), TargetID: wire.GetTarget().GetTargetId()}
		if target != owners[i] || wire.GetMechanism() != "fenced_at_owner" || !evidencePattern.MatchString(wire.GetEvidenceRef()) ||
			(target.Kind == "workloads") != (saved.Sequences[i] > 0) {
			return barrierBundle{}, errRecoveryRequired
		}
		bundle.proofs[i] = proof{Target: target, Mechanism: wire.GetMechanism(), EvidenceRef: wire.GetEvidenceRef(), Attestation: wire.GetAttestation()}
		domain[i] = bundle.proofs[i].domain()
	}
	now := c.now()
	expected := fenceproof.Barrier{Address: enrollment.Address, Generation: p.Generation, Revision: p.Revision,
		TargetsDigest: p.Digest, RequestedAt: saved.ClosedAt, ObservedAt: observed, Targets: owners}
	// A persisted expiry can identify an irrecoverable attempt, but never
	// supplies the authority to open. Signature verification supplies that.
	if !saved.ExpiresAt.IsZero() && !now.Before(saved.ExpiresAt) {
		return barrierBundle{}, errExpired
	}
	verified, err := c.verifier.VerifyBarrier(now, expected, domain)
	if err != nil {
		return barrierBundle{}, fmt.Errorf("cannot verify the complete protected owner barrier: %w", err)
	}
	for _, v := range verified {
		if bundle.expiresAt.IsZero() || v.ExpiresAt.Before(bundle.expiresAt) {
			bundle.expiresAt = v.ExpiresAt
		}
	}
	if !saved.ExpiresAt.IsZero() && !saved.ExpiresAt.Equal(bundle.expiresAt) {
		return barrierBundle{}, errRecoveryRequired
	}
	saved.ExpiresAt = bundle.expiresAt
	return bundle, nil
}
