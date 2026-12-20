// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// ProtectedReadRoute selects an installed signer and pinned guard for one KV
// mount. Deployment inputs do not select a guard origin or supply Vault paths.
type ProtectedReadRoute struct {
	Signer   *workloadgrant.Signer
	Client   *vaultpath.Client
	Database bool // Installed logical route for database binding reads.
}

// DeliveryOwner authorizes one batch for an admitted Pod. Only selected values
// are returned to the launcher after the entire approved set is available.
type DeliveryOwner struct {
	broker          *Broker
	token           *TokenClient
	routes          map[string]ProtectedReadRoute
	jobTargetID     string
	jobIssuance     jobissuance.Recorder
	jobMigration    DeliverJobMigration
	nativeStreaming bool
}

// DeliveryObservation is implemented by the independently configured observer
// used in the delivery owner and in the Vault guard.
type DeliveryObservation interface {
	ObserveDelivery(context.Context, ApprovalQuery) (*DeliveryApproval, error)
	ConfirmWorkloadRead(context.Context, workloadgrant.Request, string) (bool, error)
	Installation() ObservationInstallation
}

type ObservationInstallation struct {
	InstallationID, ClusterID, FederationAudience string
	Vault                                         vaultkv.Endpoint
	JobTargetID                                   string
}

type workloadRouteObserver struct {
	endpoint vaultkv.Endpoint
	observe  ObserveDelivery
}

// NewWorkloadRouteObserver binds an effect guard to its exact KV mount while
// keeping proof observations on the installation's canonical Vault endpoint.
func NewWorkloadRouteObserver(endpoint vaultkv.Endpoint, observation DeliveryObservation) (vaultpath.WorkloadProjectionReader, error) {
	if !installedApprovalReaders(observation) || !matchesGuardEndpoint(endpoint, observation.Installation().Vault) {
		return nil, ErrApprovalUnavailable
	}
	return &workloadRouteObserver{endpoint: endpoint, observe: observation.ObserveDelivery}, nil
}

// NewNativeWorkloadRouteObserver also requires a fresh Kaname enrollment for
// the installation's exact audience before allowing the protected read.
func NewNativeWorkloadRouteObserver(endpoint vaultkv.Endpoint, observation *ApprovalObserver, audience string) (vaultpath.NativeWorkloadProjection, error) {
	if observation == nil || !workloaddelivery.ValidSubjectTokenAudience(audience) ||
		!matchesGuardEndpoint(endpoint, observation.Installation().Vault) {
		return nil, ErrApprovalUnavailable
	}
	return nativeRouteObserver(endpoint, func(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
		return observation.observeDelivery(ctx, query, audience)
	}), nil
}

func NewNativeJobWorkloadRouteObserver(endpoint vaultkv.Endpoint, observation *JobApprovalObserver) (vaultpath.NativeWorkloadProjection, error) {
	if observation == nil || observation.cfg.NativeAdmission == nil || observation.cfg.LiveTargets == nil || endpoint != observation.cfg.Vault {
		return nil, ErrApprovalUnavailable
	}
	return nativeRouteObserver(endpoint, observation.ObserveDelivery), nil
}

func nativeRouteObserver(endpoint vaultkv.Endpoint, observe ObserveDelivery) vaultpath.NativeWorkloadProjection {
	return func(ctx context.Context, req workloadgrant.Request, digest string) (time.Time, error) {
		if valid, err := checkGuardRead(req, digest, endpoint); !valid {
			return time.Time{}, err
		}
		current, err := observe(ctx, req.Approval.Query)
		if err != nil || ctx.Err() != nil {
			return time.Time{}, ErrApprovalUnavailable
		}
		if !matchesWorkloadReadApproval(req, current) {
			return time.Time{}, nil
		}
		return current.enrollmentExpiresAt, nil
	}
}

func (o *workloadRouteObserver) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, proofDigest string) (bool, error) {
	return confirmWorkloadRead(ctx, req, proofDigest, o.endpoint, o.observe)
}

func NewDeliveryOwner(broker *Broker, observer DeliveryObservation, routes []ProtectedReadRoute,
	issuance jobissuance.Recorder,
) (*DeliveryOwner, error) {
	if broker == nil || !installedApprovalReaders(observer) || len(routes) == 0 {
		return nil, ErrApprovalUnavailable
	}
	installed := observer.Installation()
	token, ok := broker.token.(*TokenClient)
	if !ok || token == nil || token.authority == nil || installed.ClusterID != broker.clusterID ||
		installed.InstallationID != broker.installationID || installed.FederationAudience != token.Issuer() {
		return nil, ErrApprovalUnavailable
	}
	if (installed.JobTargetID != "") != installedApprovalReaders(issuance) {
		return nil, ErrApprovalUnavailable
	}
	owner := &DeliveryOwner{broker: broker, token: token, routes: make(map[string]ProtectedReadRoute, len(routes)),
		jobTargetID: installed.JobTargetID, jobIssuance: issuance}
	var databaseMounts []string
	for _, route := range routes {
		endpoint := route.Signer.Endpoint()
		if route.Client == nil || endpoint != route.Client.Endpoint() || endpoint.KVMount == "" || owner.routes[endpoint.KVMount].Signer != nil ||
			endpoint.Origin != installed.Vault.Origin || endpoint.Namespace != installed.Vault.Namespace {
			return nil, ErrApprovalUnavailable
		}
		if route.Database {
			if endpoint.Namespace != "" {
				return nil, ErrApprovalUnavailable
			}
			databaseMounts = append(databaseMounts, endpoint.KVMount)
		}
		owner.routes[endpoint.KVMount] = route
	}
	if !workloaddelivery.ValidDatabaseMounts(installed.Vault, databaseMounts) {
		return nil, ErrApprovalUnavailable
	}
	return owner, nil
}

// Prepare returns received values and, for an enrolled Job, acknowledges its
// confirmed durable issuance. Each retry runs authorization and guarded Vault
// reads afresh.
func (o *DeliveryOwner) Prepare(ctx context.Context, request workloaddelivery.PrepareRequest,
) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
	return o.prepare(ctx, request, nil)
}

func (o *DeliveryOwner) prepare(ctx context.Context, request workloaddelivery.PrepareRequest, reviews *podAssertionReviews,
) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
	if o == nil || o.broker == nil {
		return nil, nil, ErrApprovalUnavailable
	}
	job := o.jobTargetID != ""
	requiredVersion := 0
	if job {
		requiredVersion = workloaddelivery.DurableJobPrepareVersion
	}
	if request.JobPrepareVersion != requiredVersion {
		recordPrepareFailure(ctx, prepareStageJobIssuance)
		return nil, nil, ErrApprovalDenied
	}
	var prepared []workloaddelivery.Value
	var acknowledgement *workloaddelivery.JobPrepareAcknowledgement
	err := o.broker.withApproval(ctx, request.Pod, request.ProfileAssertion, request.FederationAssertion, reviews,
		func(ctx context.Context, current DeliveryApproval, credential Credential) error {
			if !current.Approval.MatchesJob(o.jobTargetID) ||
				(job && current.Approval.FenceTargetID != o.jobTargetID) ||
				job != installedApprovalReaders(o.jobIssuance) {
				recordPrepareFailure(ctx, prepareStageJobIssuance)
				return ErrApprovalUnavailable
			}
			switch {
			case len(current.Bindings) > 32:
				return ErrApprovalDenied
			case len(current.Bindings) == 0:
				prepared = []workloaddelivery.Value{}
			default:
				var err error
				started := time.Now()
				prepared, err = o.readApproved(ctx, current.Approval, credential, current.Bindings)
				if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
					diagnostic.read = time.Since(started)
				}
				if err != nil {
					return err
				}
			}
			var committed jobissuance.Receipt
			if job {
				var err error
				committed, err = o.recordIssuance(ctx, request.AttemptID, current)
				if err != nil {
					recordPrepareFailure(ctx, prepareStageJobIssuance)
					return err
				}
			}
			if current.jobMigration.Selection.Valid() {
				migration, err := o.prepareMigration(ctx, request.AttemptID, current, committed)
				if err != nil {
					recordPrepareFailure(ctx, prepareStageJobIssuance)
					return err
				}
				prepared = append(prepared, migration...)
				clear(migration)
			}
			if job && len(current.Bindings) != 0 && !hasDatabaseBindings(current.Bindings) {
				// The completed reads or issuance receipts do not extend the caller's credential.
				if err := o.token.revalidate(ctx, credential.Actor); err != nil {
					recordPrepareFailure(ctx, prepareStageCredentialRecheck)
					return err
				}
			}
			if !job {
				return nil
			}
			var err error
			acknowledgement, err = workloaddelivery.NewJobPrepareAcknowledgement(
				current.Scope, current.Query, request.AttemptID, committed.Digest)
			if err != nil {
				recordPrepareFailure(ctx, prepareStageJobIssuance)
				return ErrApprovalUnavailable
			}
			return nil
		})
	if err != nil {
		clear(prepared)
		return nil, nil, err
	}
	return prepared, acknowledgement, nil
}

func (o *DeliveryOwner) recordIssuance(ctx context.Context, attemptID string, current DeliveryApproval) (jobissuance.Receipt, error) {
	attempt, err := jobissuance.NewAttempt(attemptID, o.jobTargetID, current.Approval, current.Bindings)
	if err != nil || ctx.Err() != nil {
		return jobissuance.Receipt{}, ErrApprovalUnavailable
	}
	receipt, err := o.jobIssuance.Record(ctx, attempt)
	if errors.Is(err, jobissuance.ErrConflict) {
		return jobissuance.Receipt{}, ErrApprovalDenied
	}
	if err != nil || ctx.Err() != nil || !receipt.Matches(attempt) {
		return jobissuance.Receipt{}, ErrApprovalUnavailable
	}
	return receipt, nil
}

func (o *DeliveryOwner) readApproved(ctx context.Context, approval Approval, credential Credential,
	bindings []workloaddelivery.Binding) ([]workloaddelivery.Value, error) {
	byRef := make(map[workloaddelivery.Reference][]workloaddelivery.Binding)
	files := make(map[string]struct{}, len(bindings))
	var refs []workloaddelivery.Reference
	for _, binding := range bindings {
		_, duplicate := files[binding.FileName]
		if duplicate || !workloaddelivery.ValidBinding(binding) {
			return nil, ErrApprovalDenied
		}
		files[binding.FileName] = struct{}{}
		if _, exists := byRef[binding.Reference]; !exists {
			refs = append(refs, binding.Reference)
		}
		byRef[binding.Reference] = append(byRef[binding.Reference], binding)
	}
	type readGroup struct {
		route     ProtectedReadRoute
		selection workloadReadSelection
	}
	groups := make([]readGroup, len(refs))
	for i, ref := range refs {
		selection, valid := selectionForReference(byRef[ref], ref)
		route, installed := o.routeFor(ref)
		database := len(selection.databaseBindingDigests) != 0
		if !valid || !installed || route.Database != database ||
			(database && !o.nativeStreaming && o.jobTargetID == "") {
			return nil, ErrApprovalDenied
		}
		groups[i] = readGroup{route: route, selection: selection}
	}
	reads, readCtx := errgroup.WithContext(ctx)
	reads.SetLimit(4)
	batches := make([][]workloaddelivery.Value, len(refs))
	for i, ref := range refs {
		reads.Go(func() error {
			if readCtx.Err() != nil {
				return ErrApprovalUnavailable
			}
			group, read := byRef[ref], groups[i]
			keys := read.selection.keys
			values, err := o.readVersion(readCtx, read.route, approval, credential, ref, read.selection)
			defer clear(values)
			if err != nil || len(values) != len(keys) {
				return ErrApprovalUnavailable
			}
			version, _ := strconv.ParseInt(ref.Version, 10, 64)
			batch := make([]workloaddelivery.Value, len(group))
			for j, item := range group {
				index, _ := slices.BinarySearch(keys, item.Key)
				batch[j] = workloaddelivery.Value{FileName: item.FileName, Version: version, Value: values[index]}
			}
			batches[i] = batch
			return nil
		})
	}
	if err := reads.Wait(); err != nil || ctx.Err() != nil {
		for _, batch := range batches {
			clear(batch)
		}
		return nil, ErrApprovalUnavailable
	}
	result := make([]workloaddelivery.Value, 0, len(bindings))
	for _, batch := range batches {
		result = append(result, batch...)
		clear(batch)
	}
	return result, nil
}

func (o *DeliveryOwner) routeFor(ref workloaddelivery.Reference) (ProtectedReadRoute, bool) {
	var selected ProtectedReadRoute
	for mount, route := range o.routes {
		if !strings.HasPrefix(ref.Path, mount+"/data/") {
			continue
		}
		if selected.Signer != nil {
			return ProtectedReadRoute{}, false
		}
		selected = route
	}
	return selected, selected.Signer != nil
}

func (o *DeliveryOwner) readVersion(ctx context.Context, route ProtectedReadRoute, approval Approval, credential Credential,
	ref workloaddelivery.Reference, selection workloadReadSelection) ([]string, error) {
	values, detail, err := o.dispatchVersion(ctx, route, approval, credential, ref, selection)
	if o.nativeStreaming && values == nil && errors.Is(err, vaultpath.ErrObservationUnavailable) &&
		hasPrepareRetryTime(ctx, credential.ExpiresAt) {
		// Refresh only an explicitly failed metadata check. The original
		// OAuth exchange stays in scope. Revalidate the credential and sign
		// a fresh attempt before the Guard observes the full approval again.
		values, detail, err = o.dispatchVersion(ctx, route, approval, credential, ref, selection)
	}
	if err != nil {
		recordPrepareFailureDetail(ctx, detail)
	}
	return values, err
}

func (o *DeliveryOwner) dispatchVersion(ctx context.Context, route ProtectedReadRoute, approval Approval, credential Credential,
	ref workloaddelivery.Reference, selection workloadReadSelection) ([]string, prepareFailure, error) {
	var values []string
	detail := prepareFailure{stage: prepareStageCredentialRecheck}
	err := o.token.authority.WithOriginalCredential(ctx, credential.Actor, credential.Digest,
		func(ctx context.Context) error { return ctx.Err() }, func(ctx context.Context, original []byte) error {
			detail.stage = prepareStageGuardProof
			attempt, err := uuid.NewRandom()
			if err != nil {
				return ErrApprovalUnavailable
			}
			now := time.Now()
			deadline := earlierTokenDeadline(credential.ExpiresAt, now.Add(vaultkv.MaxOperationTime))
			if inherited, ok := ctx.Deadline(); ok {
				deadline = earlierTokenDeadline(deadline, inherited)
			}
			request := workloadgrant.Request{
				AttemptID: attempt.String(), StartedAt: now.Truncate(time.Millisecond), Deadline: deadline.Truncate(time.Millisecond),
				Approval: approval, Endpoint: route.Signer.Endpoint(), Reference: ref, Keys: selection.keys,
				DatabaseBindingDigests: selection.databaseBindingDigests, Token: vaultgrant.ProtectedToken{
					Actor: credential.Actor, Issuer: o.token.Issuer(), Audience: o.token.Audience(), Digest: credential.Digest,
				},
			}
			sign := route.Signer.Sign
			if o.nativeStreaming {
				sign = route.Signer.SignObservation
			}
			proof, err := sign(now, request)
			if err != nil {
				return ErrApprovalUnavailable
			}
			detail.stage = prepareStageGuardDispatch
			started := time.Now()
			detail.dispatch.remainingMS = remainingPrepareMS(ctx)
			if o.nativeStreaming {
				values, err = route.Client.DispatchNativeWorkload(ctx, request, proof, original, route.Signer)
			} else {
				values, err = route.Client.DispatchWorkload(ctx, request, proof, original)
			}
			detail.dispatch.elapsed = time.Since(started)
			return err
		})
	return values, detail, err
}

// ConfirmWorkloadRead independently observes the live plan and the applied ACL
// for the same Vault origin, namespace, and mount named in the verified proof.
func (observer *ApprovalObserver) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, proofDigest string) (bool, error) {
	if observer == nil {
		return false, ErrApprovalUnavailable
	}
	return confirmWorkloadRead(ctx, req, proofDigest, observer.cfg.Vault, observer.ObserveDelivery)
}

func (observer *ApprovalObserver) Installation() ObservationInstallation {
	return ObservationInstallation{InstallationID: observer.cfg.Key.InstallationID, ClusterID: observer.cfg.ClusterID,
		FederationAudience: observer.cfg.FederationTokenAudience, Vault: observer.cfg.Vault}
}

func confirmWorkloadRead(ctx context.Context, req workloadgrant.Request, proofDigest string, endpoint vaultkv.Endpoint,
	observe ObserveDelivery,
) (bool, error) {
	if valid, err := checkGuardRead(req, proofDigest, endpoint); !valid {
		return false, err
	}
	current, err := observe(ctx, req.Approval.Query)
	if err != nil || ctx.Err() != nil {
		return false, ErrApprovalUnavailable
	}
	return matchesWorkloadReadApproval(req, current), nil
}

func matchesWorkloadReadApproval(req workloadgrant.Request, current *DeliveryApproval) bool {
	if current == nil || current.Approval != req.Approval || len(current.Bindings) > 32 {
		return false
	}
	selected, valid := selectionForReference(current.Bindings, req.Reference)
	return valid && slices.Equal(selected.keys, req.Keys) &&
		(selected.databaseBindingDigests == nil) == (req.DatabaseBindingDigests == nil) &&
		slices.Equal(selected.databaseBindingDigests, req.DatabaseBindingDigests)
}

type workloadReadSelection struct {
	keys, databaseBindingDigests []string
}

func selectionForReference(bindings []workloaddelivery.Binding, ref workloaddelivery.Reference) (workloadReadSelection, bool) {
	var selected workloadReadSelection
	for _, binding := range bindings {
		if binding.Reference != ref {
			continue
		}
		database := binding.Kind == "database"
		if !workloaddelivery.ValidBinding(binding) ||
			(database && ref.Version != "1") ||
			(len(selected.keys) != 0 && database != (len(selected.databaseBindingDigests) != 0)) {
			return workloadReadSelection{}, false
		}
		selected.keys = append(selected.keys, binding.Key)
		if database {
			selected.databaseBindingDigests = append(selected.databaseBindingDigests, binding.DatabaseBindingDigest)
		}
	}
	slices.Sort(selected.keys)
	selected.keys = slices.Compact(selected.keys)
	slices.Sort(selected.databaseBindingDigests)
	selected.databaseBindingDigests = slices.Compact(selected.databaseBindingDigests)
	return selected, len(selected.keys) != 0
}

func hasDatabaseBindings(bindings []workloaddelivery.Binding) bool {
	return slices.ContainsFunc(bindings, func(binding workloaddelivery.Binding) bool { return binding.Kind == "database" })
}
