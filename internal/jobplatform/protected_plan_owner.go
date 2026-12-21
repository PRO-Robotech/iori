// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const (
	ProtectedPlanPath        = "/v1/protected-job-plan"
	ProtectedPlanPublishPath = "/v1/publish-protected-job-plan"
	publishProtectedPlan     = "publishProtectedJobPlan"
	maxProtectedPlanRequest  = 1 << 20
)

var ownerNonce = regexp.MustCompile("^[A-Z2-7]{26}$")

type JobDefinitionReader interface {
	ReadJobDefinition(context.Context, jobledger.Gate, jobledger.Key, string) (controllertarget.JobPlanQuery, error)
	ReadCurrentJobDefinition(context.Context, string) (controllertarget.JobPlanQuery, error)
}

type TrustedJobAdmissionVerifier interface {
	VerifyTrustedJobAdmission(context.Context, jobledger.PolicyAdmission, jobledger.Key, string, spec.Image) error
}

type JobActivationVerifier interface {
	VerifyJobActivation(context.Context, jobledger.PolicyAdmission) error
}

type ProtectedJobPlanStore interface {
	PutApprovedJobPlan(context.Context, workloadplans.ApprovedJobPlan) (workloadplans.ApprovedJobPlan, error)
	FindApprovedJobPlan(context.Context, workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error)
}

type ProtectedPlanOwnerConfig struct {
	Scope                     jobledger.Scope
	ControllerID, ComponentID string
	ReaderURI, PublisherURI   string
	DeliveryReaderURIs        []string
	KubernetesVersion         string
	VerifyKubernetesVersion   func(context.Context) error
	Timeout                   time.Duration
	Definitions               JobDefinitionReader
	TrustedAdmission          TrustedJobAdmissionVerifier
	Material                  effectreadback.WorkloadProfileVerifier
	Renderer                  *deploymentrender.JobRenderer
	Plans                     ProtectedJobPlanStore
}

type protectedPlanOwner struct{ config ProtectedPlanOwnerConfig }

type planOperation func(context.Context, json.RawMessage) (json.RawMessage, error)

type planPublication struct {
	Plan    planInput       `json:"plan"`
	Profile json.RawMessage `json:"profile"`
}

// PublishProtectedPlan submits checked material metadata to the provisioning
// listener. The owner re-reads and seals the declaration independently.
func (c *Client) PublishProtectedPlan(ctx context.Context, query controllertarget.JobPlanQuery, profile json.RawMessage) error {
	plan, _, ok := makePlanInput(query)
	if !ok || c == nil || !c.protectedLaunch {
		return jobledger.ErrInvalid
	}
	if _, ok := canonicalObject(profile, workloadplans.MaxJobDeliveryProfileBytes); !ok {
		return jobledger.ErrInvalid
	}
	_, err := c.read(ctx, publishProtectedPlan, planPublication{Plan: plan, Profile: profile}, true)
	return err
}

// NewProtectedPlanOwner exposes separate endpoints for approved-plan reads
// and publication. Both listeners require verified TLS 1.3 client identities.
func NewProtectedPlanOwner(cfg ProtectedPlanOwnerConfig) (reader, publisher http.Handler, err error) {
	if !validAddress(cfg.Scope.Address) || !dnsLabel.MatchString(cfg.ComponentID) ||
		!ownerhttp.ValidPeerURI(cfg.ReaderURI) || !ownerhttp.ValidPeerURI(cfg.PublisherURI) || cfg.ReaderURI == cfg.PublisherURI ||
		cfg.KubernetesVersion != ProtectedJobTemplateKubernetesVersion || cfg.Timeout <= 0 || cfg.Timeout > 3*time.Second ||
		cfg.Definitions == nil || cfg.Material == nil || cfg.Renderer == nil || cfg.Plans == nil {
		return nil, nil, jobledger.ErrInvalid
	}
	o := &protectedPlanOwner{config: cfg}
	reader = o.handler(ProtectedPlanPath, []string{cfg.ReaderURI}, maxProtectedPlanRequest, map[string]planOperation{
		readProtectedPlan: o.read, verifyProtected: o.verify, verifyTrusted: o.verifyTrusted, verifyActivated: o.verifyActivated,
	})
	publisher = o.handler(ProtectedPlanPublishPath, []string{cfg.PublisherURI}, maxProtectedPlanRequest,
		map[string]planOperation{publishProtectedPlan: o.publish})
	if len(cfg.DeliveryReaderURIs) == 0 {
		return reader, publisher, nil
	}
	peers := slices.Clone(cfg.DeliveryReaderURIs)
	for i, peer := range peers {
		if !ownerhttp.ValidPeerURI(peer) || peer == cfg.ReaderURI || peer == cfg.PublisherURI || slices.Contains(peers[:i], peer) {
			return nil, nil, jobledger.ErrInvalid
		}
	}
	if !makeDeliverySelection(cfg.Scope, cfg.ControllerID, cfg.ComponentID).valid() {
		return nil, nil, jobledger.ErrInvalid
	}
	plans := reader
	delivery := o.handler(ProtectedJobDeliveryPath, peers, maxProtectedJobDeliveryRequest,
		map[string]planOperation{readProtectedJobDelivery: o.readDelivery})
	reader = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == ProtectedJobDeliveryPath {
			delivery.ServeHTTP(w, r)
			return
		}
		plans.ServeHTTP(w, r)
	})
	return reader, publisher, nil
}

func (o *protectedPlanOwner) handler(path string, peers []string, limit int64, operations map[string]planOperation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != path || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!slices.ContainsFunc(peers, func(peer string) bool { return ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peer) }) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/json" || err != nil || r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "invalid request", http.StatusBadRequest)
			}
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), o.config.Timeout)
		defer cancel()
		var packet struct {
			Version   int             `json:"version"`
			Operation string          `json:"operation"`
			Nonce     string          `json:"nonce"`
			Input     json.RawMessage `json:"input"`
		}
		if !decodeObject(body, &packet, "version", "operation", "nonce", "input") ||
			packet.Version != wireVersion || !ownerNonce.MatchString(packet.Nonce) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		operation := operations[packet.Operation]
		if operation == nil {
			http.Error(w, "invalid operation", http.StatusBadRequest)
			return
		}
		// The retained plan read checks the version after authenticating the saved plan.
		var data json.RawMessage
		if o.config.VerifyKubernetesVersion != nil && packet.Operation != readRetainedJobPlan {
			err = o.config.VerifyKubernetesVersion(ctx)
		}
		if err == nil {
			data, err = operation(ctx, packet.Input)
		}
		reply := receipt{Version: wireVersion, Operation: packet.Operation, RequestDigest: sha256Digest(body),
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Outcome: "approved", Data: data}
		switch {
		case ctx.Err() != nil:
			reply.Outcome, reply.Data = "unavailable", nil
		case (packet.Operation == writeNativeJobMigrationApproval || packet.Operation == readNativeJobMigrationApproval) &&
			errors.Is(err, workloadplans.ErrJobMigrationApprovalExpired):
			reply.Outcome, reply.Data = "expired", nil
		case errors.Is(err, jobledger.ErrDenied), errors.Is(err, jobledger.ErrInvalid), errors.Is(err, jobledger.ErrStale):
			reply.Outcome, reply.Data = "denied", nil
		case errors.Is(err, jobledger.ErrConflict):
			reply.Outcome, reply.Data = "conflict", nil
		case packet.Operation == readNativeJobMigrationApproval && errors.Is(err, workloadplans.ErrJobMigrationApprovalNotFound):
			reply.Outcome, reply.Data = "notFound", nil
		case err != nil:
			reply.Outcome, reply.Data = "unavailable", nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
}

func (o *protectedPlanOwner) read(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var input planInput
	if !decodeExactPlanInput(raw, &input) {
		return nil, jobledger.ErrInvalid
	}
	selection, _, err := o.readCurrent(ctx, input)
	if err != nil {
		return nil, err
	}
	record, err := o.config.Plans.FindApprovedJobPlan(ctx, selection)
	if err != nil {
		return nil, err
	}
	if record == nil || record.Selection != selection || record.DefinitionDigest != input.DefinitionDigest ||
		record.SnapshotDigest != input.Snapshot.SnapshotDigest {
		return nil, jobledger.ErrDenied
	}
	if _, _, err := o.readCurrent(ctx, input); err != nil {
		return nil, err
	}
	return replyPlan(record)
}

func (o *protectedPlanOwner) publish(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var input struct {
		Plan    json.RawMessage `json:"plan"`
		Profile json.RawMessage `json:"profile"`
	}
	if !decodeObject(raw, &input, "plan", "profile") || len(input.Profile) > workloadplans.MaxJobDeliveryProfileBytes {
		return nil, jobledger.ErrInvalid
	}
	var plan planInput
	if !decodeExactPlanInput(input.Plan, &plan) {
		return nil, jobledger.ErrInvalid
	}
	selection, query, err := o.readCurrent(ctx, plan)
	if err != nil {
		return nil, err
	}
	gate := selection.Gate
	scope := statusevidence.Scope{Address: gate.Scope.Address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	profile, err := effectreadback.DecodeProtectedJobProfile(input.Profile, scope,
		store.FenceTarget{Kind: "jobs", TargetID: gate.Scope.TargetID}, selection.Key.ComponentID)
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	matches, err := o.config.Material(ctx, profile)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	if !matches {
		return nil, jobledger.ErrDenied
	}
	launch, err := o.config.Renderer.Prepare(ctx, query, &deploymentrender.ProtectedJobPlan{
		Workload: profile, RunKey: selection.Key.RunKey, DefinitionDigest: plan.DefinitionDigest,
	})
	if err != nil {
		return nil, err
	}
	if _, _, err := o.readCurrent(ctx, plan); err != nil {
		return nil, err
	}
	record, err := o.config.Plans.PutApprovedJobPlan(ctx, workloadplans.ApprovedJobPlan{
		Selection: selection, Plan: launch.Plan, DefinitionDigest: plan.DefinitionDigest,
		SnapshotDigest: plan.Snapshot.SnapshotDigest, ChangeDigest: launch.ChangeDigest, ManifestDigest: launch.ManifestDigest,
		DeliveryProfile: input.Profile,
	})
	if err != nil {
		return nil, err
	}
	if _, _, err := o.readCurrent(ctx, plan); err != nil {
		return nil, err
	}
	return replyPlan(&record)
}

func (o *protectedPlanOwner) verify(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var input templateInput
	if !decodeExactPlanInput(raw, &input) {
		return nil, jobledger.ErrInvalid
	}
	return o.verifyTemplate(ctx, input, nil)
}

func (o *protectedPlanOwner) verifyTrusted(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	return o.verifyPolicyTemplate(ctx, raw, false)
}

func (o *protectedPlanOwner) verifyActivated(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	return o.verifyPolicyTemplate(ctx, raw, true)
}

func (o *protectedPlanOwner) verifyPolicyTemplate(ctx context.Context, raw json.RawMessage, activated bool) (json.RawMessage, error) {
	var request struct {
		Template json.RawMessage `json:"template"`
		Policy   json.RawMessage `json:"policy"`
	}
	var input templateInput
	var policy trustedPolicyWire
	fields := []string{"generation", "id", "revision", "digest", "manifestDigest", "usableUntil"}
	if activated {
		fields = append(fields, "activationBundleDigest")
	}
	if !decodeObject(raw, &request, "template", "policy") || !decodeExactPlanInput(request.Template, &input) ||
		!decodeObject(request.Policy, &policy, fields...) || (activated && !sha256Pattern.MatchString(policy.ActivationBundleDigest)) ||
		(!activated && policy.ID == "") {
		return nil, jobledger.ErrInvalid
	}
	return o.verifyTemplate(ctx, input, &policy)
}

func (o *protectedPlanOwner) verifyTemplate(ctx context.Context, input templateInput, policy *trustedPolicyWire) (json.RawMessage, error) {
	if !sha256Pattern.MatchString(input.TemplateDigest) {
		return nil, jobledger.ErrInvalid
	}
	ticket := jobledger.Ticket{
		Key: input.Ticket.Key.ledgerKey(), Scope: input.Ticket.Scope.ledgerScope(), Pair: jobledger.Pair(input.Ticket.Pair),
		ControllerID: input.Ticket.ControllerID, DefinitionDigest: input.Ticket.DefinitionDigest,
		ChangeDigest: input.Ticket.ChangeDigest, ImageDigest: input.Ticket.ImageDigest, Slot: jobledger.Slot(input.Ticket.Slot),
		RunMarker: input.Ticket.RunMarker, FenceMarker: input.Ticket.FenceMarker,
	}
	gate := jobledger.Gate{Scope: ticket.Scope, Pair: ticket.Pair, ControllerID: ticket.ControllerID, Open: true}
	if !validTicket(ticket) || !o.installed(gate, ticket.Key) {
		return nil, jobledger.ErrDenied
	}
	query, err := o.config.Definitions.ReadJobDefinition(ctx, gate, ticket.Key, ticket.DefinitionDigest)
	if err != nil {
		return nil, err
	}
	current, _, ok := makePlanInput(query)
	if !ok {
		return nil, jobledger.ErrUnavailable
	}
	selection := workloadplans.JobPlanSelection{Gate: gate, Key: ticket.Key}
	record, err := o.config.Plans.FindApprovedJobPlan(ctx, selection)
	if err != nil {
		return nil, err
	}
	if record == nil || record.Selection != selection || record.DefinitionDigest != ticket.DefinitionDigest ||
		record.SnapshotDigest != current.Snapshot.SnapshotDigest || record.ChangeDigest != ticket.ChangeDigest ||
		record.Plan.ImageDigest != ticket.ImageDigest || record.Plan.Slot != ticket.Slot {
		return nil, jobledger.ErrDenied
	}
	digest, err := ExpectedProtectedJobTemplateDigest(record.Plan.PodTemplate, ticket, input.JobUID)
	if err != nil || digest != input.TemplateDigest {
		return nil, jobledger.ErrDenied
	}
	if _, _, err := o.readCurrent(ctx, current); err != nil {
		return nil, err
	}
	if err := o.confirmTemplatePolicy(ctx, ticket, gate, record, policy); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		PodTemplate json.RawMessage `json:"podTemplate"`
	}{record.Plan.PodTemplate})
}

func (o *protectedPlanOwner) confirmTemplatePolicy(ctx context.Context, ticket jobledger.Ticket, gate jobledger.Gate,
	record *workloadplans.ApprovedJobPlan, policy *trustedPolicyWire) error {
	activation, hasActivation := o.config.Definitions.(JobActivationVerifier)
	admission := jobledger.PolicyAdmission{Gate: gate}
	if policy == nil {
		if hasActivation {
			return activation.VerifyJobActivation(ctx, admission)
		}
		return nil
	}
	admission.PolicyGeneration, admission.PolicyID, admission.PolicyRevision = policy.Generation, policy.ID, policy.Revision
	admission.PolicyDigest, admission.ManifestDigest, admission.ActivationBundleDigest = policy.Digest, policy.ManifestDigest, policy.ActivationBundleDigest
	if policy.UsableUntil != "" {
		usableUntil, err := time.Parse(time.RFC3339Nano, policy.UsableUntil)
		if err != nil || usableUntil.UTC().Format(time.RFC3339Nano) != policy.UsableUntil {
			return jobledger.ErrInvalid
		}
		admission.UsableUntil = usableUntil
	}
	entry := jobledger.Entry{Ticket: ticket, Admission: admission}
	launch, ok := jobadmission.ReadProtectedTemplate(record.Plan.PodTemplate, ticket.Key.Address.ApplicationID)
	if !ok || !protectedPair(launch, gate.Pair) {
		return jobledger.ErrDenied
	}
	if !admission.Trusted() {
		if !hasActivation || !entry.HasBaseAdmission() || admission.ActivationBundleDigest == "" {
			return jobledger.ErrDenied
		}
		return activation.VerifyJobActivation(ctx, admission)
	}
	if o.config.TrustedAdmission == nil {
		return jobledger.ErrUnavailable
	}
	if !entry.HasTrustedAdmission() || !admission.Fresh(time.Now()) || launch.Image.Digest != admission.ManifestDigest ||
		record.ManifestDigest != admission.ManifestDigest {
		return jobledger.ErrDenied
	}
	return o.config.TrustedAdmission.VerifyTrustedJobAdmission(ctx, admission, ticket.Key, ticket.DefinitionDigest, launch.Image)
}

func (o *protectedPlanOwner) readCurrent(ctx context.Context, input planInput) (workloadplans.JobPlanSelection, controllertarget.JobPlanQuery, error) {
	gate := input.Gate.ledgerGate()
	key := input.Key.ledgerKey()
	if !validRunIdentity(gate, key, input.DefinitionDigest) || !o.installed(gate, key) {
		return workloadplans.JobPlanSelection{}, controllertarget.JobPlanQuery{}, jobledger.ErrDenied
	}
	query, err := o.config.Definitions.ReadJobDefinition(ctx, gate, key, input.DefinitionDigest)
	if err != nil {
		return workloadplans.JobPlanSelection{}, controllertarget.JobPlanQuery{}, err
	}
	current, _, ok := makePlanInput(query)
	if !ok || current.Gate != input.Gate || current.Key != input.Key || current.DefinitionDigest != input.DefinitionDigest ||
		current.Snapshot != input.Snapshot || !slices.Equal(current.ProtectedTargets, input.ProtectedTargets) {
		return workloadplans.JobPlanSelection{}, controllertarget.JobPlanQuery{}, jobledger.ErrStale
	}
	return workloadplans.JobPlanSelection{Gate: gate, Key: key}, query, nil
}

func (o *protectedPlanOwner) installed(gate jobledger.Gate, key jobledger.Key) bool {
	return gate.Scope == o.config.Scope && gate.ControllerID == o.config.ControllerID && key.ComponentID == o.config.ComponentID
}

func (s scopeWire) ledgerScope() jobledger.Scope {
	return jobledger.Scope{InstallationID: s.InstallationID, OwnerID: s.OwnerID, TargetID: s.TargetID, Address: store.Address(s.Address)}
}

func (g gateWire) ledgerGate() jobledger.Gate {
	return jobledger.Gate{Scope: g.Scope.ledgerScope(), Pair: jobledger.Pair(g.Pair), ControllerID: g.ControllerID, Open: g.Open}
}

func (k keyWire) ledgerKey() jobledger.Key {
	return jobledger.Key{InstallationID: k.InstallationID, Address: store.Address(k.Address), ComponentID: k.ComponentID, RunKey: k.RunKey}
}

// Compare closed native fields after decoding. Canonicalization permits field
// order differences while rejecting duplicates, aliases and unrecognized keys.
func decodeExactPlanInput(raw []byte, target any) bool {
	original, ok := canonicalObject(raw, maxProtectedPlanRequest)
	if !ok || json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return false
	}
	roundTrip, ok := canonicalObject(encoded, maxProtectedPlanRequest)
	return ok && bytes.Equal(original, roundTrip)
}

func replyPlan(record *workloadplans.ApprovedJobPlan) (json.RawMessage, error) {
	slot, err := json.Marshal(slotWire(record.Plan.Slot))
	if err != nil {
		return nil, err
	}
	return json.Marshal(planReply{Slot: slot, ImageDigest: record.Plan.ImageDigest,
		ManifestDigest: record.ManifestDigest, PodTemplate: record.Plan.PodTemplate})
}
