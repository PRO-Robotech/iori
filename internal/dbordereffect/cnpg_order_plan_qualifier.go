// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgQualificationEvidenceLimit = 8 << 20
	cnpgQualificationCaptureDomain = "iori/database/cnpg/order-dry-run-capture/v1\x00"
)

// CNPGQualificationState combines WAL-confirmed order admission with a fresh
// independent reading of the current controller assignment, saved spec and
// installed Kubernetes profile. Current copies the immutable decision IDs from
// Accepted but derives the actor, generation and spec coordinates from the
// current source. ProfileDigest and Namespace must come from current enrollment,
// including the admission configuration's active generation.
// Frozen and Closed come from the same order fence; qualification precedes the
// first freeze. ReadState must not use the request as proof of any of these facts.
type CNPGQualificationState struct {
	Accepted      dborderowner.AcceptedOrder
	Current       dborderowner.Admission
	Namespace     NamespaceTarget
	ProfileDigest string
	Frozen        bool
	Closed        bool
	// TLSSecretUID is fresh readback of the order's external server Secret.
	TLSSecretUID string                         `json:",omitempty"`
	Migration    CNPGMigrationNativeObservation `json:",omitzero"`
}

type ReadCNPGQualificationState func(context.Context, dborderowner.EffectOrder) (CNPGQualificationState, error)

// CNPGQualificationRequest is the only native request permitted by the
// qualification port. The fresh Nonce is sent in the exact CreateOptions
// fieldManager; it is an audit selector, not authorization.
type CNPGQualificationRequest struct {
	Order         dborderowner.EffectOrder
	Target        CreateTarget
	Operation     dborderowner.EffectOperation
	Actor         WriterIdentity
	ProfileDigest string
	StateDigest   string
	DraftDigest   string
	RequestDigest string
	Nonce         string
}

// RequestURI is a literal Kubernetes collection route. The installed actor
// sends exactly one POST, with no caller-controlled URL or Audit-ID header.
// Admission for that separate actor must deny the same request without dryRun.
func (r CNPGQualificationRequest) RequestURI() string {
	if !observedNamespaceValid(r.Target.NamespaceTarget) || r.Order.Key.Scope != r.Target.Scope || !objectName(r.Target.Name) ||
		r.Target.Resource == "" || cnpgResource(r.Target.Kind) != r.Target.Resource || !allowsOperation(r.Target.Kind, r.Operation) ||
		!jwsv1.ValidJTI(r.Nonce) {
		return ""
	}
	return "/apis/" + cnpgGroup + "/" + cnpgVersion + "/namespaces/" + r.Target.Namespace + "/" + r.Target.Resource +
		"?dryRun=All&fieldManager=iori-db-qualify-v1-" + r.Nonce + "&fieldValidation=Strict"
}

// CNPGQualificationCapture is attested by a separately enrolled native
// collector. It authenticates the API TLS peer, operator actor and active
// enrolled namespace/profile around the request. It sends the exact draft body
// once, takes the Audit-ID from the successful HTTP response, and retrieves the
// unique authenticated audit event for that request. The collector refuses
// missing/duplicate headers, truncated audit and any redirect.
// RequestDigest attests the original bytes, since Kubernetes can schema-default
// requestObject before emitting its audit representation.
type CNPGQualificationCapture struct {
	Request    CNPGQualificationRequest
	StartedAt  time.Time
	FinishedAt time.Time
	Status     int
	AuditID    string
	Audit      json.RawMessage
	Response   json.RawMessage
}

type SignedCNPGQualificationCapture struct {
	Capture   CNPGQualificationCapture
	Signature []byte
}

type CaptureCNPGQualificationDryRun func(context.Context, CNPGQualificationRequest, []byte) (SignedCNPGQualificationCapture, error)

// CNPGQualifiedOrderApproval is portable signed qualification evidence. Install
// publishes this evidence first, then the corresponding owner loader artifact.
type CNPGQualifiedOrderApproval struct {
	State             CNPGQualificationState
	Captures          [cnpgResourceCount]SignedCNPGQualificationCapture
	Approval          CNPGOrderPlanApproval
	ApprovalSignature []byte
}

type CNPGOrderPlanQualifierConfig struct {
	Renderer    *CNPGOrderPlanRenderer
	Actor       WriterIdentity
	CaptureKey  ed25519.PublicKey
	ApprovalKey ed25519.PrivateKey
	ReadState   ReadCNPGQualificationState
	Capture     CaptureCNPGQualificationDryRun
}

type cnpgQualificationVerifier struct {
	renderer   *CNPGOrderPlanRenderer
	actor      WriterIdentity
	captureKey ed25519.PublicKey
	readState  ReadCNPGQualificationState
}

type CNPGOrderPlanQualifier struct {
	verifier    cnpgQualificationVerifier
	approvalKey ed25519.PrivateKey
	capture     CaptureCNPGQualificationDryRun
}

func NewCNPGOrderPlanQualifier(cfg CNPGOrderPlanQualifierConfig) (*CNPGOrderPlanQualifier, error) {
	verifier, err := newCNPGQualificationVerifier(cfg.Renderer, cfg.Actor, cfg.CaptureKey, cfg.ReadState)
	if err != nil || !validIssuanceSigningKey(cfg.ApprovalKey) ||
		!bytes.Equal(cfg.ApprovalKey.Public().(ed25519.PublicKey), cfg.Renderer.approvalKey) || cfg.Capture == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGOrderPlanQualifier{verifier, bytes.Clone(cfg.ApprovalKey), cfg.Capture}, nil
}

func newCNPGQualificationVerifier(renderer *CNPGOrderPlanRenderer, actor WriterIdentity, captureKey ed25519.PublicKey,
	readState ReadCNPGQualificationState,
) (cnpgQualificationVerifier, error) {
	if renderer == nil || !qualifiedCNPGActor(actor, renderer.profile.Namespace.Namespace) || actor.Username == renderer.profile.Writer.Username ||
		actor.UID == renderer.profile.Writer.UID || len(captureKey) != ed25519.PublicKeySize ||
		bytes.Equal(captureKey, make([]byte, ed25519.PublicKeySize)) || bytes.Equal(captureKey, renderer.approvalKey) || readState == nil {
		return cnpgQualificationVerifier{}, dborderowner.ErrInvalid
	}
	return cnpgQualificationVerifier{renderer, actor, bytes.Clone(captureKey), readState}, nil
}

func qualifiedCNPGActor(actor WriterIdentity, namespace string) bool {
	name, selected := strings.CutPrefix(actor.Username, "system:serviceaccount:"+namespace+":")
	return selected && objectName(name) && principal.MatchString(actor.Username) && jwsv1.ValidJTI(actor.UID)
}

// CNPGQualificationCaptureMessage gives the native collector the exact message
// to sign after proving the authenticated request and its unique audit event.
func CNPGQualificationCaptureMessage(capture CNPGQualificationCapture) ([]byte, error) {
	if len(capture.Audit) > maxReviewSize || len(capture.Response) > maxReviewSize {
		return nil, dborderowner.ErrInvalid
	}
	canonical, err := encodeCNPGQualification(capture, 3*maxReviewSize)
	if err != nil {
		return nil, err
	}
	return append([]byte(cnpgQualificationCaptureDomain), canonical...), nil
}

func encodeCNPGQualification(value any, limit int) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > limit {
		return nil, dborderowner.ErrInvalid
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || len(canonical) > limit {
		return nil, dborderowner.ErrInvalid
	}
	return canonical, nil
}

// Qualify collects four fresh dry-run observations under the same admitted
// version. It does not spend an effect permit or produce a resource pin.
func (q *CNPGOrderPlanQualifier) Qualify(ctx context.Context, order dborderowner.EffectOrder) (CNPGQualifiedOrderApproval, error) {
	var empty CNPGQualifiedOrderApproval
	if q == nil {
		return empty, dborderowner.ErrInvalid
	}
	draft, err := q.verifier.renderer.Draft(order)
	if err != nil {
		return empty, err
	}
	draft, state, err := q.verifier.currentDraft(ctx, draft)
	if err != nil {
		return empty, err
	}
	result := CNPGQualifiedOrderApproval{State: state}
	for index, object := range draft.Objects {
		nonce, err := uuid.NewRandom()
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		request := q.verifier.dryRunRequest(draft, state, index, nonce.String())
		started := time.Now().UTC()
		signed, err := q.capture(ctx, request, bytes.Clone(object.Object))
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		if signed.Capture.Request != request || signed.Capture.StartedAt.Before(started.Add(-cnpgAuditClockSkew)) ||
			!q.verifier.validCapture(draft.Objects[index], request, signed, time.Now().UTC()) {
			return empty, dborderowner.ErrDenied
		}
		signed.Signature = bytes.Clone(signed.Signature)
		signed.Capture.Audit = bytes.Clone(signed.Capture.Audit)
		signed.Capture.Response = bytes.Clone(signed.Capture.Response)
		result.Captures[index] = signed
	}
	approval, err := q.verifier.approvalFromCaptures(draft, result)
	if err != nil {
		return empty, err
	}
	after, err := q.verifier.currentState(ctx, draft)
	if err != nil {
		return empty, err
	}
	if after != state {
		return empty, dborderowner.ErrDenied
	}
	message, err := CNPGOrderPlanApprovalMessage(approval)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	result.Approval, result.ApprovalSignature = approval, ed25519.Sign(q.approvalKey, message)
	return result, nil
}

func (v cnpgQualificationVerifier) currentDraft(ctx context.Context, draft CNPGOrderPlanDraft) (CNPGOrderPlanDraft, CNPGQualificationState, error) {
	state, err := v.currentState(ctx, draft)
	if err != nil {
		return CNPGOrderPlanDraft{}, CNPGQualificationState{}, err
	}
	if state.TLSSecretUID != "" {
		draft, err = v.renderer.draftForEvidence(draft.Order, state.TLSSecretUID, draft.ProfileDigest, state.Migration, time.Now())
		if err != nil {
			return CNPGOrderPlanDraft{}, CNPGQualificationState{}, err
		}
	}
	return draft, state, nil
}

func (v cnpgQualificationVerifier) currentState(ctx context.Context, draft CNPGOrderPlanDraft) (CNPGQualificationState, error) {
	if ctx.Err() != nil {
		return CNPGQualificationState{}, dborderowner.ErrUnavailable
	}
	state, err := v.readState(ctx, draft.Order)
	if err != nil || ctx.Err() != nil {
		return CNPGQualificationState{}, dborderowner.ErrUnavailable
	}
	admitted := state.Accepted.Admission
	controller, validController := strings.CutPrefix(admitted.ControllerSubjectID, "service_account:")
	if state.Frozen || state.Closed || state.Namespace != v.renderer.profile.Namespace || state.ProfileDigest != v.renderer.profileDigest ||
		admitted.Key != draft.Order.Key || admitted.AttemptID != draft.Order.AttemptID || admitted.DecisionID != draft.Order.DecisionID ||
		state.Current != admitted || admitted.Class != spec.DatabaseClassPostgresSmall || admitted.AssignmentGeneration <= 0 ||
		admitted.SpecRevision <= 0 || !validController || !jwsv1.ValidID(controller) || !workloaddelivery.ValidMaterialDigest(admitted.SpecDigest) ||
		!workloaddelivery.ValidMaterialDigest(admitted.ProtectedTargetsDigest) || !workloaddelivery.ValidMaterialDigest(state.Accepted.EvidenceDigest) ||
		state.Accepted.AcceptedAt.IsZero() || state.Accepted.AcceptedAt.After(time.Now()) {
		return CNPGQualificationState{}, dborderowner.ErrDenied
	}
	trust := draft.ServerTrust
	if trust == (CNPGAccountServerTrust{}) {
		if state.TLSSecretUID != "" {
			return CNPGQualificationState{}, dborderowner.ErrDenied
		}
	} else if !trust.validTLSSecretUID(state.TLSSecretUID, state.Namespace) ||
		(trust.TLSSecret.UID != "" && trust.TLSSecret.UID != state.TLSSecretUID) {
		return CNPGQualificationState{}, dborderowner.ErrDenied
	}
	if state.Migration != (CNPGMigrationNativeObservation{}) {
		return CNPGQualificationState{}, dborderowner.ErrDenied
	}
	if v.renderer.migrationProfile(draft.ProfileDigest) {
		if v.renderer.readMigration == nil {
			return CNPGQualificationState{}, dborderowner.ErrUnavailable
		}
		migration, err := v.renderer.readMigration(ctx, v.renderer.profile, draft.Order)
		if err != nil || ctx.Err() != nil {
			return CNPGQualificationState{}, migrationBrokerError(err)
		}
		migration.Broker.NotAfter = migration.Broker.NotAfter.UTC()
		migration.Replication.NotAfter = migration.Replication.NotAfter.UTC()
		if migration == (CNPGMigrationNativeObservation{}) || migration.ServerTLSSecret.UID != state.TLSSecretUID ||
			(draft.Migration != (CNPGMigrationNativeObservation{}) && draft.Migration != migration) {
			return CNPGQualificationState{}, dborderowner.ErrDenied
		}
		state.Migration = migration
	}
	state.Accepted.AcceptedAt = state.Accepted.AcceptedAt.UTC()
	// A pending local v1 archive was captured under the historical digest.
	// Compare its evidence using that digest after confirming today's enrollment.
	state.ProfileDigest = draft.ProfileDigest
	return state, nil
}

// CNPGQualificationOrderDigest binds the accepted admission and both effect
// fences without publishing the order row or its evidence in the TLS journal.
func CNPGQualificationOrderDigest(order dborderowner.QualificationOrder) string {
	order.Accepted.AcceptedAt = order.Accepted.AcceptedAt.UTC()
	raw, err := json.Marshal(order)
	if err != nil {
		return ""
	}
	return domainDigest("iori/database/cnpg/qualification-order/v1", raw)
}

func (v cnpgQualificationVerifier) dryRunRequest(draft CNPGOrderPlanDraft, state CNPGQualificationState, index int,
	nonce string,
) CNPGQualificationRequest {
	object := draft.Objects[index]
	raw, _ := json.Marshal(state)
	return CNPGQualificationRequest{Order: draft.Order, Target: object.Target, Operation: object.Operation, Actor: v.actor,
		ProfileDigest: draft.ProfileDigest, StateDigest: domainDigest("iori/database/cnpg/qualification-state/v1", raw),
		DraftDigest: draft.DraftDigests[index], RequestDigest: domainDigest("iori/database/cnpg/qualification-request/v1", object.Object), Nonce: nonce}
}

func (v cnpgQualificationVerifier) approvalFromCaptures(draft CNPGOrderPlanDraft, result CNPGQualifiedOrderApproval) (CNPGOrderPlanApproval, error) {
	approval := CNPGOrderPlanApproval{Order: draft.Order, ProfileDigest: draft.ProfileDigest, DraftDigests: draft.DraftDigests,
		TLSSecretUID: draft.ServerTrust.TLSSecret.UID, Migration: draft.Migration}
	seenAudit, seenNonce := make(map[string]bool, cnpgResourceCount), make(map[string]bool, cnpgResourceCount)
	for index, signed := range result.Captures {
		capture := signed.Capture
		request := v.dryRunRequest(draft, result.State, index, capture.Request.Nonce)
		if seenAudit[capture.AuditID] || seenNonce[request.Nonce] || capture.StartedAt.Before(result.State.Accepted.AcceptedAt.Add(-cnpgAuditClockSkew)) ||
			!v.validCapture(draft.Objects[index], request, signed, time.Now().UTC()) {
			return CNPGOrderPlanApproval{}, dborderowner.ErrDenied
		}
		seenAudit[capture.AuditID], seenNonce[request.Nonce] = true, true
		approval.AuditIDs[index], approval.Objects[index] = capture.AuditID, bytes.Clone(capture.Response)
	}
	return approval, nil
}
