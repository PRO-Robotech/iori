// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// CNPGKindAuditObservation binds exactly one matching ResponseComplete event
// to a Kind process, policy, original prefix and reader challenge. The event
// stays byte-for-byte intact. A Kind signature is never a lifecycle cut.
type CNPGKindAuditObservation struct {
	Cut                 CNPGNativeAuditCut
	ConfigurationSHA256 [sha256.Size]byte
	Event               []byte
}

func (o CNPGKindAuditObservation) matches() bool {
	q := o.Cut.Query
	if len(o.Event) == 0 || len(o.Event) > o.Cut.PrefixBytes || o.ConfigurationSHA256 == ([sha256.Size]byte{}) {
		return false
	}
	resource := q.Create.Target.Resource
	if q.Create == (CNPGCreateAuditQuery{}) {
		resource = q.Qualification.Target.Resource
	}
	event := completeCNPGNativeAuditEvent(o.Event, resource)
	if event == nil || event["stage"] != "ResponseComplete" || event["level"] != "RequestResponse" ||
		event["verb"] != "create" || event["impersonatedUser"] != nil || event["apiVersion"] != cnpgNativeAuditEventVersion ||
		event["kind"] != "Event" {
		return false
	}
	started, finished := auditTime(event["requestReceivedTimestamp"]), auditTime(event["stageTimestamp"])
	if started.IsZero() || started.Before(o.Cut.CoveredFrom) || finished.Before(started) || finished.After(o.Cut.CoveredThrough) {
		return false
	}
	if q.Create == (CNPGCreateAuditQuery{}) {
		qual := q.Qualification
		return event["auditID"] == qual.AuditID && event["requestURI"] == qual.RequestURI &&
			!started.Before(qual.StartedAt.Add(-cnpgAuditClockSkew)) && !finished.After(qual.FinishedAt.Add(cnpgAuditClockSkew))
	}
	create := q.Create
	uri, _ := event["requestURI"].(string)
	status, _ := event["responseStatus"].(map[string]any)
	ann, _ := event["annotations"].(map[string]any)
	prefix := create.WebhookName + "/"
	value, _ := ann[prefix+AuditAnnotationKey].(string)
	ref, _ := event["objectRef"].(map[string]any)
	return value != "" && ann[prefix+AuditAnnotationKeyForRequest(create.AdmissionUID)] == value &&
		status["code"] == json.Number("201") && ref["name"] == create.Target.Name && cnpgCreateAuditURI(uri, create.Target, create.CNPGAttemptID)
}

func (o CNPGKindAuditObservation) ProofBody() ([]byte, error) {
	body, err := CNPGNativeAuditCutProofBody(o.Cut)
	if err != nil || !o.matches() {
		return nil, dborderowner.ErrInvalid
	}
	cutHash := sha256.Sum256(body)
	eventHash := sha256.Sum256(o.Event)
	proof := append([]byte("iori/database/cnpg/kind-positive-audit/v1\x00"), o.ConfigurationSHA256[:]...)
	proof = append(proof, cutHash[:]...)
	return append(proof, eventHash[:]...), nil
}

type ReadCNPGKindAuditObservation func(context.Context, CNPGNativeAuditCutQuery) (CNPGKindAuditObservation, []byte, error)

// NewCNPGKindCreateAudit verifies the separately signed projection and binds
// it to both the live writer guard and its own challenge. All object, actor,
// annotation, permit and effect checks of the CREATE observer still apply.
func NewCNPGKindCreateAudit(epoch CNPGNativeAuditCoverageEpoch, key ed25519.PublicKey, read ReadCNPGKindAuditObservation) (ReadCNPGCreateAudit, error) {
	if !epoch.APIServer.valid() || !observedNamespaceValid(epoch.Namespace) || epoch.ConfigurationSHA256 == ([sha256.Size]byte{}) ||
		len(key) != ed25519.PublicKeySize || key.Equal(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))) || read == nil {
		return nil, dborderowner.ErrInvalid
	}
	key = append(ed25519.PublicKey(nil), key...)
	return func(ctx context.Context, q CNPGCreateAuditQuery) (CNPGCreateAuditBatch, error) {
		var none CNPGCreateAuditBatch
		if q.Target.NamespaceTarget != epoch.Namespace || !validCNPGNativeCreateAuditQuery(q) {
			return none, dborderowner.ErrDenied
		}
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		ctx, cancel := context.WithTimeout(ctx, cnpgWriterGuardMaxExchange)
		defer cancel()
		id, err := uuid.NewRandom()
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		query := CNPGNativeAuditCutQuery{APIServer: epoch.APIServer, Create: q, Challenge: id.String()}
		started := time.Now().UTC()
		observation, signature, err := read(ctx, query)
		if err != nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		cut := observation.Cut
		message, err := observation.ProofBody()
		if err != nil || cut.Query != query || observation.ConfigurationSHA256 != epoch.ConfigurationSHA256 ||
			cut.CoveredThrough.Before(started.Add(-cnpgAuditClockSkew)) ||
			!freshMaterialRead(cut.ObservedAt, started.Add(-cnpgAuditClockSkew), time.Now().UTC().Add(cnpgAuditClockSkew)) ||
			!ed25519.Verify(key, message, signature) {
			return none, dborderowner.ErrDenied
		}
		return CNPGCreateAuditBatch{Namespace: epoch.Namespace, Events: [][]byte{observation.Event}}, nil
	}, nil
}
