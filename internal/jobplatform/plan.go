// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	maxPlanTemplate     = 512 << 10
	maxAdmittedTemplate = 3 << 20
)

var (
	_ controllertarget.JobPlanReader   = (*Client)(nil)
	_ jobadmission.RunTemplateVerifier = (*Client)(nil)
)

type snapshotWire struct {
	Revision             int64  `json:"revision,string"`
	NormalizationVersion int64  `json:"normalizationVersion,string"`
	SpecDigest           string `json:"specDigest"`
	SnapshotDigest       string `json:"snapshotDigest"`
}

type planInput struct {
	Gate             gateWire            `json:"gate"`
	Key              keyWire             `json:"key"`
	DefinitionDigest string              `json:"definitionDigest"`
	ProtectedTargets []store.FenceTarget `json:"protectedTargets"`
	Snapshot         snapshotWire        `json:"snapshot"`
}

type planReply struct {
	Slot        json.RawMessage `json:"slot"`
	ImageDigest string          `json:"imageDigest"`
	PodTemplate json.RawMessage `json:"podTemplate"`
}

// ReadJobPlan asks the installed renderer for the approval of one saved Job
// definition. The renderer independently resolves the committed snapshot using
// its exact scope and revision and verifies the snapshot commitment.
func (c *Client) ReadJobPlan(ctx context.Context, query controllertarget.JobPlanQuery) (*controllertarget.ApprovedJobPlan, error) {
	input, componentImage, ok := makePlanInput(query)
	if !ok {
		return nil, jobledger.ErrInvalid
	}
	reply, err := c.read(ctx, readJobPlan, input, true)
	if err != nil {
		return nil, err
	}
	var approved planReply
	var wireSlot slotWire
	if !decodeObject(reply.Data, &approved, "slot", "imageDigest", "podTemplate") ||
		!decodeObject(approved.Slot, &wireSlot, "clusterId", "namespace", "namespaceUid", "name") {
		return nil, jobledger.ErrUnavailable
	}
	slot := jobledger.Slot(wireSlot)
	image, err := spec.ParseImage(componentImage)
	if err != nil || !validSlot(slot, query.Key) || approved.ImageDigest != image.Digest {
		return nil, jobledger.ErrUnavailable
	}
	raw, ok := canonicalObject(approved.PodTemplate, maxPlanTemplate)
	var shape templateShape
	if !ok || json.Unmarshal(raw, &shape) != nil ||
		!shape.matchesRun(query.Key.Address.ApplicationID, image.Digest, componentImage) || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	slot.Name = jobledger.JobName(query.Key)
	return &controllertarget.ApprovedJobPlan{
		Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest,
		Plan: jobledger.Plan{Slot: slot, ImageDigest: approved.ImageDigest, PodTemplate: raw},
	}, nil
}

func makePlanInput(query controllertarget.JobPlanQuery) (planInput, string, bool) {
	current := query.Current
	if !validRunIdentity(query.Gate, query.Key, query.DefinitionDigest) || current.GetRevision() != query.Gate.Pair.Revision ||
		current.GetNormalizationVersion() != spec.Version3 || current.GetSpec() == nil || !sha256Pattern.MatchString(current.GetSpecDigest()) ||
		len(current.ProtoReflect().GetUnknown()) != 0 || len(query.ProtectedTargets) > store.MaxFenceTargets {
		return planInput{}, "", false
	}
	targets, digest, ok := store.CanonicalFenceTargets(query.ProtectedTargets)
	target := store.FenceTarget{Kind: "jobs", TargetID: query.Gate.Scope.TargetID}
	if !ok || digest != query.Gate.Pair.TargetsDigest || !slices.Equal(targets, query.ProtectedTargets) ||
		!slices.Contains(targets, target) {
		return planInput{}, "", false
	}
	componentImage := ""
	components, fingerprints := current.GetSpec().GetComponents(), current.GetComponentFingerprints()
	if len(components) != len(fingerprints) {
		return planInput{}, "", false
	}
	for i, component := range components {
		id := component.GetComponentId()
		if id == query.Key.ComponentID {
			if componentImage != "" || component.GetKind() != "job" || component.GetRunKey() != query.Key.RunKey ||
				fingerprints[i].GetComponentId() != id || fingerprints[i].GetFingerprint() != query.DefinitionDigest {
				return planInput{}, "", false
			}
			componentImage = component.GetImage()
		}
	}
	if _, err := spec.ParseImage(componentImage); err != nil {
		return planInput{}, "", false
	}
	snapshotJSON, err := protojson.Marshal(current)
	if err != nil {
		return planInput{}, "", false
	}
	canonical, err := jcs.Transform(snapshotJSON)
	if err != nil {
		return planInput{}, "", false
	}
	return planInput{Gate: wireGate(query.Gate), Key: wireKey(query.Key), DefinitionDigest: query.DefinitionDigest,
		ProtectedTargets: targets, Snapshot: snapshotWire{Revision: current.GetRevision(),
			NormalizationVersion: current.GetNormalizationVersion(), SpecDigest: current.GetSpecDigest(),
			SnapshotDigest: sha256Digest(canonical)}}, componentImage, true
}

type templateInput struct {
	Ticket         ticketWire `json:"ticket"`
	JobUID         string     `json:"jobUid"`
	TemplateDigest string     `json:"templateDigest"`
}

type templateShape struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		RestartPolicy                string `json:"restartPolicy"`
		ServiceAccountName           string `json:"serviceAccountName"`
		ServiceAccountAlias          string `json:"serviceAccount"`
		AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
		Containers                   []struct {
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
}

func (s templateShape) matchesRun(appID, imageDigest, imageRef string) bool {
	if s.Spec.RestartPolicy != "Never" || s.Spec.ServiceAccountName != appID ||
		(s.Spec.ServiceAccountAlias != "" && s.Spec.ServiceAccountAlias != appID) ||
		s.Spec.AutomountServiceAccountToken == nil || *s.Spec.AutomountServiceAccountToken {
		return false
	}
	for _, container := range s.Spec.Containers {
		image, err := spec.ParseImage(container.Image)
		if err == nil && image.Digest == imageDigest && (imageRef == "" || container.Image == imageRef) {
			return true
		}
	}
	return false
}

// VerifyRunTemplate checks a commitment of the complete post-admission
// PodTemplate. The authority computes the expected PodTemplate after installed
// defaults and approved mutations, including labels generated for this UID.
func (c *Client) VerifyRunTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage) error {
	if !validTicket(ticket) {
		return jobledger.ErrDenied
	}
	if _, ok := canonicalObject(raw, maxAdmittedTemplate); !ok {
		return jobledger.ErrDenied
	}
	var shape templateShape
	if json.Unmarshal(raw, &shape) != nil || !shape.matchesRun(ticket.Key.Address.ApplicationID, ticket.ImageDigest, "") {
		return jobledger.ErrDenied
	}
	uid := shape.Metadata.Labels["batch.kubernetes.io/controller-uid"]
	if !jwsv1.ValidID(uid) {
		return jobledger.ErrDenied
	}
	digest, ok := exactTemplateDigest(raw)
	if !ok {
		return jobledger.ErrDenied
	}
	_, err := c.read(ctx, verifyRun, templateInput{Ticket: wireTicket(ticket), JobUID: uid, TemplateDigest: digest}, false)
	return err
}

func canonicalObject(raw []byte, limit int) ([]byte, bool) {
	if len(raw) > limit || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	canonical, err := jcs.Transform(raw)
	return canonical, err == nil && len(canonical) > 0 && len(canonical) <= limit && canonical[0] == '{'
}

// exactTemplateDigest keeps JSON number spellings so integer fields beyond
// binary64 precision cannot alias a different PodTemplate. The caller has
// already checked the entire object for duplicate keys.
func exactTemplateDigest(raw []byte) (string, bool) {
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.UseNumber()
	var object map[string]any
	if reader.Decode(&object) != nil {
		return "", false
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		return "", false
	}
	return sha256Digest(encoded), true
}
