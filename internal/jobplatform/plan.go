// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"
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
	Slot           json.RawMessage `json:"slot"`
	ImageDigest    string          `json:"imageDigest"`
	ManifestDigest string          `json:"manifestDigest"`
	PodTemplate    json.RawMessage `json:"podTemplate"`
}

// ReadJobPlan asks the installed renderer for the approval of one saved Job
// definition. The renderer independently resolves the committed snapshot using
// its exact scope and revision and verifies the snapshot commitment.
func (c *Client) ReadJobPlan(ctx context.Context, query controllertarget.JobPlanQuery) (*controllertarget.ApprovedJobPlan, error) {
	input, componentImage, ok := makePlanInput(query)
	if !ok {
		return nil, jobledger.ErrInvalid
	}
	if c == nil {
		return nil, jobledger.ErrUnavailable
	}
	operation := readJobPlan
	fields := []string{"slot", "imageDigest", "podTemplate"}
	if c.protectedLaunch {
		operation = readProtectedPlan
		fields = append(fields, "manifestDigest")
	}
	reply, err := c.read(ctx, operation, input, true)
	if err != nil {
		return nil, err
	}
	var approved planReply
	var wireSlot slotWire
	if !decodeObject(reply.Data, &approved, fields...) ||
		!decodeObject(approved.Slot, &wireSlot, "clusterId", "namespace", "namespaceUid", "name") {
		return nil, jobledger.ErrUnavailable
	}
	slot := jobledger.Slot(wireSlot)
	image, err := spec.ParseImage(componentImage)
	if err != nil || !validSlot(slot, query.Key) || approved.ImageDigest != image.Digest {
		return nil, jobledger.ErrUnavailable
	}
	raw, ok := canonicalObject(approved.PodTemplate, maxPlanTemplate)
	if !ok || !c.matchesPlan(raw, query, image, componentImage, approved.ManifestDigest) || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	slot.Name = jobledger.JobName(query.Key)
	return &controllertarget.ApprovedJobPlan{
		Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest,
		Plan: jobledger.Plan{Slot: slot, ImageDigest: approved.ImageDigest, PodTemplate: raw},
	}, nil
}

func (c *Client) matchesPlan(raw json.RawMessage, query controllertarget.JobPlanQuery, declared spec.Image,
	imageReference, manifestDigest string) bool {
	if c.protectedLaunch {
		launch, ok := jobadmission.ReadProtectedTemplate(raw, query.Key.Address.ApplicationID)
		return ok && launch.Image.Registry == declared.Registry && launch.Image.Repository == declared.Repository &&
			launch.Image.Digest == manifestDigest && protectedPair(launch, query.Gate.Pair)
	}
	var shape templateShape
	return json.Unmarshal(raw, &shape) == nil && shape.matchesRun(query.Key.Address.ApplicationID, declared.Digest, imageReference)
}

func protectedPair(launch jobadmission.ProtectedTemplate, pair jobledger.Pair) bool {
	return launch.Generation == strconv.FormatInt(pair.Generation, 10) && launch.Revision == strconv.FormatInt(pair.Revision, 10)
}

func makePlanInput(query controllertarget.JobPlanQuery) (planInput, string, bool) {
	current := query.Current
	version := current.GetNormalizationVersion()
	if !validRunIdentity(query.Gate, query.Key, query.DefinitionDigest) || current.GetRevision() != query.Gate.Pair.Revision ||
		(version != spec.Version3 && version != spec.Version4) || current.GetSpec() == nil || !sha256Pattern.MatchString(current.GetSpecDigest()) ||
		len(current.ProtoReflect().GetUnknown()) != 0 || len(query.ProtectedTargets) > store.MaxFenceTargets {
		return planInput{}, "", false
	}
	if version == spec.Version4 {
		normalized, err := spec.NormalizeV1(current.GetSpec(), version)
		if err != nil || normalized.Digest != current.GetSpecDigest() {
			return planInput{}, "", false
		}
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

type trustedTemplateInput struct {
	Template templateInput     `json:"template"`
	Policy   trustedPolicyWire `json:"policy"`
}

type trustedPolicyWire struct {
	Generation             int64  `json:"generation,string"`
	ID                     string `json:"id"`
	Revision               string `json:"revision"`
	Digest                 string `json:"digest"`
	ManifestDigest         string `json:"manifestDigest"`
	UsableUntil            string `json:"usableUntil"`
	ActivationBundleDigest string `json:"activationBundleDigest,omitempty"`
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
	return c.verifyRunTemplate(ctx, ticket, raw, nil)
}

// VerifyTrustedRunTemplate requires current policy and provenance for the exact
// approved template. It uses a dedicated operation on the protected plan owner.
func (c *Client) VerifyTrustedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	if !entry.HasTrustedAdmission() || entry.Admission.ActivationBundleDigest != "" {
		return jobledger.ErrDenied
	}
	return c.verifyPolicyTemplate(ctx, entry, raw)
}

// VerifyActivatedRunTemplate checks the approved template against the active
// accepted mixed bundle, including protected provenance when required.
func (c *Client) VerifyActivatedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	if entry.Admission.ActivationBundleDigest == "" || (!entry.HasBaseAdmission() && !entry.HasTrustedAdmission()) {
		return jobledger.ErrDenied
	}
	return c.verifyPolicyTemplate(ctx, entry, raw)
}

func (c *Client) verifyPolicyTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	a := entry.Admission
	if c == nil || !c.protectedLaunch || !a.Fresh(time.Now()) {
		return jobledger.ErrDenied
	}
	policy := trustedPolicyWire{Generation: a.PolicyGeneration, ID: a.PolicyID, Revision: a.PolicyRevision,
		Digest: a.PolicyDigest, ManifestDigest: a.ManifestDigest, ActivationBundleDigest: a.ActivationBundleDigest}
	if a.Trusted() {
		policy.UsableUntil = a.UsableUntil.UTC().Format(time.RFC3339Nano)
	}
	return c.verifyRunTemplate(ctx, entry.Ticket, raw, &policy)
}

func (c *Client) verifyRunTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage, policy *trustedPolicyWire) error {
	if !validTicket(ticket) {
		return jobledger.ErrDenied
	}
	if _, ok := canonicalObject(raw, maxAdmittedTemplate); !ok {
		return jobledger.ErrDenied
	}
	var shape templateShape
	if json.Unmarshal(raw, &shape) != nil {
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
	input := templateInput{Ticket: wireTicket(ticket), JobUID: uid, TemplateDigest: digest}
	if c != nil && c.protectedLaunch {
		return c.verifyProtectedTemplate(ctx, ticket, raw, input, policy)
	}
	if !shape.matchesRun(ticket.Key.Address.ApplicationID, ticket.ImageDigest, "") {
		return jobledger.ErrDenied
	}
	_, err := c.read(ctx, verifyRun, input, false)
	return err
}

func (c *Client) verifyProtectedTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage,
	input templateInput, policy *trustedPolicyWire) error {
	actual, ok := jobadmission.ReadProtectedTemplate(raw, ticket.Key.Address.ApplicationID)
	if !ok || !protectedPair(actual, ticket.Pair) {
		return jobledger.ErrDenied
	}
	operation := verifyProtected
	var payload any = input
	if policy != nil {
		if policy.ID != "" && policy.ManifestDigest != actual.Image.Digest {
			return jobledger.ErrDenied
		}
		operation, payload = verifyTrusted, trustedTemplateInput{Template: input, Policy: *policy}
		if policy.ActivationBundleDigest != "" {
			operation = verifyActivated
		}
	}
	reply, err := c.read(ctx, operation, payload, true)
	if err != nil {
		return err
	}
	var approved struct {
		PodTemplate json.RawMessage `json:"podTemplate"`
	}
	if !decodeObject(reply.Data, &approved, "podTemplate") {
		return jobledger.ErrUnavailable
	}
	sealed, ok := canonicalObject(approved.PodTemplate, maxPlanTemplate)
	if !ok || sha256Digest(sealed) != ticket.ChangeDigest {
		return jobledger.ErrUnavailable
	}
	launch, ok := jobadmission.ReadProtectedTemplate(sealed, ticket.Key.Address.ApplicationID)
	if !ok || launch != actual {
		return jobledger.ErrDenied
	}
	return ctx.Err()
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
