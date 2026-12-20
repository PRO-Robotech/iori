// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

// ProtectedJobDeliveryPath serves the read-only broker and Vault guard identities.
const (
	ProtectedJobDeliveryPath   = "/v1/read-protected-job-delivery"
	NativeJobAdmissionPlanPath = "/v1/read-native-job-admission-plan"
)

const (
	readProtectedJobDelivery       = "readProtectedJobDelivery"
	maxProtectedJobDeliveryRequest = 4 << 10
)

type ProtectedJobDeliveryClientConfig struct {
	Owner                     ownerhttp.Config
	Scope                     jobledger.Scope
	ControllerID, ComponentID string
}

// ProtectedJobDelivery contains the private approved profile and exact sealed
// run. The observer verifies live material and supplies Run.JobUID from
// independent Kubernetes provenance.
type ProtectedJobDelivery struct {
	Run                         jobledger.ActiveRunQuery
	Profile                     *effectreadback.WorkloadPlan
	PodTemplate                 json.RawMessage
	ImageDigest, ManifestDigest string
}

type ProtectedJobDeliveryClient struct {
	client    *Client
	selection protectedJobDeliverySelection
}

func NewProtectedJobDeliveryClient(cfg ProtectedJobDeliveryClientConfig) (*ProtectedJobDeliveryClient, error) {
	return newProtectedJobDeliveryClient(cfg, ProtectedJobDeliveryPath)
}

// NewNativeJobAdmissionPlanClient reads the sealed launch metadata used by
// the controller's admission webhook. It grants no workload delivery.
func NewNativeJobAdmissionPlanClient(cfg ProtectedJobDeliveryClientConfig) (*ProtectedJobDeliveryClient, error) {
	if cfg.Scope.InstallationID != "iori-mvp" || cfg.Scope.OwnerID != "native-jobs" || cfg.Scope.TargetID != "native-jobs" {
		return nil, jobledger.ErrInvalid
	}
	return newProtectedJobDeliveryClient(cfg, NativeJobAdmissionPlanPath)
}

func newProtectedJobDeliveryClient(cfg ProtectedJobDeliveryClientConfig, path string) (*ProtectedJobDeliveryClient, error) {
	selection := makeDeliverySelection(cfg.Scope, cfg.ControllerID, cfg.ComponentID)
	if !selection.valid() || (cfg.Owner.Path != "" && cfg.Owner.Path != path) ||
		cfg.Owner.Timeout < 0 || cfg.Owner.Timeout > 3*time.Second {
		return nil, jobledger.ErrInvalid
	}
	if cfg.Owner.Timeout == 0 {
		cfg.Owner.Timeout = 3 * time.Second
	}
	cfg.Owner.Path, cfg.Owner.RequestLimit, cfg.Owner.ResponseLimit = path, maxProtectedJobDeliveryRequest, maxProtectedPlanRequest
	client, err := New(cfg.Owner, true)
	if err != nil {
		return nil, err
	}
	return &ProtectedJobDeliveryClient{client: client, selection: selection}, nil
}

func (c *ProtectedJobDeliveryClient) Close() {
	if c != nil {
		c.client.Close()
	}
}

// ReadCurrentJobDelivery asks the owner to select the installed component's
// current run. Authoritative absence or mismatch returns ErrDenied. An
// uncertain read or malformed receipt returns ErrUnavailable.
func (c *ProtectedJobDeliveryClient) ReadCurrentJobDelivery(ctx context.Context) (*ProtectedJobDelivery, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	reply, err := c.client.read(ctx, readProtectedJobDelivery, c.selection, true)
	if err != nil {
		return nil, err
	}
	var data protectedJobDeliveryData
	if !decodeExactPlanInput(reply.Data, &data) {
		return nil, jobledger.ErrUnavailable
	}
	delivery, _, err := data.delivery(c.selection)
	if ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	return delivery, err
}

type protectedJobDeliverySelection struct {
	Scope        scopeWire `json:"scope"`
	ControllerID string    `json:"controllerId"`
	ComponentID  string    `json:"componentId"`
}

func makeDeliverySelection(scope jobledger.Scope, controllerID, componentID string) protectedJobDeliverySelection {
	return protectedJobDeliverySelection{Scope: wireScope(scope), ControllerID: controllerID, ComponentID: componentID}
}

func (selection protectedJobDeliverySelection) valid() bool {
	scope, address := selection.Scope, selection.Scope.ledgerScope().Address
	return validAddress(address) && jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		jwsv1.ValidID(scope.InstallationID) && jwsv1.ValidID(scope.OwnerID) && jwsv1.ValidID(scope.TargetID) &&
		jwsv1.ValidID(selection.ControllerID) && dnsLabel.MatchString(selection.ComponentID)
}

type protectedJobDeliveryData struct {
	Gate             gateWire        `json:"gate"`
	Key              keyWire         `json:"key"`
	DefinitionDigest string          `json:"definitionDigest"`
	ChangeDigest     string          `json:"changeDigest"`
	Slot             slotWire        `json:"slot"`
	ImageDigest      string          `json:"imageDigest"`
	ManifestDigest   string          `json:"manifestDigest"`
	PodTemplate      json.RawMessage `json:"podTemplate"`
	Profile          json.RawMessage `json:"profile"`
}

func (data protectedJobDeliveryData) delivery(selection protectedJobDeliverySelection) (*ProtectedJobDelivery, spec.Image, error) {
	gate, key, slot := data.Gate.ledgerGate(), data.Key.ledgerKey(), jobledger.Slot(data.Slot)
	if selection != makeDeliverySelection(gate.Scope, gate.ControllerID, key.ComponentID) ||
		!validRunIdentity(gate, key, data.DefinitionDigest) || !validSlot(slot, key) || slot.Name == "" ||
		!sha256Pattern.MatchString(data.ImageDigest) {
		return nil, spec.Image{}, jobledger.ErrUnavailable
	}
	canonical, ok := canonicalObject(data.PodTemplate, maxPlanTemplate)
	if !ok || sha256Digest(canonical) != data.ChangeDigest {
		return nil, spec.Image{}, jobledger.ErrUnavailable
	}
	record := workloadplans.ApprovedJobPlan{
		Selection:       workloadplans.JobPlanSelection{Gate: gate, Key: key},
		Plan:            jobledger.Plan{Slot: slot, ImageDigest: data.ImageDigest, PodTemplate: canonical},
		ManifestDigest:  data.ManifestDigest,
		DeliveryProfile: data.Profile,
	}
	profile, launch, err := record.DecodeDeliveryProfile()
	if err != nil {
		return nil, spec.Image{}, jobledger.ErrUnavailable
	}
	return &ProtectedJobDelivery{
		Run:     jobledger.ActiveRunQuery{Gate: gate, Key: key, DefinitionDigest: data.DefinitionDigest, ChangeDigest: data.ChangeDigest, Slot: slot},
		Profile: profile, PodTemplate: canonical, ImageDigest: data.ImageDigest, ManifestDigest: data.ManifestDigest,
	}, launch.Image, nil
}

func (o *protectedPlanOwner) readDelivery(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	installed := makeDeliverySelection(o.config.Scope, o.config.ControllerID, o.config.ComponentID)
	var request protectedJobDeliverySelection
	if !decodeExactPlanInput(raw, &request) {
		return nil, jobledger.ErrInvalid
	}
	if request != installed {
		return nil, jobledger.ErrDenied
	}
	query, err := o.config.Definitions.ReadCurrentJobDefinition(ctx, installed.ComponentID)
	if err != nil {
		return nil, err
	}
	input, imageRef, ok := makePlanInput(query)
	if !ok || !o.installed(query.Gate, query.Key) {
		return nil, jobledger.ErrUnavailable
	}
	selection := workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key}
	record, err := o.config.Plans.FindApprovedJobPlan(ctx, selection)
	if err != nil {
		return nil, err
	}
	if record == nil || record.DeliveryProfile == nil || record.Selection != selection ||
		record.DefinitionDigest != query.DefinitionDigest || record.SnapshotDigest != input.Snapshot.SnapshotDigest {
		return nil, jobledger.ErrDenied
	}
	data := protectedJobDeliveryData{
		Gate: input.Gate, Key: input.Key, DefinitionDigest: record.DefinitionDigest, ChangeDigest: record.ChangeDigest,
		Slot: slotWire(record.Plan.Slot), ImageDigest: record.Plan.ImageDigest, ManifestDigest: record.ManifestDigest,
		PodTemplate: record.Plan.PodTemplate, Profile: record.DeliveryProfile,
	}
	delivery, launchImage, err := data.delivery(installed)
	if err != nil {
		return nil, err
	}
	declared, err := spec.ParseImage(imageRef)
	if err != nil || declared.Digest != delivery.ImageDigest || declared.Registry != launchImage.Registry ||
		declared.Repository != launchImage.Repository {
		return nil, jobledger.ErrUnavailable
	}
	if _, _, err := o.readCurrent(ctx, input); err != nil {
		return nil, err
	}
	return json.Marshal(data)
}
