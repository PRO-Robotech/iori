// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

const (
	maxPayloadInstances    = 50
	maxPayloadDestinations = 100
	maxPayloadBindings     = 32
)

var (
	payloadBindingSlot = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	payloadSecretID    = regexp.MustCompile(`^ise-[0-9a-hjkmnp-tv-z]{17}$`)
	payloadConfigID    = regexp.MustCompile(`^icf-[0-9a-hjkmnp-tv-z]{17}$`)
)

func decodeData(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	switch item.Kind {
	case statusevidence.KindInstances:
		return decodeInstances(raw, item, out)
	case statusevidence.KindRoute:
		return decodeRoute(raw, item, out)
	case statusevidence.KindRetiredRoute:
		return decodeRetiredRoute(raw, item, out)
	case statusevidence.KindRetiredWorkload:
		return decodeRetiredWorkload(raw, item, out)
	case statusevidence.KindJob:
		return decodeJob(raw, item, out)
	default:
		return errors.New("unsupported readback payload kind")
	}
}

type instancesData struct {
	ClusterID       string         `json:"clusterId"`
	NamespaceUID    string         `json:"namespaceUid"`
	ResourceVersion string         `json:"resourceVersion"`
	SlotEpoch       *decimal       `json:"slotEpoch,omitempty"`
	Instances       []instanceData `json:"instances"`
}

type instanceData struct {
	InstanceID          string        `json:"instanceId"`
	PodUID              string        `json:"podUid"`
	PodResourceVersion  string        `json:"podResourceVersion"`
	WorkloadUID         string        `json:"workloadUid"`
	NodeUID             string        `json:"nodeUid"`
	ContainerID         string        `json:"containerId"`
	RuntimeStateVersion string        `json:"runtimeStateVersion"`
	Generation          decimal       `json:"generation"`
	Revision            decimal       `json:"revision"`
	Ready               *bool         `json:"ready"`
	ImageDigest         string        `json:"imageDigest"`
	RuntimeImageDigest  string        `json:"runtimeImageDigest"`
	Platform            platformData  `json:"platform"`
	AppliedFingerprint  string        `json:"appliedFingerprint"`
	LaunchPlanDigest    string        `json:"launchPlanDigest"`
	Bindings            []bindingData `json:"bindings"`
	ProfileID           *string       `json:"profileId,omitempty"`
}

type platformData struct {
	OS           string  `json:"os"`
	Architecture string  `json:"architecture"`
	Variant      *string `json:"variant"`
}

type bindingData struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Slot    string `json:"slot"`
}

func decodeInstances(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	data, instances, err := validateInstances(raw, item)
	if err != nil {
		return err
	}
	out.Instances = instances
	out.SlotEpoch = 0
	if data.SlotEpoch != nil {
		out.SlotEpoch = int64(*data.SlotEpoch)
	}
	return nil
}

func validateInstances(raw json.RawMessage, item statusevidence.ReadItem) (instancesData, []statusevidence.Instance, error) {
	var data instancesData
	if err := decodeObject(raw, &data); err != nil {
		return instancesData{}, nil, err
	}
	if !componentIDPattern.MatchString(item.ComponentID) || !validProviderStrings(data.ResourceVersion) ||
		!referencePattern.MatchString(data.ClusterID) || !referencePattern.MatchString(data.NamespaceUID) ||
		(data.SlotEpoch != nil && *data.SlotEpoch <= 0) ||
		data.Instances == nil || len(data.Instances) != len(item.InstanceIDs) || len(data.Instances) > maxPayloadInstances {
		return instancesData{}, nil, errors.New("invalid instances readback metadata or count")
	}
	requested := make(map[string]bool, len(item.InstanceIDs))
	for _, id := range item.InstanceIDs {
		requested[id] = true
	}
	instances := make([]statusevidence.Instance, 0, len(data.Instances))
	for _, entry := range data.Instances {
		if !requested[entry.InstanceID] {
			return instancesData{}, nil, errors.New("unexpected or duplicate instance in readback")
		}
		delete(requested, entry.InstanceID)
		backend := statusevidence.Backend{ClusterID: data.ClusterID, NamespaceUID: data.NamespaceUID, PodUID: entry.PodUID}
		instance, err := entry.evidence(backend)
		if err != nil {
			return instancesData{}, nil, err
		}
		instances = append(instances, instance)
	}
	return data, instances, nil
}

func (d instanceData) evidence(backend statusevidence.Backend) (statusevidence.Instance, error) {
	if !referencePattern.MatchString(d.WorkloadUID) || !referencePattern.MatchString(d.NodeUID) ||
		!validProviderStrings(d.PodResourceVersion, d.ContainerID, d.RuntimeStateVersion) ||
		d.Ready == nil || !d.Platform.valid() || !wireDigestPattern.MatchString(d.LaunchPlanDigest) ||
		(d.ProfileID != nil && !wireIDPattern.MatchString(*d.ProfileID)) ||
		d.Bindings == nil || (len(d.Bindings) > 0 && d.ProfileID == nil) {
		return statusevidence.Instance{}, errors.New("invalid instance runtime metadata")
	}
	instance, err := instanceIdentity(d.InstanceID, d.Generation, d.Revision,
		d.ImageDigest, d.RuntimeImageDigest, d.AppliedFingerprint, backend)
	if err != nil {
		return statusevidence.Instance{}, err
	}
	instance.Ready = *d.Ready
	instance.WorkloadUID = d.WorkloadUID
	instance.LaunchPlanDigest = d.LaunchPlanDigest
	if d.ProfileID != nil {
		instance.ProfileID = *d.ProfileID
	}
	instance.Bindings, err = bindingEvidence(d.Bindings)
	return instance, err
}

func (d platformData) valid() bool {
	return wireIDPattern.MatchString(d.OS) && wireIDPattern.MatchString(d.Architecture) &&
		d.Variant != nil && (*d.Variant == "" || wireIDPattern.MatchString(*d.Variant))
}

func instanceIdentity(id string, generation, revision decimal, image, runtimeImage, fingerprint string, backend statusevidence.Backend) (statusevidence.Instance, error) {
	if !referencePattern.MatchString(id) || id != backend.PodUID || generation <= 0 || revision <= 0 ||
		!wireDigestPattern.MatchString(image) || !wireDigestPattern.MatchString(runtimeImage) || !wireDigestPattern.MatchString(fingerprint) {
		return statusevidence.Instance{}, errors.New("invalid instance identity")
	}
	// In a confirmed instance fact the owner attests the relation between the
	// admitted image digest and the manifest of the identified container.
	return statusevidence.Instance{
		InstanceID: id, Generation: int64(generation), Revision: int64(revision),
		ImageDigest: image, RuntimeImageDigest: runtimeImage, AppliedFingerprint: fingerprint,
		RuntimeImageVerified: true, Backend: backend,
	}, nil
}

func bindingEvidence(entries []bindingData) ([]statusevidence.Binding, error) {
	if len(entries) > maxPayloadBindings {
		return nil, errors.New("too many readback bindings")
	}
	bindings := make([]statusevidence.Binding, 0, len(entries))
	slots := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !payloadBindingSlot.MatchString(entry.Slot) || slots[entry.Slot] || !entry.validReference() {
			return nil, errors.New("invalid or duplicate readback binding")
		}
		slots[entry.Slot] = true
		bindings = append(bindings, statusevidence.Binding{
			Kind: entry.Kind, ID: entry.ID, Version: entry.Version, Slot: entry.Slot,
		})
	}
	return bindings, nil
}

func (b bindingData) validReference() bool {
	switch b.Kind {
	case "config":
		return b.Slot != "DATABASE_URL" && payloadConfigID.MatchString(b.ID) && validBindingVersion(b.Version)
	case "secret":
		return payloadSecretID.MatchString(b.ID) && validBindingVersion(b.Version)
	case "database":
		return referencePattern.MatchString(b.ID) && referencePattern.MatchString(b.Version)
	default:
		return false
	}
}

func validBindingVersion(value string) bool {
	version, err := strconv.ParseInt(value, 10, 64)
	return err == nil && version > 0 && strconv.FormatInt(version, 10) == value
}

type routeReference struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

func (r routeReference) matches(item statusevidence.ReadItem) bool {
	return referencePattern.MatchString(r.ID) && referencePattern.MatchString(r.Version) &&
		r.ID == item.RouteID && r.Version == item.RouteVersion
}

type routeData struct {
	Ref               routeReference    `json:"ref"`
	ComponentID       string            `json:"componentId"`
	Endpoint          string            `json:"endpoint"`
	EdgeConfigVersion string            `json:"edgeConfigVersion"`
	InstalledFence    *fenceData        `json:"installedFence"`
	Destinations      []destinationData `json:"destinations"`
	Probe             *probeData        `json:"probe"`
}

type retiredRouteData struct {
	Ref               routeReference    `json:"ref"`
	RemovedAtRevision decimal           `json:"removedAtRevision"`
	EdgeConfigVersion string            `json:"edgeConfigVersion"`
	InstalledFence    *fenceData        `json:"installedFence"`
	Destinations      []destinationData `json:"destinations"`
}

type fenceData struct {
	Generation decimal  `json:"generation"`
	Revision   *decimal `json:"revision"`
}

func (d *fenceData) evidence() (*statusevidence.Fence, error) {
	if d == nil {
		return nil, nil
	}
	if d.Generation <= 0 || d.Revision == nil || *d.Revision < 0 {
		return nil, errors.New("invalid installed fence")
	}
	return &statusevidence.Fence{Generation: int64(d.Generation), Revision: int64(*d.Revision)}, nil
}

type backendData struct {
	ClusterID    string `json:"clusterId"`
	NamespaceUID string `json:"namespaceUid"`
	PodUID       string `json:"podUid"`
}

func (d backendData) evidence() (statusevidence.Backend, error) {
	if !referencePattern.MatchString(d.ClusterID) || !referencePattern.MatchString(d.NamespaceUID) ||
		!referencePattern.MatchString(d.PodUID) {
		return statusevidence.Backend{}, errors.New("invalid backend identity")
	}
	return statusevidence.Backend{ClusterID: d.ClusterID, NamespaceUID: d.NamespaceUID, PodUID: d.PodUID}, nil
}

type destinationInstanceData struct {
	InstanceID         string  `json:"instanceId"`
	Generation         decimal `json:"generation"`
	Revision           decimal `json:"revision"`
	ImageDigest        string  `json:"imageDigest"`
	RuntimeImageDigest string  `json:"runtimeImageDigest"`
	AppliedFingerprint string  `json:"appliedFingerprint"`
}

type destinationData struct {
	ID        string                   `json:"destinationId"`
	Accepting *bool                    `json:"accepting"`
	InFlight  *int64                   `json:"inFlight"`
	Backend   *backendData             `json:"backend"`
	Instance  *destinationInstanceData `json:"instance"`
}

type probeData struct {
	ProbeRequestID    string      `json:"probeRequestId"`
	SnapshotID        string      `json:"destinationSnapshotId"`
	EdgeConfigVersion string      `json:"edgeConfigVersion"`
	Backend           backendData `json:"backend"`
	StartedAt         timestamp   `json:"startedAt"`
	CompletedAt       timestamp   `json:"completedAt"`
	TLSVerified       *bool       `json:"tlsVerified"`
	HTTPStatus        int32       `json:"httpStatus"`
}

func decodeRoute(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	var data routeData
	if err := decodeObject(raw, &data); err != nil {
		return err
	}
	if !data.Ref.matches(item) || !componentIDPattern.MatchString(data.ComponentID) || data.ComponentID != item.ComponentID ||
		!validReadbackEndpoint(data.Endpoint) || !validProviderStrings(data.EdgeConfigVersion) || data.InstalledFence == nil {
		return errors.New("invalid route identity or metadata")
	}
	fence, err := data.InstalledFence.evidence()
	if err != nil {
		return err
	}
	destinations, err := destinationEvidence(data.Destinations)
	if err != nil {
		return err
	}
	probe, err := data.Probe.evidence(out, data.EdgeConfigVersion, destinations)
	if err != nil {
		return err
	}
	out.Route = &statusevidence.Route{
		RouteID: data.Ref.ID, RouteVersion: data.Ref.Version, ComponentID: data.ComponentID,
		Endpoint: data.Endpoint, EdgeConfigVersion: data.EdgeConfigVersion, InstalledFence: fence,
		Destinations: destinations, Probe: probe,
	}
	return nil
}

func decodeRetiredRoute(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	var data retiredRouteData
	if err := decodeObject(raw, &data); err != nil {
		return err
	}
	if !data.Ref.matches(item) || !validProviderStrings(data.EdgeConfigVersion) ||
		data.RemovedAtRevision <= 0 || int64(data.RemovedAtRevision) != item.RemovedAtRevision {
		return errors.New("invalid retired route episode or metadata")
	}
	fence, err := data.InstalledFence.evidence()
	if err != nil {
		return err
	}
	destinations, err := destinationEvidence(data.Destinations)
	if err != nil {
		return err
	}
	out.Route = &statusevidence.Route{
		RouteID: data.Ref.ID, RouteVersion: data.Ref.Version, RemovedAtRevision: int64(data.RemovedAtRevision),
		EdgeConfigVersion: data.EdgeConfigVersion, InstalledFence: fence, Destinations: destinations,
	}
	return nil
}

func destinationEvidence(entries []destinationData) ([]statusevidence.Destination, error) {
	if entries == nil || len(entries) > maxPayloadDestinations {
		return nil, errors.New("missing or oversized destination snapshot")
	}
	destinations := make([]statusevidence.Destination, 0, len(entries))
	ids := make(map[string]bool, len(entries))
	backends := make(map[statusevidence.Backend]bool, len(entries))
	for _, entry := range entries {
		destination, err := entry.evidence()
		if err != nil {
			return nil, err
		}
		if ids[destination.ID] || (entry.Backend != nil && backends[destination.Backend]) {
			return nil, errors.New("duplicate readback destination")
		}
		ids[destination.ID] = true
		if entry.Backend != nil {
			backends[destination.Backend] = true
		}
		destinations = append(destinations, destination)
	}
	return destinations, nil
}

func (d destinationData) evidence() (statusevidence.Destination, error) {
	if !wireIDPattern.MatchString(d.ID) || d.Accepting == nil || d.InFlight == nil ||
		*d.InFlight < 0 || (!*d.Accepting && *d.InFlight == 0) || (d.Instance != nil && d.Backend == nil) {
		return statusevidence.Destination{}, errors.New("invalid readback destination")
	}
	destination := statusevidence.Destination{ID: d.ID, Accepting: *d.Accepting, InFlight: *d.InFlight}
	if d.Backend != nil {
		backend, err := d.Backend.evidence()
		if err != nil {
			return statusevidence.Destination{}, err
		}
		destination.Backend = backend
	}
	if d.Instance != nil {
		i := d.Instance
		instance, err := instanceIdentity(i.InstanceID, i.Generation, i.Revision,
			i.ImageDigest, i.RuntimeImageDigest, i.AppliedFingerprint, destination.Backend)
		if err != nil {
			return statusevidence.Destination{}, err
		}
		destination.Instance = &instance
	}
	return destination, nil
}

func (p *probeData) evidence(row *statusevidence.ReadEvidence, edgeVersion string, destinations []statusevidence.Destination) (*statusevidence.Probe, error) {
	if p == nil {
		return nil, nil
	}
	if !wireIDPattern.MatchString(p.ProbeRequestID) || !wireIDPattern.MatchString(p.SnapshotID) ||
		p.SnapshotID != row.SnapshotID || p.EdgeConfigVersion != edgeVersion ||
		p.StartedAt.IsZero() || p.CompletedAt.IsZero() || p.StartedAt.After(p.CompletedAt.Time) ||
		p.CompletedAt.After(row.MeasuredAt) || p.TLSVerified == nil || p.HTTPStatus < 100 || p.HTTPStatus > 599 {
		return nil, errors.New("invalid probe or snapshot attribution")
	}
	backend, err := p.Backend.evidence()
	if err != nil {
		return nil, err
	}
	for _, destination := range destinations {
		if destination.Backend == backend {
			return &statusevidence.Probe{
				ID: p.ProbeRequestID, SnapshotID: p.SnapshotID, EdgeConfigVersion: p.EdgeConfigVersion, Backend: backend,
				StartedAt: p.StartedAt.Time, CompletedAt: p.CompletedAt.Time, TLSVerified: *p.TLSVerified, HTTPStatus: p.HTTPStatus,
			}, nil
		}
	}
	return nil, errors.New("probe backend is absent from the destination snapshot")
}

type jobData struct {
	RunKey               string        `json:"runKey"`
	RunDefinitionDigest  string        `json:"runDefinitionDigest"`
	ExecutionEvidenceRef string        `json:"executionEvidenceRef"`
	SourceGeneration     decimal       `json:"sourceGeneration"`
	SourceRevision       decimal       `json:"sourceRevision"`
	State                string        `json:"state"`
	ImageDigest          string        `json:"imageDigest"`
	ClusterID            *string       `json:"clusterId"`
	NamespaceUID         *string       `json:"namespaceUid"`
	JobName              *string       `json:"jobName"`
	JobUID               *string       `json:"jobUid"`
	RuntimeImageDigest   *string       `json:"runtimeImageDigest"`
	CompletedAt          *timestamp    `json:"completedAt"`
	Bindings             []bindingData `json:"bindings"`
}

func decodeJob(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	var data jobData
	if err := decodeObject(raw, &data); err != nil {
		return err
	}
	if !componentIDPattern.MatchString(item.ComponentID) ||
		!referencePattern.MatchString(data.RunKey) || data.RunKey != item.RunKey ||
		!wireDigestPattern.MatchString(data.RunDefinitionDigest) || data.RunDefinitionDigest != item.RunDefinitionDigest ||
		!wireIDPattern.MatchString(data.ExecutionEvidenceRef) || data.ExecutionEvidenceRef != item.ExecutionEvidenceRef ||
		data.SourceGeneration <= 0 || data.SourceRevision <= 0 || !wireDigestPattern.MatchString(data.ImageDigest) {
		return errors.New("invalid job readback selector or metadata")
	}
	job, err := data.evidence(item.ComponentID, out)
	if err != nil {
		return err
	}
	out.Job = job
	return nil
}

func (d jobData) evidence(componentID string, row *statusevidence.ReadEvidence) (*statusevidence.Job, error) {
	if !d.validReservation() || (d.JobUID != nil && !referencePattern.MatchString(*d.JobUID)) ||
		(d.RuntimeImageDigest != nil && !wireDigestPattern.MatchString(*d.RuntimeImageDigest)) {
		return nil, errors.New("invalid job location or runtime identity")
	}
	job := &statusevidence.Job{
		ComponentID: componentID, RunKey: d.RunKey, RunDefinitionDigest: d.RunDefinitionDigest,
		ExecutionEvidenceRef: d.ExecutionEvidenceRef, SourceGeneration: int64(d.SourceGeneration),
		SourceRevision: int64(d.SourceRevision), State: d.State, ImageDigest: d.ImageDigest,
	}
	if d.JobUID != nil {
		job.JobUID = *d.JobUID
	}
	if d.RuntimeImageDigest != nil {
		job.RuntimeImageDigest = *d.RuntimeImageDigest
	}
	switch d.State {
	case "succeeded", "failed":
		if d.JobUID == nil || d.RuntimeImageDigest == nil || d.CompletedAt == nil ||
			d.CompletedAt.IsZero() || d.CompletedAt.After(row.MeasuredAt) || (d.State == "succeeded" && d.Bindings == nil) {
			return nil, errors.New("incomplete terminal job evidence")
		}
		// Confirmed terminal evidence comes from the owner's durable record of
		// the exact Job UID and its applied runtime manifest.
		job.CompletedAt = d.CompletedAt.Time
		job.RuntimeImageVerified = true
	case "pending", "running", "unknown":
		if d.CompletedAt != nil || (d.State == "running" && d.JobUID == nil) {
			return nil, errors.New("inconsistent nonterminal job evidence")
		}
	default:
		return nil, errors.New("invalid job readback state")
	}
	if d.Bindings != nil {
		bindings, err := bindingEvidence(d.Bindings)
		if err != nil {
			return nil, err
		}
		job.Bindings = bindings
	}
	return job, nil
}

func (d jobData) validReservation() bool {
	if d.ClusterID == nil && d.NamespaceUID == nil && d.JobName == nil {
		return true
	}
	return d.ClusterID != nil && referencePattern.MatchString(*d.ClusterID) &&
		d.NamespaceUID != nil && referencePattern.MatchString(*d.NamespaceUID) &&
		d.JobName != nil && validProviderStrings(*d.JobName)
}

func validProviderStrings(values ...string) bool {
	for _, value := range values {
		if len(value) == 0 || len(value) > 512 || value != strings.TrimSpace(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return false
		}
	}
	return true
}

func validReadbackEndpoint(value string) bool {
	if len(value) > 512 || !strings.HasPrefix(value, "https://") || strings.Contains(value, "#") {
		return false
	}
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" {
		return false
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		return err == nil && number > 0 && number <= 65535
	}
	return true
}
