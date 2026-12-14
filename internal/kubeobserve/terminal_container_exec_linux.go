// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	TerminalContainerExecPath = "/v1/container-exec-terminal:read"
	terminalContainerExecKind = "terminal-container-exec"
	readOnlyExecMountFlag     = 0x40 // Linux vfsmount MNT_READONLY
)

// ContainerExecEvent preserves the complete BPF record for one successful
// exec of the enrolled init group. Large kernel integers use JSON strings to
// preserve their precision through canonical JSON.
type ContainerExecEvent struct {
	Ordinal            uint64 `json:"ordinal"`
	ExecBootNS         int64  `json:"execBootNs,string"`
	ProcessStartBootNS int64  `json:"processStartBootNs,string"`
	HostPID            uint32 `json:"hostPid"`
	FormerHostTID      uint32 `json:"formerHostTid"`
	Inode              uint64 `json:"inode,string"`
	Device             uint32 `json:"device"`
	MountFlags         uint32 `json:"mountFlags"`
	MountID            uint64 `json:"mountId,string"`
}

// ContainerPrepareObservation binds bounded Prepare metadata to the inode
// observed on the protected app's read-only mount during its OCI hook.
type ContainerPrepareObservation struct {
	Marker         workloaddelivery.PrepareMarker `json:"marker"`
	Inode          uint64                         `json:"inode,string"`
	Device         uint64                         `json:"device,string"`
	MountID        uint64                         `json:"mountId,string"`
	ObservedBootNS int64                          `json:"observedBootNs,string"`
}

// TerminalContainerExec binds the authorized CREATE to both pinned execs and
// a later pidfd observation of init-group exit after its kernel watch drained.
// ExitObservedBootNS records when the observer saw the pidfd report exit.
// Job outcome, descendant and pod drain, restarts and input delivery are
// established separately by their respective authorities.
type TerminalContainerExec struct {
	JobUID             UID                         `json:"jobUid"`
	Birth              ManifestBirth               `json:"birth"`
	Exec               ContainerExec               `json:"exec"`
	Prepare            ContainerPrepareObservation `json:"prepare"`
	LauncherEvent      ContainerExecEvent          `json:"launcherEvent"`
	ApplicationEvent   ContainerExecEvent          `json:"applicationEvent"`
	ExitObservedBootNS int64                       `json:"exitObservedBootNs,string"`
}

// ExecStartAuthorization carries the spent hook authorization and, for a
// verified Job, the disposition of the same synchronous CRI Start.
type ExecStartAuthorization struct {
	Birth            ManifestBirth
	JobUID           UID
	TerminalOutcome  <-chan bool
	PrepareQuery     workloaddelivery.PrepareQuery
	PrepareWriterUID uint32
}

// TerminalContainerExecHistory reads terminal evidence in the current epoch.
type TerminalContainerExecHistory interface {
	ReadTerminalContainerExec(context.Context, ManifestBirthKey) (TerminalContainerExec, error)
}

type TerminalContainerExecClient struct {
	scope ManifestBirthScope
	owner *ownerhttp.Client
}

type terminalContainerExecRequest struct {
	Version   int              `json:"version"`
	Kind      string           `json:"kind"`
	RequestID string           `json:"requestId"`
	Key       ManifestBirthKey `json:"key"`
}

type terminalContainerExecResponse struct {
	Version   int                   `json:"version"`
	Kind      string                `json:"kind"`
	RequestID string                `json:"requestId"`
	Proof     TerminalContainerExec `json:"proof"`
	ReadAt    time.Time             `json:"readAt"`
}

func NewTerminalContainerExecClient(scope ManifestBirthScope, config ownerhttp.Config) (*TerminalContainerExecClient, error) {
	if !scope.valid() || config.Timeout <= 0 || config.Timeout > maxTimeout {
		return nil, ErrRuntimeConfig
	}
	config.Path = TerminalContainerExecPath
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxBirthMessage, maxBirthMessage
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, ErrRuntimeConfig
	}
	return &TerminalContainerExecClient{scope: scope, owner: owner}, nil
}

func (c *TerminalContainerExecClient) ReadTerminalContainerExec(ctx context.Context, key ManifestBirthKey) (TerminalContainerExec, error) {
	if c == nil || c.owner == nil || key.Scope != c.scope || !validTerminalContainerExecKey(key) {
		return TerminalContainerExec{}, ErrRuntimeConfig
	}
	request := terminalContainerExecRequest{Version: 1, Kind: terminalContainerExecKind, RequestID: uuid.NewString(), Key: key}
	payload, err := encodeBirthJournalRecord(request)
	if err != nil {
		return TerminalContainerExec{}, err
	}
	start := time.Now()
	reply, err := c.owner.Post(ctx, payload)
	var response terminalContainerExecResponse
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(reply, &response) ||
		response.Version != request.Version || response.Kind != request.Kind || response.RequestID != request.RequestID ||
		response.Proof.Birth.Key != key || !response.Proof.valid() ||
		response.ReadAt.Before(start.Add(-birthClockSkew)) || response.ReadAt.After(time.Now().Add(birthClockSkew)) ||
		response.ReadAt.Before(response.Proof.Birth.RecordedAt) {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	return response.Proof, nil
}

func validTerminalContainerExecKey(key ManifestBirthKey) bool {
	return key.valid() && key.ContainerName == "app"
}

func (p TerminalContainerExec) valid() bool {
	return jwsv1.ValidJTI(string(p.JobUID)) && p.JobUID != p.Birth.Key.PodUID && p.Birth.valid() && validTerminalContainerExecKey(p.Birth.Key) && p.Exec.Key == p.Birth.Key &&
		p.Exec.valid() && p.validPrepare() && p.LauncherEvent.matches(p.Exec, 1, p.Exec.LauncherExecBootNS) &&
		p.ApplicationEvent.matches(p.Exec, 2, p.Exec.ApplicationExecBootNS) &&
		p.LauncherEvent.MountID != p.ApplicationEvent.MountID && p.ExitObservedBootNS >= p.ApplicationEvent.ExecBootNS
}

func (p TerminalContainerExec) validPrepare() bool {
	prepare := p.Prepare
	if prepare.Marker.ReceiptDigest == "" || prepare.Marker.Pod.PodUID != string(p.Birth.Key.PodUID) ||
		prepare.Inode == 0 || prepare.MountID == 0 || prepare.MountID == p.LauncherEvent.MountID ||
		prepare.MountID == p.ApplicationEvent.MountID || prepare.ObservedBootNS < p.Exec.ProcessStartBootNS ||
		prepare.ObservedBootNS > p.Exec.LauncherExecBootNS {
		return false
	}
	_, err := workloaddelivery.EncodePrepareMarker(prepare.Marker)
	return err == nil
}

func (e ContainerExecEvent) matches(exec ContainerExec, ordinal uint64, at int64) bool {
	return e.Ordinal == ordinal && e.HostPID == exec.HostPID && e.FormerHostTID != 0 &&
		e.ProcessStartBootNS == exec.ProcessStartBootNS && e.ExecBootNS == at &&
		e.Inode != 0 && e.MountID != 0 && e.MountFlags&readOnlyExecMountFlag != 0
}
