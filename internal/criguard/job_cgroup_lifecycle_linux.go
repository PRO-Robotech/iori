// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	maxJobPodCgroupWitnesses  = 256
	jobPodCgroupStopRetention = 2 * time.Minute
)

// JobPodCgroupConfig enables per-Pod cgroup observation for the protected
// terminal Job RuntimeClass. RuntimeHandler is the installed containerd
// handler for that class. Driver is "systemd" or "cgroupfs".
type JobPodCgroupConfig struct {
	Driver         string
	RuntimeHandler string
}

// JobPodCgroupKey identifies one enrolled sandbox of one protected Job Pod.
type JobPodCgroupKey = kubeobserve.JobPodCgroupKey

type JobPodCgroupState string

const (
	JobPodCgroupEmpty     JobPodCgroupState = "empty"
	JobPodCgroupPopulated JobPodCgroupState = "populated"
)

// JobPodCgroupObservation is a point sample following a confirmed sandbox
// Stop. Its scope is the enrolled Pod subtree of the current runtime epoch.
// A caller must supply its own lifecycle fencing before using this snapshot.
type JobPodCgroupObservation struct {
	Key       JobPodCgroupKey
	State     JobPodCgroupState
	SampledAt time.Time
}

type jobPodCgroups struct {
	tree    *podCgroupTree
	policy  *KubernetesPolicy
	handler string
	records map[string]*jobPodCgroupRecord // Access is serialized by Guard.lifecycle.
}

type jobPodCgroupRecord struct {
	witness   *podCgroupWitness
	key       JobPodCgroupKey
	expiresAt time.Time // Set only after an exact, successful native Stop.
	expiry    *time.Timer
}

func openJobPodCgroups(config Config) (*jobPodCgroups, error) {
	installed := config.JobPodCgroup
	if installed == nil {
		return nil, nil
	}
	policy, ok := config.PodPolicy.(*KubernetesPolicy)
	if !ok || policy == nil || policy.terminalJobRuntimeClass == "" ||
		policy.terminalJobRuntimeClass != config.ExecRuntimeClass || policy.nodeName != config.Runtime.NodeName ||
		string(policy.nodeUID) != config.Scope.NodeUID || !policyDNSLabel.MatchString(installed.RuntimeHandler) {
		return nil, ErrConfiguration
	}
	tree, err := openPodCgroupTree(podCgroupDriver(installed.Driver))
	if err != nil {
		return nil, err
	}
	return &jobPodCgroups{tree: tree, policy: policy, handler: installed.RuntimeHandler,
		records: make(map[string]*jobPodCgroupRecord)}, nil
}

type lifecycleObservation struct {
	before func(context.Context) bool
	after  func(context.Context, any, error)
}

func (g *Guard) jobPodCgroupLifecycle(request any) *lifecycleObservation {
	mode := g.jobPodCgroups
	if mode == nil {
		return nil
	}
	switch r := request.(type) {
	case *cri.RunPodSandboxRequest:
		if r.GetRuntimeHandler() == mode.handler {
			return g.observeJobPodRun(r)
		}
	case *cri.StopPodSandboxRequest:
		if id := r.GetPodSandboxId(); containerID.MatchString(id) {
			return g.observeJobPodStop(id)
		}
	}
	return nil
}

func (g *Guard) observeJobPodRun(run *cri.RunPodSandboxRequest) *lifecycleObservation {
	mode := g.jobPodCgroups
	var admitted podCgroupAdmission
	var jobUID kubeobserve.UID
	return &lifecycleObservation{
		before: func(ctx context.Context) bool {
			if len(mode.records) >= maxJobPodCgroupWitnesses {
				return true
			}
			var err error
			admitted, jobUID, err = mode.policy.resolveJobPodCgroup(ctx, g.cfg.Scope, run, mode.tree.driver, mode.handler)
			if err != nil {
				jobUID = ""
			}
			return true
		},
		after: func(ctx context.Context, result any, err error) {
			reply, _ := result.(*cri.RunPodSandboxResponse)
			id := reply.GetPodSandboxId()
			if err != nil || !containerID.MatchString(id) {
				return
			}
			if mode.records[id] != nil {
				_ = mode.forget(id)
				return
			}
			if jobUID == "" {
				return
			}
			witness, err := g.enrollPodCgroup(ctx, mode.tree, admitted, run, reply)
			if err == nil {
				mode.records[id] = &jobPodCgroupRecord{witness: witness, key: JobPodCgroupKey{
					Scope: admitted.Scope, NamespaceUID: admitted.NamespaceUID, JobUID: jobUID,
					PodUID: admitted.Pod.UID, SandboxID: id,
				}}
			}
		},
	}
}

func (g *Guard) observeJobPodStop(id string) *lifecycleObservation {
	mode := g.jobPodCgroups
	var record *jobPodCgroupRecord
	var existed bool
	return &lifecycleObservation{
		before: func(ctx context.Context) bool {
			record = mode.records[id]
			if record == nil {
				return false
			}
			if record.expiry != nil && !time.Now().Before(record.expiresAt) {
				_ = mode.forget(id)
				return false
			}
			existed = g.sameJobPodSandbox(ctx, record, false) && record.witness.pathCurrent()
			return true
		},
		after: func(ctx context.Context, result any, err error) {
			if status.Code(err) == codes.NotFound {
				_ = mode.forget(id)
				return
			}
			if err != nil {
				return
			}
			reply, _ := result.(*cri.StopPodSandboxResponse)
			if reply == nil || !existed || !g.sameJobPodSandbox(ctx, record, true) || !record.witness.pathCurrent() {
				_ = mode.forget(id)
				return
			}
			if record.expiry == nil {
				g.limitStoppedJobPodCgroup(record)
			}
			sample, sampleErr := g.sampleStoppedJobPodCgroup(ctx, record)
			if sampleErr == nil && sample.State == JobPodCgroupEmpty {
				sandbox := record.witness.sandbox
				// This observation is independent of the native Stop result.
				_ = g.journal.RecordJobPodCgroupStopSample(ctx, kubeobserve.JobPodCgroupStopSample{
					Key: sample.Key, SandboxCreatedAt: time.Unix(0, sandbox.createdAt).UTC(),
					SandboxAttempt: sandbox.attempt, SampledAt: sample.SampledAt,
				})
			}
		},
	}
}

type podCgroupSandbox struct {
	name, namespace, handler string
	attempt                  uint32
	createdAt                int64
}

func (g *Guard) sameJobPodSandbox(ctx context.Context, record *jobPodCgroupRecord, requireStopped bool) bool {
	reply, err := g.runtime.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: record.key.SandboxID})
	seen := reply.GetStatus()
	expected, found := record.witness.sandbox, seen.GetMetadata()
	if err != nil || ctx.Err() != nil || seen.GetId() != record.key.SandboxID || seen.GetCreatedAt() != expected.createdAt ||
		found.GetUid() != string(record.key.PodUID) || found.GetNamespace() != expected.namespace || found.GetName() != expected.name ||
		found.GetAttempt() != expected.attempt || seen.GetRuntimeHandler() != expected.handler {
		return false
	}
	return seen.GetState() == cri.PodSandboxState_SANDBOX_NOTREADY ||
		(!requireStopped && seen.GetState() == cri.PodSandboxState_SANDBOX_READY)
}

func (g *Guard) limitStoppedJobPodCgroup(record *jobPodCgroupRecord) {
	record.expiresAt = time.Now().Add(jobPodCgroupStopRetention)
	record.expiry = time.AfterFunc(jobPodCgroupStopRetention, func() {
		select {
		case <-g.ctx.Done():
			return
		case g.lifecycle <- struct{}{}:
			defer func() { <-g.lifecycle }()
		}
		id := record.key.SandboxID
		if g.jobPodCgroups.records[id] == record {
			_ = g.jobPodCgroups.forget(id)
		}
	})
}

func (mode *jobPodCgroups) forget(id string) error {
	record := mode.records[id]
	if record == nil {
		return nil
	}
	delete(mode.records, id)
	if record.expiry != nil {
		record.expiry.Stop()
	}
	return record.witness.Close()
}

func (g *Guard) closeJobPodCgroups() error {
	mode := g.jobPodCgroups
	if mode == nil {
		return nil
	}
	g.lifecycle <- struct{}{}
	defer func() { <-g.lifecycle }()
	var err error
	for id := range mode.records {
		err = errors.Join(err, mode.forget(id))
	}
	return errors.Join(err, mode.tree.Close())
}

// ReadJobPodCgroup brackets a fresh sample with the exact existing stopped
// sandbox. The caller gets an unavailable error for a missing or stale witness.
func (g *Guard) ReadJobPodCgroup(ctx context.Context, key JobPodCgroupKey) (JobPodCgroupObservation, error) {
	mode := g.jobPodCgroups
	if mode == nil || key.Scope != g.cfg.Scope {
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	}
	select {
	case <-ctx.Done():
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	case <-g.ctx.Done():
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	case g.lifecycle <- struct{}{}:
		defer func() { <-g.lifecycle }()
	}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	record := mode.records[key.SandboxID]
	if record == nil || record.key != key || !time.Now().Before(record.expiresAt) ||
		g.ctx.Err() != nil || !g.sameJobPodSandbox(ctx, record, true) {
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	}
	return g.sampleStoppedJobPodCgroup(ctx, record)
}

// The caller holds lifecycle and has checked the exact stopped sandbox.
func (g *Guard) sampleStoppedJobPodCgroup(ctx context.Context, record *jobPodCgroupRecord) (JobPodCgroupObservation, error) {
	state := JobPodCgroupEmpty
	sampled, err := record.witness.requireEmpty(ctx, record.witness.key)
	switch {
	case errors.Is(err, errPodCgroupPopulated):
		state = JobPodCgroupPopulated
	case err != nil:
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	}
	if !g.sameJobPodSandbox(ctx, record, true) || !g.current(ctx) || !record.witness.pathCurrent() ||
		ctx.Err() != nil || !time.Now().Before(record.expiresAt) {
		return JobPodCgroupObservation{}, kubeobserve.ErrRuntimeUnavailable
	}
	return JobPodCgroupObservation{Key: record.key, State: state, SampledAt: sampled}, nil
}
