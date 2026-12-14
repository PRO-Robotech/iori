// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// JobPodCgroupKey identifies an enrolled sandbox of one protected Job Pod.
type JobPodCgroupKey struct {
	Scope        ManifestBirthScope `json:"scope"`
	NamespaceUID UID                `json:"namespaceUid"`
	JobUID       UID                `json:"jobUid"`
	PodUID       UID                `json:"podUid"`
	SandboxID    string             `json:"sandboxId"`
}

// JobPodCgroupStopSample records that the Guard observed populated 0 in one
// enrolled Pod subtree after successful native Stop of its exact sandbox.
// It is a historical point sample. A lifecycle decision still requires
// complete attempt inventory and independent fencing of process creation
// and migration into the subtree.
type JobPodCgroupStopSample struct {
	Key              JobPodCgroupKey `json:"key"`
	SandboxCreatedAt time.Time       `json:"sandboxCreatedAt"`
	SandboxAttempt   uint32          `json:"sandboxAttempt"`
	SampledAt        time.Time       `json:"sampledAt"`
}

// RecordJobPodCgroupStopSample preserves the first sample for this sandbox.
// The caller holds the Guard lifecycle lock and has verified the native Stop
// and the pinned cgroup. A failed write leaves the CREATE journal active.
func (j *ManifestBirthJournal) RecordJobPodCgroupStopSample(ctx context.Context, sample JobPodCgroupStopSample) error {
	if sample.Key.Scope != j.scope || !sample.valid() {
		return ErrRuntimeConfig
	}
	sample.SandboxCreatedAt = sample.SandboxCreatedAt.UTC()
	sample.SampledAt = sample.SampledAt.UTC()
	raw, err := encodeBirthJournalRecord(sample)
	if err != nil {
		return err
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	if !j.current(ctx) {
		return ErrRuntimeUnavailable
	}

	fd := int(j.dir.Fd())
	pending := ".stop-cgroup-" + uuid.NewString()
	name := jobPodCgroupStopSampleFile(sample.Key)
	defer unix.Unlinkat(fd, pending, 0)
	// Only a successfully synced candidate can become visible under the
	// historical name. An ambiguous staging error leaves it unpublished.
	if err := j.writeRecord(j.dir, pending, raw); err != nil || ctx.Err() != nil {
		return ErrRuntimeUnavailable
	}
	if err := unix.Renameat2(fd, pending, fd, name, unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return ErrRuntimeUnavailable
		}
		existing, err := readJobPodCgroupStopSampleFile(j.dir, sample.Key)
		if err != nil || !existing.SandboxCreatedAt.Equal(sample.SandboxCreatedAt) ||
			existing.SandboxAttempt != sample.SandboxAttempt {
			return ErrRuntimeUnavailable
		}
	}
	if j.dir.Sync() != nil {
		return ErrRuntimeUnavailable
	}
	return nil
}

// ReadJobPodCgroupStopSample reads one exact historical sample from the local
// Guard's private journal root. The sample follows the epoch directory's
// audit retention and survives CRI garbage collection and runtime restarts.
func ReadJobPodCgroupStopSample(ctx context.Context, journalRoot string, key JobPodCgroupKey) (JobPodCgroupStopSample, error) {
	if !key.valid() || !filepath.IsAbs(journalRoot) || journalRoot == "/" || filepath.Clean(journalRoot) != journalRoot {
		return JobPodCgroupStopSample{}, ErrRuntimeConfig
	}
	if ctx.Err() != nil {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	root, err := trustedfile.OpenDirectory(journalRoot)
	if err != nil {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	defer root.Close()
	if !privateBirthJournalDirectory(root) {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	fd, err := unix.Openat(int(root.Fd()), key.Scope.RuntimeIncarnation, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	dir := os.NewFile(uintptr(fd), "iori-job-cgroup-stop-history")
	defer dir.Close()
	if !privateBirthJournalDirectory(dir) {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	var scope ManifestBirthScope
	pin, err := readBirthJournalFile(dir, "epoch.json")
	if err != nil || !jwsv1.DecodeCanonical(pin, &scope) || scope != key.Scope {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	sample, err := readJobPodCgroupStopSampleFile(dir, key)
	// A writer can exit after publishing the final name. Confirm directory
	// durability before returning a surviving record to a historical reader.
	if err != nil || dir.Sync() != nil || ctx.Err() != nil {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	return sample, nil
}

func readJobPodCgroupStopSampleFile(dir *os.File, key JobPodCgroupKey) (JobPodCgroupStopSample, error) {
	raw, err := readBirthJournalFile(dir, jobPodCgroupStopSampleFile(key))
	var sample JobPodCgroupStopSample
	if err != nil || !jwsv1.DecodeCanonical(raw, &sample) || sample.Key != key || !sample.valid() {
		return JobPodCgroupStopSample{}, ErrRuntimeUnavailable
	}
	return sample, nil
}

func jobPodCgroupStopSampleFile(key JobPodCgroupKey) string {
	return key.SandboxID + ".stop-cgroup.json"
}

func (k JobPodCgroupKey) valid() bool {
	return k.Scope.valid() && jwsv1.ValidID(string(k.NamespaceUID)) && jwsv1.ValidID(string(k.JobUID)) &&
		jwsv1.ValidID(string(k.PodUID)) && containerdID.MatchString(k.SandboxID)
}

func (s JobPodCgroupStopSample) valid() bool {
	return s.Key.valid() && s.SandboxCreatedAt.After(time.Unix(0, 0)) && !s.SampledAt.Before(s.SandboxCreatedAt)
}
