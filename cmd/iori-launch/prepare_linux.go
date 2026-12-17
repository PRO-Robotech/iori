// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	maxDeliveryTrustBytes = 1 << 20
	maxAssertionBytes     = 16 << 10
	maxPodUIDBytes        = 64
)

var (
	errDeliveryConfig = errors.New("invalid protected value delivery configuration")
	errDeliveryInput  = errors.New("protected value delivery file is unavailable or invalid")
	errDeliveryDigest = errors.New("protected value delivery material differs from the approved plan")
	errDelivery       = errors.New("protected workload value delivery failed")
)

func prepareValueFiles(args []string) error {
	durableJob := len(args) == 3 && args[2] == workloaddelivery.DurableJobPrepareArg
	if (len(args) != 2 && !durableJob) || args[0] != workloaddelivery.ConfigFile || !workloaddelivery.ValidMaterialDigest(args[1]) {
		return errDeliveryConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()

	raw, err := readDeliveryInput(args[0], workloaddelivery.MaxFileConfigBytes)
	if err != nil {
		return errDeliveryConfig
	}
	defer clear(raw)
	config, err := workloaddelivery.DecodeFileConfig(raw)
	if err != nil || !config.ApprovedPaths() {
		return errDeliveryConfig
	}
	if config.Protected != nil {
		return prepareProtectedValueFiles(ctx, config, raw, args[1], durableJob)
	}
	if durableJob {
		return errDeliveryConfig
	}
	trust, err := readDeliveryTrust(config, raw, args[1])
	if err != nil {
		return err
	}
	volume, err := openValueVolume()
	if err != nil {
		return err
	}
	defer volume.Close()
	podUID, err := readDeliveryInput(config.PodUIDFile, maxPodUIDBytes)
	if err != nil {
		return err
	}
	assertion, err := readDeliveryInput(config.AssertionFile, maxAssertionBytes)
	if err != nil {
		return err
	}
	defer clear(assertion)
	values, err := workloaddelivery.Deliver(ctx, config.Delivery, trust, string(podUID), assertion)
	switch err {
	case workloaddelivery.ErrConfig, workloaddelivery.ErrIssuer, workloaddelivery.ErrVault:
		return err
	}
	if err != nil || ctx.Err() != nil {
		return errDelivery
	}
	return publishPreparedValues(volume, values)
}

func prepareProtectedValueFiles(ctx context.Context, config workloaddelivery.FileConfig, raw []byte, digest string, durableJob bool) error {
	ownerCA, err := readDeliveryInput(workloaddelivery.InputMount+"/"+workloaddelivery.OwnerCAFileName, maxDeliveryTrustBytes)
	if err != nil {
		return err
	}
	defer clear(ownerCA)
	if workloaddelivery.ProtectedMaterialDigest(raw, ownerCA) != digest {
		return errDeliveryDigest
	}
	roots, err := workloaddelivery.DecodeProtectedOwnerRoots(ownerCA)
	if err != nil {
		return errDeliveryConfig
	}
	volume, err := openValueVolume()
	if err != nil {
		return err
	}
	defer volume.Close()
	podUID, err := readDeliveryInput(config.PodUIDFile, maxPodUIDBytes)
	if err != nil {
		return err
	}
	podName, err := readDeliveryInput(workloaddelivery.InputMount+"/"+workloaddelivery.PodNameFileName, 253)
	if err != nil {
		return err
	}
	profile, err := readDeliveryInput(config.AssertionFile, maxAssertionBytes)
	if err != nil {
		return err
	}
	defer clear(profile)
	federation, err := readDeliveryInput(workloaddelivery.InputMount+"/"+workloaddelivery.FederationTokenFileName, maxAssertionBytes)
	if err != nil {
		return err
	}
	defer clear(federation)
	pod := workloaddelivery.PrepareQuery{PodName: string(podName), PodUID: string(podUID),
		ProfileID: config.Delivery.Scope.ProfileID, LaunchPlanDigest: config.Delivery.Scope.LaunchPlanDigest,
		MaterialDigest: digest}
	attemptID, err := publishedPrepareAttempt(volume, pod, durableJob)
	if err != nil {
		return err
	}
	prepare := workloaddelivery.PrepareProtectedBatch
	if durableJob {
		prepare = workloaddelivery.PrepareProtectedJobBatch
	}
	started := time.Now()
	batch, err := prepare(ctx, config.Delivery, config.Protected.Origin, roots,
		pod, attemptID, profile, federation)
	defer clear(batch.Values)
	if err != nil || ctx.Err() != nil {
		return errDelivery
	}
	received := time.Now()
	if err := publishPreparedBundle(volume, batch.Values, &batch.Marker); err != nil {
		return err
	}
	slog.Info("Iori delivery completed", "trace", workloaddelivery.PrepareTrace(batch.Marker.AttemptID),
		"prepare_ms", received.Sub(started).Milliseconds(), "publish_ms", time.Since(received).Milliseconds())
	return nil
}

func readDeliveryInput(path string, limit int) ([]byte, error) {
	fd, err := openDeliveryInput(path, limit)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if !isReadOnlyMount(fd) {
		return nil, errDeliveryInput
	}
	raw, err := readPinnedFile(fd, limit)
	if err != nil || len(raw) == 0 {
		clear(raw)
		return nil, errDeliveryInput
	}
	return raw, nil
}

func openDeliveryInput(path string, limit int) (int, error) {
	if !workloaddelivery.ValidInputPath(path) {
		return -1, errDeliveryInput
	}
	mount := filepath.Dir(path)
	directory, err := trustedfile.OpenDirectory(filepath.Dir(mount))
	if err != nil {
		return -1, errDeliveryInput
	}
	defer directory.Close()
	ancestor := int(directory.Fd())
	name := filepath.Base(mount)
	if mount == "/" {
		name = "."
	}
	parent, err := unix.Openat(ancestor, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errDeliveryInput
	}
	defer unix.Close(parent)
	var stat unix.Stat_t
	if unix.Fstat(parent, &stat) != nil || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) {
		return -1, errDeliveryInput
	}
	// Kubernetes can expose mode 0777 on an AtomicWriter volume's mount
	// directory. Allow writable mode bits only at a read-only mount boundary.
	if stat.Mode&0022 != 0 && (!isReadOnlyMount(parent) || !isSeparateMount(ancestor, parent)) {
		return -1, errDeliveryInput
	}
	// Kubernetes AtomicWriter uses <name> -> ..data/<name> and rotates
	// ..data within the same mount. Pin the resolved inode before reading.
	fd, err := unix.Openat2(parent, filepath.Base(path), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return -1, errDeliveryInput
	}
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size > int64(limit) ||
		(stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) || stat.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, errDeliveryInput
	}
	return fd, nil
}

func isReadOnlyMount(fd int) bool {
	var filesystem unix.Statfs_t
	return unix.Fstatfs(fd, &filesystem) == nil && filesystem.Flags&unix.ST_RDONLY != 0
}

// The caller first verifies the O_PATH descriptor is a regular file. Reopen
// that inode without resolving the original path again.
func readPinnedFile(fd, limit int) ([]byte, error) {
	opened, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(opened), "protected value delivery file")
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		return nil, errDeliveryInput
	}
	return raw, nil
}

func readDeliveryTrust(config workloaddelivery.FileConfig, configBytes []byte, digest string) (workloaddelivery.Trust, error) {
	kanameCA, err := readDeliveryInput(config.KanameCAFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	vaultCA, err := readDeliveryInput(config.VaultCAFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	signingKey, err := readDeliveryInput(config.KanamePublicKeyFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	return decodeApprovedDeliveryTrust(configBytes, kanameCA, vaultCA, signingKey, digest)
}

func decodeApprovedDeliveryTrust(config, kanameCA, vaultCA, signingKey []byte, digest string) (workloaddelivery.Trust, error) {
	if workloaddelivery.MaterialDigest(config, kanameCA, vaultCA, signingKey) != digest {
		return workloaddelivery.Trust{}, errDeliveryDigest
	}
	return workloaddelivery.DecodeTrust(kanameCA, vaultCA, signingKey)
}
