// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"io"
	"os"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const prepareDirResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// observePrepareMarker opens the published marker on the dedicated app mount
// before the OCI hook releases the task to exec.
func observePrepareMarker(root int, rootMount uint64, auth kubeobserve.ExecStartAuthorization) kubeobserve.ContainerPrepareObservation {
	if auth.JobUID == "" || auth.TerminalOutcome == nil || auth.PrepareWriterUID == 0 ||
		auth.PrepareQuery.PodUID != string(auth.Birth.Key.PodUID) {
		return kubeobserve.ContainerPrepareObservation{}
	}
	mountPath := workloaddelivery.OutputMount
	parent, err := openPreparePath(root, strings.TrimPrefix(path.Dir(mountPath), "/"), prepareDirResolve|unix.RESOLVE_NO_XDEV, true)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(parent)
	volume, err := openPreparePath(parent, path.Base(mountPath), prepareDirResolve, true)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(volume)
	volumeMount, err := mountID(volume)
	if err != nil || volumeMount == rootMount || !readOnlyPrepareMount(volume) {
		return kubeobserve.ContainerPrepareObservation{}
	}
	proof := readPrepareMarker(volume, volumeMount, auth.PrepareWriterUID, auth.PrepareQuery)
	if proof.MountID == 0 {
		return kubeobserve.ContainerPrepareObservation{}
	}
	confirmed, err := openPreparePath(parent, path.Base(mountPath), prepareDirResolve, true)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(confirmed)
	confirmedMount, err := mountID(confirmed)
	if err != nil || confirmedMount != volumeMount || !readOnlyPrepareMount(confirmed) {
		return kubeobserve.ContainerPrepareObservation{}
	}
	return proof
}

func readOnlyPrepareMount(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.TMPFS_MAGIC && fs.Flags&unix.ST_RDONLY != 0
}

func openPreparePath(root int, name string, resolve uint64, directory bool) (int, error) {
	flags := uint64(unix.O_PATH | unix.O_CLOEXEC)
	if directory {
		flags |= unix.O_DIRECTORY
	}
	return unix.Openat2(root, name, &unix.OpenHow{Flags: flags, Resolve: resolve})
}

func readPrepareMarker(volume int, volumeMount uint64, writer uint32, query workloaddelivery.PrepareQuery) kubeobserve.ContainerPrepareObservation {
	const noCrossMount = prepareDirResolve | unix.RESOLVE_NO_XDEV
	directoryName := path.Base(workloaddelivery.OutputDirectory)
	directory, err := openPreparePath(volume, directoryName, noCrossMount, true)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(directory)
	var dirStat unix.Stat_t
	if unix.Fstat(directory, &dirStat) != nil || dirStat.Mode != unix.S_IFDIR|0500 || dirStat.Uid != writer {
		return kubeobserve.ContainerPrepareObservation{}
	}
	name := workloaddelivery.PrepareMarkerFileName
	fd, err := openPreparePath(directory, name, noCrossMount, false)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	actualMount, err := mountID(fd)
	if err != nil || actualMount != volumeMount || unix.Fstat(fd, &before) != nil ||
		before.Mode != unix.S_IFREG|0400 || before.Uid != writer || before.Nlink != 1 || before.Ino == 0 ||
		before.Size <= 0 || before.Size > workloaddelivery.MaxPrepareMarkerBytes {
		return kubeobserve.ContainerPrepareObservation{}
	}
	marker := readPinnedPrepareMarker(fd, volumeMount, before, query)
	if marker == (workloaddelivery.PrepareMarker{}) {
		return kubeobserve.ContainerPrepareObservation{}
	}
	// Confirm the name still resolves to the checked inode within the same
	// volume, even if its original prepare directory was renamed.
	confirmed, err := openPreparePath(volume, directoryName+"/"+name, noCrossMount, false)
	if err != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	defer unix.Close(confirmed)
	var after unix.Stat_t
	if unix.Fstat(confirmed, &after) != nil || !samePrepareInode(before, after) {
		return kubeobserve.ContainerPrepareObservation{}
	}
	var observed unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &observed) != nil {
		return kubeobserve.ContainerPrepareObservation{}
	}
	return kubeobserve.ContainerPrepareObservation{
		Marker: marker, Inode: uint64(before.Ino), Device: uint64(before.Dev), MountID: volumeMount, ObservedBootNS: observed.Nano(),
	}
}

func readPinnedPrepareMarker(fd int, volumeMount uint64, before unix.Stat_t, query workloaddelivery.PrepareQuery) workloaddelivery.PrepareMarker {
	// This proc path is constructed from our pinned descriptor. Every
	// component in the workload-controlled path was resolved without links.
	readFD, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return workloaddelivery.PrepareMarker{}
	}
	file := os.NewFile(uintptr(readFD), "protected Job Prepare marker")
	defer file.Close()
	actualMount, err := mountID(readFD)
	var stat unix.Stat_t
	if err != nil || actualMount != volumeMount || unix.Fstat(readFD, &stat) != nil || !samePrepareInode(before, stat) {
		return workloaddelivery.PrepareMarker{}
	}
	var raw [workloaddelivery.MaxPrepareMarkerBytes + 1]byte
	defer clear(raw[:])
	n, err := file.ReadAt(raw[:before.Size+1], 0)
	if err != io.EOF || int64(n) != before.Size || unix.Fstat(readFD, &stat) != nil || !samePrepareInode(before, stat) {
		return workloaddelivery.PrepareMarker{}
	}
	marker, err := workloaddelivery.DecodePrepareMarker(raw[:n])
	if err != nil || marker.Pod != query || marker.ReceiptDigest == "" {
		return workloaddelivery.PrepareMarker{}
	}
	return marker
}

func samePrepareInode(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
