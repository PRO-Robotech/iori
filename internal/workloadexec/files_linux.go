// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	maxLauncherBytes    = 64 << 20
	maxApplicationBytes = 128 << 20
)

type pinnedTask struct {
	pidfd, launcher, application *os.File
	rootMountID                  uint64
	prepare                      kubeobserve.ContainerPrepareObservation
}

func pinTask(bundleRoot string, request registration, application Application, launcherSHA256 string,
	authorization kubeobserve.ExecStartAuthorization,
) (_ pinnedTask, err error) {
	var task pinnedTask
	defer func() {
		if err != nil {
			_ = task.close()
		}
	}()
	fd, err := unix.PidfdOpen(int(request.HostPID), 0)
	if err != nil {
		return pinnedTask{}, err
	}
	task.pidfd = os.NewFile(uintptr(fd), "workload pidfd")

	procRoot, err := unix.Open("/proc/"+strconv.FormatUint(uint64(request.HostPID), 10)+"/root",
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return pinnedTask{}, err
	}
	defer unix.Close(procRoot)
	// At createRuntime the mounted bundle is visible in the init's mount
	// namespace before runc pivots the task into the bundle root filesystem.
	root, err := unix.Openat2(procRoot, strings.TrimPrefix(filepath.Join(bundleRoot, request.ContainerID, "rootfs"), "/"), &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return pinnedTask{}, err
	}
	defer unix.Close(root)
	task.rootMountID, err = mountID(root)
	if err != nil {
		return pinnedTask{}, err
	}
	task.launcher, err = openExecutable(root, launcherPath, launcherSHA256, false)
	if err != nil {
		return pinnedTask{}, err
	}
	task.application, err = openExecutable(root, application.Path, application.SHA256, true)
	if err != nil {
		return pinnedTask{}, err
	}
	task.prepare = observePrepareMarker(root, task.rootMountID, authorization)
	return task, nil
}

func openExecutable(root int, path, expectedSHA256 string, imageFile bool) (*os.File, error) {
	how := unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS,
	}
	maxBytes := int64(maxLauncherBytes)
	if imageFile {
		// Image entry points must resolve inside the image mount. In
		// particular, this excludes the mounts holding injected credentials.
		how.Resolve |= unix.RESOLVE_NO_XDEV
		maxBytes = maxApplicationBytes
	}
	fd, err := unix.Openat2(root, strings.TrimPrefix(path, "/"), &how)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "workload executable")
	if err := verifyExecutable(file, expectedSHA256, maxBytes); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func verifyExecutable(file *os.File, expectedSHA256 string, maxBytes int64) error {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 4 ||
		info.Size() > maxBytes || info.Mode().Perm()&0111 == 0 {
		return errors.New("file is outside the pinned executable profile")
	}
	var magic [4]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return errors.New("pinned executable is not ELF")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, info.Size()))
	if err != nil || n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != expectedSHA256 {
		return errors.New("pinned executable SHA-256 does not match")
	}
	return nil
}

func (task pinnedTask) alive() (bool, error) {
	n, _, err := task.poll()
	return n == 0 && err == nil, err
}

func (task pinnedTask) exited() (bool, error) {
	n, events, err := task.poll()
	if err != nil || n == 0 {
		return false, err
	}
	// A pidfd opened for the group becomes readable at group exit.
	// Reject error events, and allow HUP when the group was reaped.
	if n != 1 || events&unix.POLLIN == 0 || events & ^(unix.POLLIN|unix.POLLHUP) != 0 {
		return false, errors.New("pidfd did not report init-group exit")
	}
	return true, nil
}

func (task pinnedTask) poll() (int, int16, error) {
	fds := []unix.PollFd{{Fd: int32(task.pidfd.Fd()), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 0)
		if !errors.Is(err, unix.EINTR) {
			return n, fds[0].Revents, err
		}
	}
}

func (task pinnedTask) close() error {
	var err error
	for _, file := range []*os.File{task.pidfd, task.launcher, task.application} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	return err
}
