// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	hostCgroupPath       = "/sys/fs/cgroup"
	hostProcPath         = "/proc"
	maxCgroupEvents      = 4 << 10
	maxSandboxCgroupPIDs = 64 << 10
)

var errPodCgroupPopulated = errors.New("Pod cgroup still contains live processes")

type podCgroupDriver string

const (
	podCgroupSystemd  podCgroupDriver = "systemd"
	podCgroupCgroupfs podCgroupDriver = "cgroupfs"
)

type podCgroupQoS string

const (
	podCgroupGuaranteed podCgroupQoS = "Guaranteed"
	podCgroupBurstable  podCgroupQoS = "Burstable"
	podCgroupBestEffort podCgroupQoS = "BestEffort"
)

// podCgroupTree pins the host filesystems used by the installed Guard. The
// Guard runs in the runtime's host PID, cgroup and mount namespaces.
type podCgroupTree struct {
	driver   podCgroupDriver
	rootPath string
	root     *os.File
	proc     *os.File
}

func openPodCgroupTree(driver podCgroupDriver) (*podCgroupTree, error) {
	if driver != podCgroupSystemd && driver != podCgroupCgroupfs {
		return nil, ErrConfiguration
	}
	root, err := openKernelDirectory(hostCgroupPath, unix.CGROUP2_SUPER_MAGIC)
	if err != nil {
		return nil, err
	}
	proc, err := openKernelDirectory(hostProcPath, unix.PROC_SUPER_MAGIC)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return &podCgroupTree{driver: driver, rootPath: hostCgroupPath, root: root, proc: proc}, nil
}

func (tree *podCgroupTree) Close() error {
	return errors.Join(tree.proc.Close(), tree.root.Close())
}

func openKernelDirectory(path string, magic int64) (*os.File, error) {
	dir, err := trustedfile.OpenDirectory(path)
	if err != nil {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	var stat unix.Statfs_t
	if unix.Fstatfs(int(dir.Fd()), &stat) != nil || int64(stat.Type) != magic {
		_ = dir.Close()
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	return dir, nil
}

// podCgroupParent renders the installed kubelet's standard kubepods QoS
// hierarchy from independently admitted inputs. Systemd uses the expanded
// slice path and escapes the hyphens within the Pod UID.
func podCgroupParent(driver podCgroupDriver, qos podCgroupQoS, uid kubeobserve.UID) string {
	if !jwsv1.ValidJTI(string(uid)) {
		return ""
	}
	var group string
	switch qos {
	case podCgroupGuaranteed:
	case podCgroupBurstable:
		group = "burstable"
	case podCgroupBestEffort:
		group = "besteffort"
	default:
		return ""
	}
	switch driver {
	case podCgroupCgroupfs:
		parent := "/kubepods/"
		if group != "" {
			parent += group + "/"
		}
		return parent + "pod" + string(uid)
	case podCgroupSystemd:
		parent, slice := "/kubepods.slice/", "kubepods"
		if group != "" {
			slice += "-" + group
			parent += slice + ".slice/"
		}
		return parent + slice + "-pod" + strings.ReplaceAll(string(uid), "-", "_") + ".slice"
	default:
		return ""
	}
}

func (tree *podCgroupTree) samePodDirectory(relative string, pinned *os.File) bool {
	// Re-resolve the installed mount as well as the Pod path. A stale
	// descriptor is insufficient after the mount or directory is replaced.
	root, err := trustedfile.OpenDirectory(tree.rootPath)
	if err != nil {
		return false
	}
	defer root.Close()
	return sameKernelObject(root, tree.root) && sameKernelChild(root, relative, pinned)
}

func sameKernelChild(parent *os.File, relative string, pinned *os.File) bool {
	current, err := openKernelChild(parent, relative, unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer current.Close()
	return sameKernelObject(current, pinned)
}

func sameKernelObject(a, b *os.File) bool {
	first, err := kernelObject(a)
	if err != nil {
		return false
	}
	last, err := kernelObject(b)
	return err == nil && first == last
}

type kernelObjectID struct {
	mount uint64
	inode uint64
}

func kernelObject(file *os.File) (kernelObjectID, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return kernelObjectID{}, kubeobserve.ErrRuntimeUnavailable
	}
	var stat unix.Statx_t
	var statErr error
	const fields = unix.STATX_INO | unix.STATX_MNT_ID
	err = raw.Control(func(fd uintptr) {
		statErr = unix.Statx(int(fd), "", unix.AT_EMPTY_PATH, fields, &stat)
	})
	if err != nil || statErr != nil || stat.Mask&fields != fields {
		return kernelObjectID{}, kubeobserve.ErrRuntimeUnavailable
	}
	return kernelObjectID{mount: stat.Mnt_id, inode: stat.Ino}, nil
}

func openKernelChild(parent *os.File, relative string, flags uint64) (*os.File, error) {
	raw, err := parent.SyscallConn()
	if err != nil {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	var fd int
	var openErr error
	err = raw.Control(func(parentFD uintptr) {
		fd, openErr = unix.Openat2(int(parentFD), relative, &unix.OpenHow{
			Flags:   flags | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
	})
	if err != nil || openErr != nil {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	return os.NewFile(uintptr(fd), relative), nil
}

func readKernelChild(parent *os.File, name string, limit int64) (string, error) {
	file, err := openKernelChild(parent, name, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", kubeobserve.ErrRuntimeUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return "", kubeobserve.ErrRuntimeUnavailable
	}
	return string(data), nil
}

func cgroupPopulated(dir *os.File) (bool, error) {
	events, err := readKernelChild(dir, "cgroup.events", maxCgroupEvents)
	if err != nil {
		return false, err
	}
	lines, terminated := strings.CutSuffix(events, "\n")
	if !terminated {
		return false, kubeobserve.ErrRuntimeUnavailable
	}
	var found, populated bool
	for line := range strings.SplitSeq(lines, "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok || key == "" || value == "" || strings.ContainsAny(line, "\t\r\x00") || strings.Contains(value, " ") {
			return false, kubeobserve.ErrRuntimeUnavailable
		}
		if key != "populated" {
			continue
		}
		if found || (value != "0" && value != "1") {
			return false, kubeobserve.ErrRuntimeUnavailable
		}
		found, populated = true, value == "1"
	}
	if !found {
		return false, kubeobserve.ErrRuntimeUnavailable
	}
	return populated, nil
}
