//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// readProjected accepts a flat Kubernetes AtomicWriter mount. Resolve only
// its expected links and open the actual file under a pinned generation
// descriptor. No open follows a symlink.
func readProjected(path string, limit int, secret bool) ([]byte, error) {
	return readProjectedMaterial(path, limit, secret, false)
}

func readProjectedKubernetesToken(path string, limit int) ([]byte, error) {
	return readProjectedMaterial(path, limit, true, true)
}

const projectedDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

type projectedMount struct {
	parent *os.File
	fd     int
}

func openProjectedMount(mount string) (*projectedMount, error) {
	if mount == "/" {
		return nil, trustedfile.ErrUnsafe
	}
	directory, err := trustedfile.OpenDirectory(filepath.Dir(mount))
	if err != nil {
		return nil, trustedfile.ErrUnsafe
	}
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(mount), projectedDirFlags, 0)
	if err != nil {
		_ = directory.Close()
		return nil, trustedfile.ErrUnsafe
	}
	projection := &projectedMount{parent: directory, fd: fd}
	var stat unix.Stat_t
	// Каталог Kubernetes иногда имеет режим 0777 на проверенном read-only mount.
	if unix.Fstat(fd, &stat) != nil || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) ||
		(stat.Mode&0022 != 0 && !projection.readOnly()) {
		projection.close()
		return nil, trustedfile.ErrUnsafe
	}
	return projection, nil
}

func (m *projectedMount) close() {
	_ = unix.Close(m.fd)
	_ = m.parent.Close()
}

func (m *projectedMount) readOnly() bool {
	return readOnlyProjectionMount(int(m.parent.Fd()), m.fd)
}

func (m *projectedMount) withGeneration(names []string, attempts int, read func(int) error) error {
	for _, name := range names {
		if strings.HasPrefix(name, "..") || readLink(m.fd, name) != "..data/"+name {
			return trustedfile.ErrUnsafe
		}
	}
	for range attempts {
		generation := readLink(m.fd, "..data")
		if !projectedGeneration.MatchString(generation) {
			return trustedfile.ErrUnsafe
		}
		dir, err := unix.Openat(m.fd, generation, projectedDirFlags, 0)
		if err == nil {
			err = trustedfile.ErrUnsafe
			if trustedProjectedDirectory(dir) {
				err = read(dir)
			}
			_ = unix.Close(dir)
		}
		if err == nil {
			return nil
		}
		// AtomicWriter удаляет старые файлы после переключения ..data.
		if !errors.Is(err, unix.ENOENT) || readLink(m.fd, "..data") == generation {
			return trustedfile.ErrUnsafe
		}
	}
	return trustedfile.ErrUnsafe
}

func readProjectedMaterial(path string, limit int, secret, kubeToken bool) ([]byte, error) {
	mount, err := openProjectedMount(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer mount.close()
	name := filepath.Base(path)
	var tokenMode func(unix.Stat_t) bool
	if kubeToken {
		tokenMode = func(stat unix.Stat_t) bool {
			return trustedProjectedTokenMode(stat, os.Geteuid(), os.Getegid()) && mount.readOnly()
		}
	}
	var raw []byte
	err = mount.withGeneration([]string{name}, 1, func(dir int) error {
		raw, err = readProjectedFile(dir, name, limit, secret, tokenMode)
		return err
	})
	return raw, err
}

func readProjectedKeyPair(certPath, keyPath string) (certificate, key []byte, err error) {
	directory := filepath.Dir(certPath)
	if directory != filepath.Dir(keyPath) {
		return nil, nil, trustedfile.ErrUnsafe
	}
	mount, err := openProjectedMount(directory)
	if err != nil {
		return nil, nil, err
	}
	defer mount.close()
	certName, keyName := filepath.Base(certPath), filepath.Base(keyPath)
	const attempts = 3
	err = mount.withGeneration([]string{certName, keyName}, attempts, func(dir int) error {
		cert, err := readProjectedFile(dir, certName, maxCertificateSize, false, nil)
		if err != nil {
			return err
		}
		privateKey, err := readProjectedFile(dir, keyName, maxPrivateKeySize, true, nil)
		if err != nil {
			clear(cert)
			return err
		}
		certificate, key = cert, privateKey
		return nil
	})
	return certificate, key, err
}

func readProjectedKanameTLS(paths [3]kanameTLSFile) ([3][]byte, error) {
	var raw [3][]byte
	directory := filepath.Dir(paths[0].path)
	var names [3]string
	for i, file := range paths {
		if filepath.Dir(file.path) != directory {
			return raw, trustedfile.ErrUnsafe
		}
		names[i] = filepath.Base(file.path)
	}
	mount, err := openProjectedMount(directory)
	if err != nil {
		return raw, err
	}
	defer mount.close()
	for range 3 {
		generation := readLink(mount.fd, "..data")
		err = mount.withGeneration(names[:], 1, func(dir int) error {
			for i, file := range paths {
				contents, err := readProjectedFile(dir, names[i], file.limit, file.secret, nil)
				if err != nil {
					return err
				}
				raw[i] = contents
			}
			return nil
		})
		if readLink(mount.fd, "..data") == generation {
			return raw, err
		}
		clear(raw[2])
		raw = [3][]byte{}
	}
	return raw, trustedfile.ErrUnsafe
}

func readProjectedFile(dir int, name string, limit int, secret bool, tokenMode func(unix.Stat_t) bool) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "iori-projected-material")
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size > int64(limit) {
		return nil, trustedfile.ErrUnsafe
	}
	if !trustedProjectedFile(stat, secret) && (tokenMode == nil || !tokenMode(stat)) {
		return nil, trustedfile.ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		return nil, trustedfile.ErrUnsafe
	}
	return raw, nil
}

func readLink(dir int, name string) string {
	var link [4096]byte
	n, err := unix.Readlinkat(dir, name, link[:])
	if err != nil || n == len(link) {
		return ""
	}
	return string(link[:n])
}

func trustedProjectedDirectory(fd int) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && (stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && stat.Mode&0022 == 0
}

func trustedProjectedFile(stat unix.Stat_t, secret bool) bool {
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return false
	}
	if !secret {
		return stat.Mode&0022 == 0
	}
	mode := stat.Mode & 0777
	// Kubelet adds group-read access for an operator-configured fsGroup.
	// Openat above still enforces that the process may read the file.
	return mode == 0400 || mode == 0600 || (stat.Uid == 0 && (mode == 0440 || mode == 0640))
}

// Kubelet may change ownership of its projected token to the pod UID and
// fsGroup. The caller permits this form only across a readonly mount boundary.
func trustedProjectedTokenMode(stat unix.Stat_t, uid, gid int) bool {
	return uid > 0 && gid > 0 && int(stat.Uid) == uid && int(stat.Gid) == gid && stat.Mode&07777 == 0640
}
