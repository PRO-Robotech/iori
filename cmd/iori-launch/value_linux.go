// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"golang.org/x/sys/unix"
)

const (
	// Match the value document bound in internal/vaultinput/input.go.
	maxValueBytes = 256 << 10
	// JSON can encode one ASCII byte as six bytes (a Unicode escape).
	maxValueFileBytes = 6*maxValueBytes + 2
	// Linux MAX_ARG_STRLEN is 32 pages, including the terminating NUL.
	maxExecStringPages = 32
)

var (
	errValueVolume = errors.New("protected value volume is unavailable")
	errReadValue   = errors.New("value file is missing, unreadable or outside the protected volume")
	errValueSize   = errors.New("value file exceeds the supported size")
	errValueFormat = errors.New("value file must contain one UTF-8 JSON string usable in the environment")
)

func openValueVolume() (*os.File, error) {
	const directory = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parent, err := unix.Open("/vault", directory, 0)
	if err != nil {
		return nil, errValueVolume
	}
	defer unix.Close(parent)
	root, err := unix.Openat(parent, "secrets", directory, 0)
	if err != nil {
		return nil, errValueVolume
	}
	// Require the injector's memory mount. An image directory at the same
	// path must never satisfy a missing injection.
	if !isMemoryMount(parent, root) {
		unix.Close(root)
		return nil, errValueVolume
	}
	return os.NewFile(uintptr(root), "protected value volume"), nil
}

func isMemoryMount(parent, root int) bool {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(root, &fs); err != nil || fs.Type != unix.TMPFS_MAGIC {
		return false
	}
	var parentInfo, rootInfo unix.Statx_t
	const statFlags = unix.AT_EMPTY_PATH | unix.AT_STATX_DONT_SYNC
	if err := unix.Statx(parent, "", statFlags, unix.STATX_MNT_ID, &parentInfo); err != nil {
		return false
	}
	if err := unix.Statx(root, "", statFlags, unix.STATX_MNT_ID, &rootInfo); err != nil {
		return false
	}
	return rootInfo.Mask&parentInfo.Mask&unix.STATX_MNT_ID != 0 && rootInfo.Mnt_id != parentInfo.Mnt_id
}

func loadValues(bindings []binding, baseEnv []string, openVolume func() (*os.File, error)) ([]string, error) {
	root, err := openVolume()
	if err != nil {
		return nil, errValueVolume
	}
	defer root.Close()
	replaced := make(map[string]struct{}, len(bindings))
	values := make([]string, 0, len(bindings))
	for i, binding := range bindings {
		value, err := readValue(int(root.Fd()), binding)
		if err != nil {
			return nil, fmt.Errorf("binding %d: %w", i+1, err)
		}
		replaced[binding.name] = struct{}{}
		values = append(values, binding.name+"="+value)
	}
	env := make([]string, 0, len(baseEnv)+len(values))
	for _, entry := range baseEnv {
		name, _, _ := strings.Cut(entry, "=")
		if _, replace := replaced[name]; !replace {
			env = append(env, entry)
		}
	}
	return append(env, values...), nil
}

func readValue(root int, item binding) (string, error) {
	fd, err := unix.Openat2(root, item.file, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return "", errReadValue
	}
	file := os.NewFile(uintptr(fd), "protected value file")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errReadValue
	}
	if info.Size() > maxValueFileBytes {
		return "", errValueSize
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxValueFileBytes+1))
	if err != nil {
		return "", errReadValue
	}
	if len(raw) > maxValueFileBytes {
		return "", errValueSize
	}
	return decodeValue(raw, item.name)
}

func decodeValue(raw []byte, name string) (string, error) {
	raw = bytes.Trim(raw, " \t\r\n")
	var value string
	if len(raw) == 0 || raw[0] != '"' || !utf8.Valid(raw) || json.Unmarshal(raw, &value) != nil || strings.ContainsRune(value, 0) {
		return "", errValueFormat
	}
	// encoding/json substitutes U+FFFD for unpaired escaped surrogates.
	// The strict parser distinguishes those from a legitimate U+FFFD.
	if strings.ContainsRune(value, utf8.RuneError) {
		if _, err := jcs.Transform(raw); err != nil {
			return "", errValueFormat
		}
	}
	if len(value) > maxValueBytes || len(value)+len(name)+2 > maxExecStringPages*os.Getpagesize() {
		return "", errValueSize
	}
	return value, nil
}
