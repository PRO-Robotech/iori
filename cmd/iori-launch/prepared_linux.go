// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	preparedDirectory = "prepared"
	preparedStage     = ".iori-values-"
	preparedDirMode   = 0500
	preparedFileMode  = 0400
	protectedResolve  = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV
)

var (
	preparedFileName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	errPreparedValues   = errors.New("cannot publish protected value files")
	errPreparedConflict = errors.New("conflicting protected value files")
	errPreparedStage    = errors.New("staging files remain on the protected value volume")
)

func publishPreparedValues(volume *os.File, values []workloaddelivery.Value) error {
	return publishPreparedBundle(volume, values, nil)
}

func publishPreparedBundle(volume *os.File, values []workloaddelivery.Value, marker *workloaddelivery.PrepareMarker) error {
	var markerBytes []byte
	if marker != nil {
		var err error
		markerBytes, err = workloaddelivery.EncodePrepareMarker(*marker)
		if err != nil {
			return errPreparedValues
		}
	}
	expected := make(map[string]workloaddelivery.Value, len(values))
	if values == nil || len(values) > maxBindings {
		return errPreparedValues
	}
	for _, value := range values {
		if !preparedFileName.MatchString(value.FileName) || value.Version <= 0 || len(value.Value) > maxValueBytes ||
			!utf8.ValidString(value.Value) || strings.ContainsRune(value.Value, 0) {
			return errPreparedValues
		}
		if _, duplicate := expected[value.FileName]; duplicate {
			return errPreparedValues
		}
		expected[value.FileName] = value
	}
	directory, err := openPreparedDirectory(int(volume.Fd()), ".")
	if err != nil {
		return errPreparedValues
	}
	defer directory.Close()
	root := int(directory.Fd())
	// Serialize inspection and publication on the dedicated volume. This also
	// keeps repeat attempts from confusing an active stage with an orphan.
	if unix.Flock(root, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errPreparedValues
	}
	if err := checkPreparedVolume(directory); err != nil {
		return err
	}
	exists, err := checkPreparedValues(root, expected, markerBytes)
	if err != nil || exists {
		return err
	}
	return stagePreparedValues(root, values, markerBytes)
}

// A restart after the bundle rename can repeat the original attempt only
// with a fresh owner authorization and an exact match of the complete bundle.
func publishedPrepareAttempt(volume *os.File, pod workloaddelivery.PrepareQuery, durableJob bool) (string, error) {
	directory, err := openPublishedPreparedDirectory(int(volume.Fd()))
	if errors.Is(err, unix.ENOENT) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer directory.Close()
	raw, err := readPreparedFile(int(directory.Fd()), workloaddelivery.PrepareMarkerFileName, workloaddelivery.MaxPrepareMarkerBytes)
	if err != nil {
		return "", err
	}
	marker, err := workloaddelivery.DecodePrepareMarker(raw)
	if err != nil || marker.Pod != pod || (marker.ReceiptDigest != "") != durableJob {
		return "", errPreparedConflict
	}
	return marker.AttemptID, nil
}

func openPreparedDirectory(root int, name string) (*os.File, error) {
	fd, err := unix.Openat2(root, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: protectedResolve,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "protected value directory"), nil
}

func checkPreparedVolume(directory *os.File) error {
	names, err := directory.Readdirnames(2)
	if err != nil && err != io.EOF {
		return errPreparedValues
	}
	for _, name := range names {
		// A hard stop can leave a private stage owned by the application UID.
		// Deny launch through this init until the Pod gets a fresh volume.
		if strings.HasPrefix(name, preparedStage) {
			return errPreparedStage
		}
		if name != preparedDirectory {
			return errPreparedConflict
		}
	}
	return nil
}

func stagePreparedValues(root int, values []workloaddelivery.Value, marker []byte) error {
	name := preparedStage + rand.Text()
	if unix.Mkdirat(root, name, 0700) != nil {
		return errPreparedValues
	}
	stage, err := openPreparedDirectory(root, name)
	if err != nil {
		_ = unix.Unlinkat(root, name, unix.AT_REMOVEDIR)
		return errPreparedValues
	}
	defer stage.Close()
	fd := int(stage.Fd())
	var created []string
	published := false
	defer func() {
		if published {
			return
		}
		_ = stage.Chmod(0700)
		for _, file := range created {
			_ = unix.Unlinkat(fd, file, 0)
		}
		_ = unix.Unlinkat(root, name, unix.AT_REMOVEDIR)
	}()
	if stage.Chmod(0700) != nil {
		return errPreparedValues
	}
	if marker != nil {
		fileCreated, err := writePreparedFile(fd, workloaddelivery.PrepareMarkerFileName, marker)
		if fileCreated {
			created = append(created, workloaddelivery.PrepareMarkerFileName)
		}
		if err != nil {
			return errPreparedValues
		}
	}
	for _, value := range values {
		fileCreated, err := writePreparedValue(fd, value)
		if fileCreated {
			created = append(created, value.FileName)
		}
		if err != nil {
			return errPreparedValues
		}
	}
	if stage.Chmod(preparedDirMode) != nil || stage.Sync() != nil {
		return errPreparedValues
	}
	if err := unix.Renameat2(root, name, root, preparedDirectory, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errPreparedConflict
		}
		return errPreparedValues
	}
	published = true
	return nil
}

func encodePreparedValue(value workloaddelivery.Value) ([]byte, error) {
	return json.Marshal(struct {
		Version int64  `json:"kvVersion"`
		Value   string `json:"value"`
	}{Version: value.Version, Value: value.Value})
}

func writePreparedValue(directory int, value workloaddelivery.Value) (bool, error) {
	raw, err := encodePreparedValue(value)
	if err != nil {
		return false, err
	}
	defer clear(raw)
	return writePreparedFile(directory, value.FileName, raw)
}

func writePreparedFile(directory int, name string, raw []byte) (bool, error) {
	fd, err := unix.Openat(directory, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return false, err
	}
	file := os.NewFile(uintptr(fd), "staged protected value file")
	_, writeErr := file.Write(raw)
	chmodErr := file.Chmod(preparedFileMode)
	syncErr := file.Sync()
	closeErr := file.Close()
	return true, errors.Join(writeErr, chmodErr, syncErr, closeErr)
}

func openPublishedPreparedDirectory(root int) (*os.File, error) {
	directory, err := openPreparedDirectory(root, preparedDirectory)
	if errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	if err != nil {
		return nil, errPreparedConflict
	}
	var stat unix.Stat_t
	if unix.Fstat(int(directory.Fd()), &stat) != nil || stat.Mode != unix.S_IFDIR|preparedDirMode || int(stat.Uid) != os.Geteuid() {
		directory.Close()
		return nil, errPreparedConflict
	}
	return directory, nil
}

func checkPreparedValues(root int, expected map[string]workloaddelivery.Value, marker []byte) (bool, error) {
	directory, err := openPublishedPreparedDirectory(root)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer directory.Close()
	fd := int(directory.Fd())
	expectedCount := len(expected)
	if marker != nil {
		expectedCount++
		actual, err := readPreparedFile(fd, workloaddelivery.PrepareMarkerFileName, len(marker))
		if err != nil || !bytes.Equal(actual, marker) {
			return false, errPreparedConflict
		}
	}
	names, err := directory.Readdirnames(expectedCount + 1)
	if (err != nil && err != io.EOF) || len(names) != expectedCount {
		return false, errPreparedConflict
	}
	for _, name := range names {
		if marker != nil && name == workloaddelivery.PrepareMarkerFileName {
			continue
		}
		value, found := expected[name]
		if !found || !matchesPreparedValue(fd, value) {
			return false, errPreparedConflict
		}
	}
	return true, nil
}

func matchesPreparedValue(directory int, value workloaddelivery.Value) bool {
	expected, err := encodePreparedValue(value)
	defer clear(expected)
	if err != nil {
		return false
	}
	actual, err := readPreparedFile(directory, value.FileName, len(expected))
	defer clear(actual)
	return err == nil && bytes.Equal(actual, expected)
}

func readPreparedFile(directory int, name string, limit int) ([]byte, error) {
	fd, err := unix.Openat2(directory, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: protectedResolve,
	})
	if err != nil {
		return nil, errPreparedConflict
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode != unix.S_IFREG|preparedFileMode || int(stat.Uid) != os.Geteuid() ||
		stat.Nlink != 1 || stat.Size > int64(limit) {
		return nil, errPreparedConflict
	}
	raw, err := readPinnedFile(fd, limit)
	if err != nil {
		return nil, errPreparedConflict
	}
	return raw, nil
}
