// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxMetadataAuditFileBytes = 32 << 20

// MetadataAuditFile reads one local kube-apiserver JSONL audit sink on Linux.
// Provision the sink on the same trusted control plane as the Pod reader, with
// a Metadata policy that records ResponseComplete for Pod CREATE and a root-
// or observer-owned file (0400, 0440, 0600 or 0640) in trusted directories.
// Only the trusted audit writer may change the file. Use a dedicated reader
// group if granting group read, and protect source access outside Iori.
//
// Each lookup scans at most 32 MiB of the active file and returns only the
// exact matching record. Size the log rotation below this limit and retain
// each running Pod's CREATE in the active file for as long as it is observed.
// Each lookup uses the complete prefix captured on open. Concurrent appends to
// the same file are accepted after verifying that prefix again. A changed
// prefix, incomplete record at the boundary or replacement fails the lookup.
// After rotation or eviction, older evidence becomes unavailable. Rotated
// backups, stdout, forwarded logs, and request/response logging are outside this
// profile.
type MetadataAuditFile struct {
	path     string
	selector *kubeobserve.MetadataPodCreateSelector
}

var _ PodCreateAudit = (*MetadataAuditFile)(nil)

// NewMetadataAuditFile opens and checks the installed file before accepting it
// as a candidate source. Lookups recheck trust and reopen the active path.
func NewMetadataAuditFile(path, webhook, namespace, creator string) (*MetadataAuditFile, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 || strings.IndexByte(path, 0) >= 0 {
		return nil, ErrLaunchUnavailable
	}
	selector, err := kubeobserve.NewMetadataPodCreateSelector(webhook, namespace, creator)
	if err != nil {
		return nil, ErrLaunchUnavailable
	}
	file, _, err := openMetadataAuditFile(path)
	if err != nil {
		return nil, err
	}
	_ = file.Close()
	return &MetadataAuditFile{path: path, selector: selector}, nil
}

// ReadPodCreateAudit returns one complete, unmodified JSON record without its
// line delimiter. It checks the entire bounded file for ambiguity.
func (a *MetadataAuditFile) ReadPodCreateAudit(ctx context.Context, uid kubeobserve.UID) ([]byte, error) {
	id, err := uuid.Parse(string(uid))
	if a == nil || a.selector == nil || ctx.Err() != nil || err != nil || id == uuid.Nil || id.String() != string(uid) {
		return nil, ErrLaunchUnavailable
	}
	file, before, err := openMetadataAuditFile(a.path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	prefix := sha256.New()
	section := io.NewSectionReader(file, 0, before.Size)
	raw, err := a.readRecord(ctx, io.TeeReader(section, prefix), uid)
	if err != nil {
		return nil, err
	}
	if !a.confirmPrefix(ctx, before, prefix.Sum(nil)) {
		clear(raw)
		return nil, ErrLaunchUnavailable
	}
	return raw, nil
}

func (a *MetadataAuditFile) confirmPrefix(ctx context.Context, before unix.Stat_t, digest []byte) bool {
	// Reopen through the whole trusted path to detect replacement of either
	// the file or its parent during the read. Atime may change during reading.
	current, after, err := openMetadataAuditFile(a.path)
	if err != nil {
		return false
	}
	defer current.Close()
	if !sameMetadataAuditInode(before, after) || after.Size < before.Size || ctx.Err() != nil {
		return false
	}
	if after.Size == before.Size {
		return before.Mtim == after.Mtim && before.Ctim == after.Ctim
	}

	// A growing file may have been overwritten as well. Confirm that the
	// complete prefix still has the bytes used to select the evidence.
	prefix := sha256.New()
	count, err := io.Copy(prefix, io.NewSectionReader(current, 0, before.Size))
	if err != nil || count != before.Size || !bytes.Equal(prefix.Sum(nil), digest) || ctx.Err() != nil {
		return false
	}
	last, final, err := openMetadataAuditFile(a.path)
	if err != nil {
		return false
	}
	_ = last.Close()
	return sameMetadataAuditInode(after, final) && final.Size >= after.Size && ctx.Err() == nil &&
		(final.Size > after.Size || final.Mtim == after.Mtim && final.Ctim == after.Ctim)
}

func sameMetadataAuditInode(first, second unix.Stat_t) bool {
	return first.Dev == second.Dev && first.Ino == second.Ino && first.Mode == second.Mode &&
		first.Uid == second.Uid && first.Gid == second.Gid
}

func (a *MetadataAuditFile) readRecord(ctx context.Context, source io.Reader, uid kubeobserve.UID) ([]byte, error) {
	reader := bufio.NewReaderSize(source, kubeobserve.MaxMetadataAuditEventBytes+1)
	var match []byte
	defer func() {
		clear(match)
		remaining, _ := reader.Peek(reader.Buffered())
		clear(remaining)
	}()
	for ctx.Err() == nil {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			complete := err == io.EOF && len(line) == 0
			clear(line)
			if complete && match != nil && ctx.Err() == nil {
				result := match
				match = nil
				return result, nil
			}
			break
		}
		line = line[:len(line)-1]
		matches, err := a.selector.Matches(line, uid)
		if err != nil || matches && match != nil {
			clear(line)
			break
		}
		if matches {
			match = bytes.Clone(line)
		}
		clear(line)
	}
	return nil, ErrLaunchUnavailable
}

func openMetadataAuditFile(path string) (*os.File, unix.Stat_t, error) {
	directory, err := trustedfile.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, unix.Stat_t{}, ErrLaunchUnavailable
	}
	defer directory.Close()
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, unix.Stat_t{}, ErrLaunchUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		(stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) || stat.Size < 0 || stat.Size > maxMetadataAuditFileBytes ||
		stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX|0137) != 0 || stat.Mode&0400 == 0 {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, ErrLaunchUnavailable
	}
	return os.NewFile(uintptr(fd), "iori-pod-create-audit"), stat, nil
}
