// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

//go:embed bpf/exec-witness.bpf.o
var program []byte

const (
	readOnlyMount = 0x40 // Linux vfsmount MNT_READONLY
	execEventSize = 56
)

type kernel struct {
	collection    *ebpf.Collection
	tracing       link.Link
	birth, file   *link.Iter
	ring          *ringbuf.Reader
	watch, target *ebpf.Map
}

type watch struct {
	Start, Ordinal, Drops, Mismatches uint64
}

type target struct{ TGID, FD uint32 }

type fileIdentity struct {
	inode   uint64
	device  uint32
	mountID uint64
}

type execEvent struct {
	ordinal, at, start uint64
	pid, oldTID, flags uint32
	file               fileIdentity
}

func loadKernel() (_ *kernel, err error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(program))
	if err != nil {
		return nil, fmt.Errorf("decode exec BPF: %w", err)
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load exec BPF: %w", err)
	}
	k := &kernel{collection: collection, watch: collection.Maps["exec_watch"], target: collection.Maps["iter_target"]}
	defer func() {
		if err != nil {
			_ = k.close()
		}
	}()
	k.tracing, err = link.AttachTracing(link.TracingOptions{Program: collection.Programs["observe_exec"]})
	if err != nil {
		return nil, fmt.Errorf("attach successful exec tracepoint: %w", err)
	}
	k.birth, err = link.AttachIter(link.IterOptions{Program: collection.Programs["read_birth"]})
	if err != nil {
		return nil, fmt.Errorf("attach task birth iterator: %w", err)
	}
	k.file, err = link.AttachIter(link.IterOptions{Program: collection.Programs["read_file"]})
	if err != nil {
		return nil, fmt.Errorf("attach task file iterator: %w", err)
	}
	k.ring, err = ringbuf.NewReader(collection.Maps["exec_events"])
	if err != nil {
		return nil, fmt.Errorf("open exec event ring: %w", err)
	}
	return k, nil
}

func (k *kernel) close() error {
	var err error
	if k.ring != nil {
		err = errors.Join(err, k.ring.Close())
	}
	if k.file != nil {
		err = errors.Join(err, k.file.Close())
	}
	if k.birth != nil {
		err = errors.Join(err, k.birth.Close())
	}
	if k.tracing != nil {
		err = errors.Join(err, k.tracing.Close())
	}
	k.collection.Close()
	return err
}

// Both iterators share a selection map and run under the observer mutex.
func (k *kernel) iterate(iterator *link.Iter, selection target, length int) (_ []byte, err error) {
	if err := k.target.Update(uint32(0), selection, ebpf.UpdateAny); err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, k.target.Update(uint32(0), target{}, ebpf.UpdateAny))
	}()
	reader, err := iterator.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(reader, int64(length)+1))
	if err != nil || len(raw) != length {
		return nil, errors.New("unexpected kernel iterator record")
	}
	return raw, nil
}

func (k *kernel) birthTime(pid uint32) (uint64, error) {
	raw, err := k.iterate(k.birth, target{TGID: pid}, 16)
	if err != nil {
		return 0, err
	}
	order := binary.LittleEndian
	start := order.Uint64(raw)
	if start == 0 || order.Uint32(raw[8:]) != pid || order.Uint32(raw[12:]) != 0 {
		return 0, errors.New("kernel birth iterator returned another task")
	}
	return start, nil
}

func (k *kernel) fileIdentity(file *os.File) (fileIdentity, error) {
	selection := target{TGID: uint32(os.Getpid()), FD: uint32(file.Fd())}
	raw, err := k.iterate(k.file, selection, 40)
	if err != nil {
		return fileIdentity{}, err
	}
	order := binary.LittleEndian
	if order.Uint64(raw) == 0 || order.Uint32(raw[16:]) != selection.TGID ||
		order.Uint32(raw[20:]) != selection.FD || order.Uint32(raw[28:]) != 0 {
		return fileIdentity{}, errors.New("kernel file iterator returned another descriptor")
	}
	identity := fileIdentity{inode: order.Uint64(raw[8:]), device: order.Uint32(raw[24:]), mountID: order.Uint64(raw[32:])}
	id, err := mountID(int(file.Fd()))
	if err != nil || identity.inode == 0 || identity.mountID != id {
		return fileIdentity{}, errors.New("kernel identity disagrees with the descriptor's mount")
	}
	return identity, nil
}

func mountID(fd int) (uint64, error) {
	var stat unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE, &stat); err != nil {
		return 0, err
	}
	if stat.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || stat.Mnt_id == 0 {
		return 0, errors.New("unique mount identity unavailable")
	}
	return stat.Mnt_id, nil
}

func decodeExec(raw []byte) (execEvent, error) {
	if len(raw) != execEventSize {
		return execEvent{}, errors.New("invalid kernel exec record length")
	}
	order := binary.LittleEndian
	return execEvent{
		ordinal: order.Uint64(raw), at: order.Uint64(raw[8:]), start: order.Uint64(raw[16:]),
		pid: order.Uint32(raw[32:]), oldTID: order.Uint32(raw[36:]), flags: order.Uint32(raw[44:]),
		file: fileIdentity{inode: order.Uint64(raw[24:]), device: order.Uint32(raw[40:]), mountID: order.Uint64(raw[48:])},
	}, nil
}
