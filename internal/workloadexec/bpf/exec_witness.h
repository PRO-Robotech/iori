/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IORI_EXEC_WITNESS_H
#define IORI_EXEC_WITNESS_H

typedef unsigned int u32;
typedef signed int s32;
typedef unsigned long long u64;

/* Only these fields require relocation against the target kernel BTF. */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct task_struct {
	s32 pid;
	s32 tgid;
	struct task_struct *group_leader;
	u64 start_boottime;
};

struct super_block {
	u32 s_dev;
};

struct inode {
	struct super_block *i_sb;
	unsigned long i_ino;
};

struct vfsmount {
	s32 mnt_flags;
};

struct mount {
	struct vfsmount mnt;
	u64 mnt_id_unique;
};

struct path {
	struct vfsmount *mnt;
};

struct file {
	struct inode *f_inode;
	struct path f_path;
};

struct linux_binprm {
	struct file *file;
};

#pragma clang attribute pop

/* Fixed BPF iterator context layouts on the 64-bit target. */
struct seq_file;

struct bpf_iter_meta {
	struct seq_file *seq;
};

struct bpf_iter__task {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
};

struct bpf_iter__task_file {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
	u32 fd __attribute__((aligned(8)));
	struct file *file;
};

/* Map values and records use the x86_64 target's native byte order. */
struct exec_watch_entry {
	u64 start_boottime_ns;
	u64 ordinal;
	u64 drops;
	u64 mismatches;
};

struct exec_event {
	u64 ordinal;
	u64 time_boottime_ns;
	u64 start_boottime_ns;
	u64 inode;
	u32 tgid;
	u32 old_tid;
	u32 device;
	u32 mnt_flags;
	u64 mount_id_unique;
};

struct iter_selection {
	u32 tgid;
	u32 fd;
};

struct task_birth {
	u64 start_boottime_ns;
	u32 tgid;
	u32 reserved;
};

struct file_sample {
	u64 start_boottime_ns;
	u64 inode;
	u32 tgid;
	u32 fd;
	u32 device;
	u32 reserved;
	u64 mount_id_unique;
};

_Static_assert(sizeof(struct exec_watch_entry) == 32, "exec watch ABI");
_Static_assert(sizeof(struct exec_event) == 56, "exec event ABI");
_Static_assert(sizeof(struct iter_selection) == 8, "iterator selection ABI");
_Static_assert(sizeof(struct task_birth) == 16, "task birth ABI");
_Static_assert(sizeof(struct file_sample) == 40, "file sample ABI");

#endif
